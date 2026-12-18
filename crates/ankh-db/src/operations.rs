//! Account queries for callers that own the transaction and lock order.

use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio_postgres::{Client, Transaction, error::SqlState};
use uuid::Uuid;

pub use crate::pg::{
    org::accept_invite_in,
    session::issue_password_session_in,
    user::{InitialCredential, insert_user_in},
};
use crate::{
    AccountChange, AccountState, AnkhDbPool, DeviceSessionId, Error, NamespaceId, Result,
    SessionId, SysadminId, UserDetail, UserId, UserRef, hash_secret,
    pg::user::{USER_DETAIL_COLUMNS, user_detail_from_row},
};

/// Database time after any waits on earlier locks.
pub async fn now(tx: &Transaction<'_>) -> Result<DateTime<Utc>> {
    Ok(tx.query_one("SELECT clock_timestamp()", &[]).await?.get(0))
}

/// Check that the operator authenticated by the transport can still act.
pub async fn operator(tx: &Transaction<'_>, id: SysadminId) -> Result<bool> {
    Ok(tx
        .query_opt(
            "SELECT id FROM sysadmins WHERE id=$1 AND disabled_at IS NULL FOR SHARE",
            &[&id.0],
        )
        .await?
        .is_some())
}

/// Persist a structured action without secrets or mutable identifiers.
pub async fn audit(
    tx: &Transaction<'_>,
    request_id: Uuid,
    actor: Option<Uuid>,
    action: &str,
    user: Option<UserId>,
) -> Result<()> {
    tx.execute(
        "INSERT INTO account_audit(request_id,actor_id,action,user_id) VALUES ($1,$2,$3,$4)",
        &[&request_id, &actor, &action, &user.map(|id| id.0)],
    )
    .await?;
    Ok(())
}

/// Lock signup policy before claiming an address or username. Missing settings
/// fail closed.
pub async fn lock_signup(tx: &Transaction<'_>) -> Result<bool> {
    Ok(tx
        .query_one(
            "SELECT waitlist_enabled FROM ankh_settings WHERE id=1 FOR UPDATE",
            &[],
        )
        .await?
        .get(0))
}

/// Lock the selected account by immutable ID, rechecking a supplied address.
pub async fn lock(tx: &Transaction<'_>, target: UserRef<'_>) -> Result<Option<UserDetail>> {
    let (id, address) = match target {
        UserRef::Id(id) => (id, None),
        UserRef::Email(email) => {
            let Some(row) = tx
                .query_opt("SELECT id FROM users WHERE email=$1", &[&email])
                .await?
            else {
                return Ok(None);
            };
            (UserId(row.get(0)), Some(email))
        }
    };
    let row = tx
        .query_opt(
            &format!(
                "SELECT {USER_DETAIL_COLUMNS} FROM users u JOIN namespaces n ON n.id=u.namespace_id
         WHERE u.id=$1 AND ($2::text IS NULL OR u.email=$2) FOR UPDATE OF u"
            ),
            &[&id.0, &address],
        )
        .await?;
    row.as_ref().map(user_detail_from_row).transpose()
}

/// Persist the result of the account state machine under the user lock.
pub async fn write_state(
    tx: &Transaction<'_>,
    user: &UserDetail,
    after: AccountState,
) -> Result<AccountChange> {
    if after != user.state {
        let facts = after.columns();
        tx.execute(
            "UPDATE users SET verified_at=$2,waitlisted=$3,suspended_at=$4 WHERE id=$1",
            &[
                &user.id.0,
                &facts.verified_at,
                &facts.waitlisted,
                &facts.suspended_at,
            ],
        )
        .await?;
    }
    Ok(AccountChange {
        user_id: user.id,
        email: user.email.clone(),
        before: user.state,
        after,
    })
}

/// An opaque proof bound to the user and both revisions seen during
/// verification.
pub struct PasswordProof {
    /// Account that supplied the credential.
    id: UserId,
    /// Password revision when verified.
    credential: i64,
    /// Address revision when verified.
    address: i64,
}

/// Verify outside the connection pool, including the dummy work for an absent
/// password.
pub async fn verify(pool: &AnkhDbPool, identifier: &str, password: &str) -> Result<PasswordProof> {
    let selector = if identifier.contains('@') {
        "u.email"
    } else {
        "n.name"
    };
    let row = pool
        .get()
        .await?
        .client()
        .query_opt(
            &format!(
                "SELECT u.id,u.credential_revision,u.address_revision,p.password_hash
         FROM users u JOIN namespaces n ON n.id=u.namespace_id
         JOIN password_credentials p ON p.user_id=u.id
         WHERE u.kind='person' AND {selector}=$1"
            ),
            &[&identifier],
        )
        .await?;
    let hash = row.as_ref().map(|row| row.get::<_, &str>(3));
    pool.config()
        .password_hashing
        .verify(password, hash)
        .await?;
    let row = row.ok_or(Error::InvalidCredentials)?;
    Ok(PasswordProof {
        id: UserId(row.get(0)),
        credential: row.get(1),
        address: row.get(2),
    })
}

/// Recheck the verified identity and revisions under the user lock.
pub async fn lock_proof(tx: &Transaction<'_>, proof: PasswordProof) -> Result<UserDetail> {
    let row = tx
        .query_opt(
            &format!(
                "SELECT {USER_DETAIL_COLUMNS} FROM users u JOIN namespaces n ON n.id=u.namespace_id
         WHERE u.id=$1 AND u.credential_revision=$2 AND u.address_revision=$3 AND u.kind='person'
         FOR UPDATE OF u"
            ),
            &[&proof.id.0, &proof.credential, &proof.address],
        )
        .await?
        .ok_or(Error::InvalidCredentials)?;
    user_detail_from_row(&row)
}

/// Lock the current cookie record and classify the freshness of its proof.
pub async fn session_proof(
    tx: &Transaction<'_>,
    user: UserId,
    session: SessionId,
) -> Result<Option<bool>> {
    let row = tx
        .query_opt(
            "WITH locked AS MATERIALIZED (
                SELECT authenticated_revision,authenticated_at,expires_at
                FROM sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL FOR UPDATE
             )
             SELECT coalesce(s.authenticated_revision=u.credential_revision
                    AND s.authenticated_at > clock_timestamp()-interval '5 minutes'
                    AND s.authenticated_at <= clock_timestamp(),false)
             FROM locked s JOIN users u ON u.id=$2 WHERE s.expires_at>clock_timestamp()",
            &[&session.0, &user.0],
        )
        .await?;
    Ok(row.map(|row| row.get(0)))
}

/// Remove only a web session belonging to the specified user.
pub async fn remove_session(tx: &Transaction<'_>, user: UserId, id: SessionId) -> Result<bool> {
    Ok(tx
        .execute(
            "DELETE FROM sessions WHERE id=$1 AND user_id=$2",
            &[&id.0, &user.0],
        )
        .await?
        == 1)
}

/// Bind an action to the current identity and purpose before any expensive
/// work.
pub async fn token_owner(client: &Client, token: &str, kind: &str) -> Result<Option<UserId>> {
    let row = client
        .query_opt(
            "SELECT t.user_id FROM tokens t JOIN users u ON u.id=t.user_id
         WHERE t.token_hash=$1 AND t.kind=$2 AND t.expires_at>clock_timestamp()
         AND t.address_revision=u.address_revision
         AND (t.kind='email_verification' OR t.credential_revision=u.credential_revision)",
            &[&hash_secret(token), &kind],
        )
        .await?;
    Ok(row.map(|row| UserId(row.get(0))))
}

/// A token valid for the locked account and current revisions.
pub struct Consumed {
    /// New contact address for an address confirmation.
    pub destination: Option<String>,
}

/// Consume a matching proof and its siblings after the user lock.
pub async fn consume(
    tx: &Transaction<'_>,
    user: UserId,
    token: &str,
    kind: &str,
) -> Result<Option<Consumed>> {
    let row = tx
        .query_opt(
            "DELETE FROM tokens t USING users u
         WHERE u.id=$1 AND t.user_id=u.id AND t.token_hash=$2 AND t.kind=$3
         AND t.expires_at>clock_timestamp() AND t.address_revision=u.address_revision
         AND (t.kind='email_verification' OR t.credential_revision=u.credential_revision)
         RETURNING t.destination",
            &[&user.0, &hash_secret(token), &kind],
        )
        .await?;
    let Some(row) = row else { return Ok(None) };
    tx.execute(
        "DELETE FROM tokens WHERE user_id=$1 AND kind=$2",
        &[&user.0, &kind],
    )
    .await?;
    Ok(Some(Consumed {
        destination: row.get(0),
    }))
}

/// Use the request time for the cooldown. Fall back to a migrated link if
/// this account predates the worker. Never expose the job or link ID.
pub async fn verification_status(
    tx: &Transaction<'_>,
    user: UserId,
    interval: Duration,
) -> Result<ankh_types::VerificationStatus> {
    let seconds = i64::try_from(interval.as_secs()).unwrap_or(i64::MAX);
    let row = tx
        .query_one(
            "WITH latest AS (
             SELECT state, created_at, expires_at FROM worker_jobs
             WHERE target=$1 AND kind='verify' ORDER BY created_at DESC LIMIT 1
         ), request AS (
             SELECT * FROM latest
             UNION ALL
             (SELECT 'unknown', created_at, expires_at FROM tokens
              WHERE user_id=$1 AND kind='email_verification' AND NOT EXISTS (SELECT FROM latest)
              ORDER BY created_at DESC LIMIT 1)
         )
         SELECT CASE WHEN expires_at<=clock_timestamp() THEN 'expired'
                     ELSE coalesce(state,'unknown') END,
                greatest(0,ceil(extract(epoch FROM created_at-clock_timestamp())
                    +$2::bigint))::bigint
         FROM (VALUES(1)) anchor(dummy) LEFT JOIN request ON true",
            &[&user.0, &seconds],
        )
        .await?;
    Ok(ankh_types::VerificationStatus {
        state: row.get(0),
        resend_after_seconds: u32::try_from(row.get::<_, i64>(1)).unwrap_or(u32::MAX),
    })
}

/// A password can be recovered only if it already exists or the account is a
/// test account.
pub async fn recoverable(tx: &Transaction<'_>, id: UserId) -> Result<bool> {
    Ok(tx
        .query_one(
            "SELECT kind='operator_test' OR EXISTS(
             SELECT 1 FROM password_credentials WHERE user_id=$1)
                    FROM users WHERE id=$1",
            &[&id.0],
        )
        .await?
        .get(0))
}

/// Replace the password and promote an operator test account.
pub async fn replace_password(tx: &Transaction<'_>, id: UserId, hash: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO password_credentials(user_id,password_hash,changed_at)
            VALUES($1,$2,clock_timestamp())
        ON CONFLICT(user_id) DO UPDATE SET
            password_hash=EXCLUDED.password_hash,changed_at=EXCLUDED.changed_at",
        &[&id.0, &hash],
    )
    .await?;
    tx.execute(
        "UPDATE users SET kind='person' WHERE id=$1 AND kind='operator_test'",
        &[&id.0],
    )
    .await?;
    Ok(())
}

/// Change the contact address. A concurrent claimant can still win the unique
/// constraint.
pub async fn change_address(tx: &Transaction<'_>, user: UserId, email: &str) -> Result<()> {
    if let Err(error) = tx
        .execute(
            "UPDATE users SET email=$2,address_revision=address_revision+1 WHERE id=$1",
            &[&user.0, &email],
        )
        .await
    {
        if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
            return Err(Error::UserExists(email.into()));
        }
        return Err(error.into());
    }
    tx.execute("DELETE FROM tokens WHERE user_id=$1", &[&user.0])
        .await?;
    Ok(())
}

/// Reject known duplicate addresses before dispatching a confirmation link.
pub async fn check_available(tx: &Transaction<'_>, email: &str) -> Result<()> {
    if tx
        .query_opt("SELECT 1 FROM users WHERE email=$1", &[&email])
        .await?
        .is_some()
    {
        return Err(Error::UserExists(email.into()));
    }
    Ok(())
}

/// Advance the credential revision and return the device IDs actually revoked.
pub async fn revoke(tx: &Transaction<'_>, user: UserId) -> Result<(u64, Vec<DeviceSessionId>)> {
    tx.execute(
        "UPDATE users SET credential_revision=credential_revision+1 WHERE id=$1",
        &[&user.0],
    )
    .await?;
    tx.execute(
        "UPDATE device_auth_grants SET consumed_at=clock_timestamp()
         WHERE user_id=$1 AND consumed_at IS NULL",
        &[&user.0],
    )
    .await?;
    tx.execute(
        "DELETE FROM tokens WHERE user_id=$1 AND kind IN ('password_reset','email_change')",
        &[&user.0],
    )
    .await?;
    let count = tx
        .execute("DELETE FROM sessions WHERE user_id=$1", &[&user.0])
        .await?;
    let ids = tx
        .query(
            "UPDATE device_sessions SET revoked_at=clock_timestamp()
        WHERE user_id=$1 AND revoked_at IS NULL RETURNING id",
            &[&user.0],
        )
        .await?
        .into_iter()
        .map(|row| DeviceSessionId(row.get(0)))
        .collect();
    Ok((count, ids))
}

/// Snapshot the personal namespace and every organization the user can access.
pub async fn namespaces(tx: &Transaction<'_>, id: UserId) -> Result<Vec<(NamespaceId, String)>> {
    Ok(tx
        .query(
            "SELECT id,name FROM namespaces WHERE id IN (
        SELECT namespace_id FROM users WHERE id=$1 UNION ALL
        SELECT o.namespace_id FROM org_members m JOIN organizations o ON o.id=m.org_id
        WHERE m.user_id=$1
    ) ORDER BY id",
            &[&id.0],
        )
        .await?
        .into_iter()
        .map(|row| (NamespaceId(row.get(0)), row.get(1)))
        .collect())
}

/// Consume only the invitation addressed to the registering user.
pub async fn consume_invite(tx: &Transaction<'_>, token: &str, email: &str) -> Result<bool> {
    Ok(tx
        .execute(
            "DELETE FROM invites WHERE token_hash=$1 AND email=$2 AND expires_at>clock_timestamp()",
            &[&hash_secret(token), &email],
        )
        .await?
        == 1)
}

/// Replace outstanding invitations. The worker installs the digest at dispatch.
pub async fn invite(tx: &Transaction<'_>, email: &str, ttl: Duration) -> Result<Uuid> {
    let seconds = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
    tx.execute("DELETE FROM invites WHERE email=$1", &[&email])
        .await?;
    Ok(tx
        .query_one(
            "INSERT INTO invites(email,expires_at)
            VALUES($1,clock_timestamp()+$2::bigint*interval '1 second') RETURNING id",
            &[&email, &seconds],
        )
        .await?
        .get(0))
}

/// Read the owner's answer for the current question.
pub async fn answer(tx: &Transaction<'_>, user: UserId, key: &str) -> Result<Option<String>> {
    Ok(tx
        .query_opt(
            "SELECT answer FROM signup_answers WHERE user_id=$1 AND question_key=$2",
            &[&user.0, &key],
        )
        .await?
        .map(|row| row.get(0)))
}

/// Clear or replace one answer, preserving the original question on a
/// configuration conflict.
pub async fn save_answer(
    tx: &Transaction<'_>,
    user: UserId,
    key: &str,
    answer: &str,
) -> Result<bool> {
    if answer.is_empty() {
        tx.execute(
            "DELETE FROM signup_answers WHERE user_id=$1 AND question_key=$2",
            &[&user.0, &key],
        )
        .await?;
        return Ok(true);
    }
    Ok(tx
        .execute(
            "INSERT INTO signup_answers(user_id,question_key,answer,updated_at)
            VALUES($1,$2,$3,clock_timestamp())
            ON CONFLICT(user_id) DO UPDATE SET
               answer=EXCLUDED.answer,updated_at=EXCLUDED.updated_at
            WHERE signup_answers.question_key=EXCLUDED.question_key",
            &[&user.0, &key, &answer],
        )
        .await?
        == 1)
}

/// Verify the account is still accessible at the start of a read-only preview.
pub async fn preview_target(
    tx: &Transaction<'_>,
    user: UserId,
    session: Option<SessionId>,
) -> Result<Option<NamespaceId>> {
    Ok(tx
        .query_opt(
            "SELECT namespace_id FROM users u WHERE u.id=$1 AND ($2::uuid IS NULL
         OR (u.suspended_at IS NULL AND EXISTS(
           SELECT 1 FROM sessions WHERE id=$2 AND user_id=$1
             AND revoked_at IS NULL AND expires_at>clock_timestamp()
         )))",
            &[&user.0, &session.map(|id| id.0)],
        )
        .await?
        .map(|row| NamespaceId(row.get(0))))
}

/// Enumerate memberships with a separate flag for ownership.
pub async fn memberships(
    tx: &Transaction<'_>,
    user: UserId,
) -> Result<Vec<(NamespaceId, String, bool)>> {
    Ok(tx
        .query(
            "SELECT n.id,n.name,m.role='owner' FROM org_members m
        JOIN organizations o ON o.id=m.org_id
        JOIN namespaces n ON n.id=o.namespace_id WHERE m.user_id=$1 ORDER BY n.name",
            &[&user.0],
        )
        .await?
        .into_iter()
        .map(|row| (NamespaceId(row.get(0)), row.get(1), row.get(2)))
        .collect())
}

/// Enumerate live session IDs without exposing credentials.
pub async fn sessions(
    tx: &Transaction<'_>,
    user: UserId,
) -> Result<(Vec<SessionId>, Vec<DeviceSessionId>)> {
    let row = tx
        .query_one(
            "SELECT ARRAY(SELECT id FROM sessions WHERE user_id=$1
              AND expires_at>now() AND revoked_at IS NULL ORDER BY id),
        ARRAY(SELECT id FROM device_sessions WHERE user_id=$1
              AND expires_at>now() AND revoked_at IS NULL ORDER BY id)",
            &[&user.0],
        )
        .await?;
    Ok((
        row.get::<_, Vec<Uuid>>(0)
            .into_iter()
            .map(SessionId)
            .collect(),
        row.get::<_, Vec<Uuid>>(1)
            .into_iter()
            .map(DeviceSessionId)
            .collect(),
    ))
}

/// Lock the namespace against concurrent product writes and recheck ownership.
pub async fn can_delete(tx: &Transaction<'_>, user: &UserDetail) -> Result<bool> {
    tx.query_one(
        "SELECT id FROM namespaces WHERE id=$1 FOR UPDATE",
        &[&user.namespace_id.0],
    )
    .await?;
    Ok(tx
        .query_opt(
            "SELECT org_id FROM org_members WHERE user_id=$1 AND role='owner' LIMIT 1 FOR UPDATE",
            &[&user.id.0],
        )
        .await?
        .is_none())
}

/// Delete the locked user and namespace after required product work.
pub async fn delete(tx: &Transaction<'_>, user: &UserDetail) -> Result<()> {
    tx.query_one(
        "DELETE FROM users WHERE id=$1 AND namespace_id=$2 RETURNING id",
        &[&user.id.0, &user.namespace_id.0],
    )
    .await?;
    tx.query_one(
        "DELETE FROM namespaces WHERE id=$1 RETURNING id",
        &[&user.namespace_id.0],
    )
    .await?;
    Ok(())
}

/// Authorize a read-only operator preview without taking row locks.
pub async fn can_inspect(tx: &Transaction<'_>, id: SysadminId) -> Result<bool> {
    Ok(tx
        .query_opt(
            "SELECT id FROM sysadmins WHERE id=$1 AND disabled_at IS NULL",
            &[&id.0],
        )
        .await?
        .is_some())
}

/// Include shared optional report records only if the product installed that
/// module.
pub async fn deletion_counts(
    tx: &Transaction<'_>,
    user: UserId,
) -> Result<Vec<(&'static str, i64)>> {
    let row = tx
        .query_one(
            "SELECT count(*),to_regclass('bug_reports') IS NOT NULL
         FROM signup_answers WHERE user_id=$1",
            &[&user.0],
        )
        .await?;
    let mut counts = vec![("signup_answers", row.get(0))];
    if row.get::<_, bool>(1) {
        let reports = tx
            .query_one(
                "SELECT count(DISTINCT r.id), count(p.report_id) FROM bug_reports r
                LEFT JOIN bug_report_parts p ON p.report_id=r.id WHERE r.user_id=$1",
                &[&user.0],
            )
            .await?;
        counts.push(("bug_reports", reports.get(0)));
        counts.push(("bug_report_parts", reports.get(1)));
    }
    Ok(counts)
}
