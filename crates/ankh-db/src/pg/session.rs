//! Session operations.

use std::time::Duration;

use ankh_constants::ADMIN_LIST_MAX_LIMIT;
use tokio_postgres::{GenericClient, Transaction};
use uuid::Uuid;

use super::{ListQuery, account::account_from_row, parse_cursor};
use crate::{
    AnkhDb, Error, Result, Session, SessionId, SessionStatus, SessionSummary, UserDetail, UserId,
    hash_secret, make_cursor,
};

/// Authenticates a user and returns a newly created session identifier.
///
/// The `identifier` can be either an email address or a username. If the
/// identifier contains `@`, it's treated as an email; otherwise as a username.
pub async fn signin(
    db: &AnkhDb,
    identifier: &str,
    password: &str,
    ttl: Duration,
) -> Result<String> {
    let (user, revision, address) = verify(db, identifier, password).await?;
    issue(
        &**db.client,
        user,
        Some((revision, address)),
        ttl,
        "password",
    )
    .await
}

/// Check a password outside locks and return its original identity and
/// revision.
async fn verify(db: &AnkhDb, identifier: &str, password: &str) -> Result<(UserId, i64, i64)> {
    let selector = if identifier.contains('@') {
        "u.email"
    } else {
        "n.name"
    };
    let row = db
        .client
        .query_opt(
            &format!(
                "SELECT u.id,u.credential_revision,p.password_hash,u.address_revision FROM users u
         JOIN namespaces n ON n.id=u.namespace_id
         JOIN password_credentials p ON p.user_id=u.id
         WHERE {selector}=$1 AND u.kind='person'"
            ),
            &[&identifier.to_lowercase()],
        )
        .await?;
    let hash = row.as_ref().map(|r| r.get::<_, &str>(2));
    db.config.password_hashing.verify(password, hash).await?;
    let row = row.ok_or(Error::InvalidCredentials)?;
    Ok((UserId(row.get(0)), row.get(1), row.get(3)))
}

/// Verify a password without creating a session.
pub async fn verify_credentials(
    db: &AnkhDb,
    identifier: &str,
    password: &str,
) -> Result<UserDetail> {
    let (user, _, _) = verify(db, identifier, password).await?;
    db.get_user_by_id(user).await
}

/// Issue only to a locked account whose credentials still match the proof.
/// A caller passing no revision has already rechecked it under lock.
pub(super) async fn issue<C: GenericClient>(
    client: &C,
    user: UserId,
    revisions: Option<(i64, i64)>,
    ttl: Duration,
    method: &str,
) -> Result<String> {
    let token = Uuid::new_v4().to_string();
    let seconds = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
    let (credential, address) = revisions.unzip();
    let inserted = client
        .execute(
            "INSERT INTO sessions (user_id,token_hash,expires_at,issuance_method,
                                authenticated_at,authenticated_revision)
         SELECT id,$2,clock_timestamp()+$3::bigint*interval '1 second',
                $5,CASE WHEN $5='password' THEN clock_timestamp() END,
                CASE WHEN $5='password' THEN credential_revision END
         FROM users WHERE id=$1 AND suspended_at IS NULL AND kind='person'
           AND ($4::bigint IS NULL OR credential_revision=$4)
           AND ($6::bigint IS NULL OR address_revision=$6) FOR UPDATE",
            &[
                &user.0,
                &hash_secret(&token),
                &seconds,
                &credential,
                &method,
                &address,
            ],
        )
        .await?;
    if inserted != 1 {
        return Err(Error::InvalidCredentials);
    }
    Ok(token)
}

/// The caller has locked the account and checked the password revision.
pub async fn issue_password_session_in(
    tx: &Transaction<'_>,
    user_id: UserId,
    ttl: Duration,
) -> Result<String> {
    issue(tx, user_id, None, ttl, "password").await
}

/// Create a session without fresh proof for fixture and operator tooling.
pub async fn create_session(db: &AnkhDb, email: &str, ttl: Duration) -> Result<String> {
    let token = Uuid::new_v4().to_string();
    add_session(db, &token, email, ttl).await?;
    Ok(token)
}

/// Add a session with a supplied token and no fresh proof.
pub async fn add_session(db: &AnkhDb, session_id: &str, email: &str, ttl: Duration) -> Result<()> {
    let digest = hash_secret(session_id);
    let seconds = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
    let row=db.client.query_one(
        "WITH owner AS (SELECT id FROM users WHERE email=$1 AND suspended_at IS NULL FOR UPDATE),
           added AS (INSERT INTO sessions (user_id,token_hash,expires_at,issuance_method)
             SELECT id,$2,clock_timestamp()+$3::bigint*interval '1 second','operator' FROM owner
             ON CONFLICT (token_hash) DO NOTHING RETURNING id)
         SELECT EXISTS(SELECT FROM owner), EXISTS(SELECT FROM added)",
        &[&email,&digest,&seconds]).await?;
    if !row.get::<_, bool>(0) {
        return Err(Error::UserMissing(email.to_owned()));
    }
    if !row.get::<_, bool>(1) {
        return Err(Error::SessionExists(digest));
    }
    Ok(())
}

/// Fetch session details without changing the touch time.
pub async fn get_session(db: &AnkhDb, session_id: &str) -> Result<Session> {
    lookup(db, session_id, None).await
}

/// Refresh a session's last activity time.
pub async fn touch_session(db: &AnkhDb, session_id: &str) -> Result<Session> {
    lookup(db, session_id, Some(Duration::ZERO)).await
}

/// Touch a session only if its last activity predates the threshold.
pub async fn touch_session_if_stale(
    db: &AnkhDb,
    session_id: &str,
    stale_after: Duration,
) -> Result<Session> {
    lookup(db, session_id, Some(stale_after)).await
}

/// Validate identity and standing in the same snapshot as the session.
/// Activity never refreshes recent proof.
async fn lookup(db: &AnkhDb, session_id: &str, stale: Option<Duration>) -> Result<Session> {
    let digest = hash_secret(session_id);
    let seconds = stale.map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let row=db.client.query_opt(
        "WITH valid AS (
            SELECT s.id,s.user_id,u.email,s.created_at,s.touched_at,s.expires_at,
                u.verified_at,u.waitlisted,u.suspended_at,
                $2::bigint IS NOT NULL AND EXTRACT(EPOCH FROM clock_timestamp()-s.touched_at) >= $2 AS refresh
            FROM sessions s JOIN users u ON u.id=s.user_id
            WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
              AND u.suspended_at IS NULL
         ), touched AS (
            UPDATE sessions s SET touched_at=clock_timestamp() FROM valid v
            WHERE s.id=v.id AND v.refresh AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
            RETURNING s.id,s.touched_at
         )
         SELECT v.id,v.user_id,v.email,v.created_at,coalesce(t.touched_at,v.touched_at),v.expires_at,
                v.verified_at,v.waitlisted,v.suspended_at
         FROM valid v LEFT JOIN touched t USING(id) WHERE NOT v.refresh OR t.id IS NOT NULL",
        &[&digest,&seconds]).await?.ok_or_else(||Error::SessionMissing(digest))?;
    Ok(Session {
        id: SessionId(row.get(0)),
        user_id: UserId(row.get(1)),
        email: row.get(2),
        created_at: row.get(3),
        touched_at: row.get(4),
        expires_at: row.get(5),
        state: account_from_row(&row, 6)?,
    })
}

/// Deletes a session by identifier.
pub async fn delete_session(db: &AnkhDb, session_id: &str) -> Result<()> {
    let session_hash = hash_secret(session_id);
    let deleted = db
        .client
        .execute(
            "DELETE FROM sessions WHERE token_hash = $1",
            &[&session_hash],
        )
        .await?;

    if deleted == 0 {
        return Err(Error::SessionMissing(session_hash));
    }

    Ok(())
}

/// Delete all sessions for a given user email address.
pub async fn delete_sessions_for_email(db: &mut AnkhDb, email: &str) -> Result<u64> {
    let tx = db.client.transaction().await?;
    let Some(row)=tx.query_opt(
        "UPDATE users SET credential_revision=credential_revision+1 WHERE email=$1 RETURNING id",
        &[&email]).await? else {return Ok(0)};
    let user = UserId(row.get(0));
    tx.execute(
        "UPDATE device_auth_grants SET consumed_at=clock_timestamp()
                WHERE user_id=$1 AND consumed_at IS NULL",
        &[&user.0],
    )
    .await?;
    let deleted = tx
        .execute("DELETE FROM sessions WHERE user_id=$1", &[&user.0])
        .await?;
    tx.commit().await?;
    Ok(deleted)
}

/// Delete all sessions that have expired.
pub async fn delete_expired_sessions(db: &AnkhDb) -> Result<u64> {
    let deleted = db
        .client
        .execute(
            "DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP",
            &[],
        )
        .await?;
    Ok(deleted)
}

/// Lists sessions with cursor-based pagination.
pub async fn list_sessions(
    db: &AnkhDb,
    limit: i64,
    cursor: Option<&str>,
    user_id: Option<UserId>,
    status: Option<SessionStatus>,
) -> Result<(Vec<SessionSummary>, Option<String>)> {
    let limit = limit.clamp(1, ADMIN_LIST_MAX_LIMIT);
    let parsed = parse_cursor(cursor)?;

    // Fetch one extra row to learn whether a further page exists without
    // emitting a cursor that points at an empty page.
    let fetch_limit = limit + 1;

    let mut query = ListQuery::new(
        "SELECT s.id, u.id, u.email, s.created_at, s.touched_at, s.expires_at, s.revoked_at
         FROM sessions s JOIN users u ON s.user_id=u.id",
    );
    if let Some(c) = &parsed {
        query.and_cursor("s.created_at", "s.id", c);
    }
    if let Some(uid) = &user_id {
        query.and_param("u.id = {}", &uid.0);
    }
    match status {
        Some(SessionStatus::Active) => {
            query.and_raw("s.revoked_at IS NULL AND s.expires_at > CURRENT_TIMESTAMP");
        }
        Some(SessionStatus::Revoked) => query.and_raw("s.revoked_at IS NOT NULL"),
        Some(SessionStatus::Expired) => {
            query.and_raw("s.revoked_at IS NULL AND s.expires_at <= CURRENT_TIMESTAMP");
        }
        None => {}
    }

    let rows = query
        .query(db, "s.created_at DESC, s.id DESC", &fetch_limit)
        .await?;

    let has_more = rows.len() as i64 > limit;
    let sessions: Vec<SessionSummary> = rows
        .iter()
        .take(limit as usize)
        .map(|row| SessionSummary {
            id: SessionId(row.get(0)),
            user_id: UserId(row.get(1)),
            user_email: row.get(2),
            created_at: row.get(3),
            touched_at: row.get(4),
            expires_at: row.get(5),
            revoked_at: row.get(6),
        })
        .collect();

    let next_cursor = has_more
        .then(|| sessions.last().map(|s| make_cursor(&s.created_at, &s.id.0)))
        .flatten();

    Ok((sessions, next_cursor))
}

/// Revokes a session by ID.
pub async fn revoke_session_by_id(db: &AnkhDb, id: SessionId) -> Result<()> {
    let updated = db
        .client
        .execute(
            "UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP
         WHERE id = $1 AND revoked_at IS NULL",
            &[&id.0],
        )
        .await?;

    if updated == 0 {
        return Err(Error::SessionMissing(id.to_string()));
    }

    Ok(())
}
