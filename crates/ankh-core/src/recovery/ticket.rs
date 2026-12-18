//! A ticket reserves one code without granting a browser session.

use ankh_constants::DEFAULT_SESSION_TTL;
use ankh_db::{
    UserId, UserRef, hash_secret,
    jobs::{self, Purpose},
    operations,
};
use tokio_postgres::Transaction;
use uuid::Uuid;

use super::{activate, generate};
use crate::{Accounts, Error, Result, Revocation, SignIn, validate_password};

/// The transport must keep the raw ticket in an HttpOnly cookie only.
pub struct RecoveryStart {
    /// Restricted to cancellation or completion. Never log this value.
    pub ticket: String,
    /// Authorities available for removal.
    pub providers: Vec<String>,
    /// One-time display of the pending replacement set.
    pub codes: Vec<String>,
}

/// Combine attempts across username and email. The transport also limits
/// attempts by source and normalized identifier, even for unknown accounts.
async fn admit(tx: &Transaction<'_>, user: UserId) -> Result<bool> {
    Ok(tx.execute(
        "INSERT INTO recovery_attempts AS a (user_id,attempts,expires_at)
         VALUES ($1,1,clock_timestamp()+interval '10 minutes')
         ON CONFLICT (user_id) DO UPDATE SET
             attempts=CASE WHEN a.expires_at<=clock_timestamp() THEN 1 ELSE a.attempts+1 END,
             expires_at=CASE WHEN a.expires_at<=clock_timestamp() THEN EXCLUDED.expires_at ELSE a.expires_at END
         WHERE a.attempts<5 OR a.expires_at<=clock_timestamp()",
        &[&user.0],
    ).await? == 1)
}

impl Accounts {
    /// Reserve one valid code for ten minutes. All ordinary refusals are
    /// identical.
    pub async fn start_recovery(&self, identifier: &str, code: &str) -> Result<RecoveryStart> {
        let identifier = identifier.trim().to_lowercase();
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let row = tx.query_opt(
            "SELECT u.id,u.credential_revision FROM users u JOIN namespaces n ON n.id=u.namespace_id
             WHERE u.kind='person' AND u.verified_at IS NOT NULL AND u.suspended_at IS NULL
             AND CASE WHEN $2 THEN u.email=$1 ELSE n.name=$1 END FOR UPDATE OF u",
            &[&identifier,&identifier.contains('@')],
        ).await?.ok_or(Error::Token)?;
        let user = UserId(row.get(0));
        let revision: i64 = row.get(1);
        if !admit(&tx, user).await? {
            return Err(Error::Token);
        }
        let ticket = Uuid::new_v4().to_string();
        let (codes, pending) = generate();
        let reserved = tx.execute(
            "INSERT INTO recovery_tickets AS t (user_id,digest,code_digest,revision,pending,expires_at)
             SELECT user_id,$2,digest,$4,$5,clock_timestamp()+interval '10 minutes'
             FROM recovery_codes WHERE user_id=$1 AND digest=$3
             ON CONFLICT (user_id) DO UPDATE SET
                digest=EXCLUDED.digest,code_digest=EXCLUDED.code_digest,revision=EXCLUDED.revision,
                pending=EXCLUDED.pending,expires_at=EXCLUDED.expires_at
             WHERE t.expires_at<=clock_timestamp() OR t.revision<>EXCLUDED.revision",
            &[&user.0,&hash_secret(&ticket),&hash_secret(code.trim()),&revision,&pending],
        ).await?;
        if reserved != 1 {
            // A failed attempt must still count against the account budget.
            tx.commit().await?;
            return Err(Error::Token);
        }
        let providers = tx
            .query(
                "SELECT authority FROM external_identities WHERE user_id=$1 ORDER BY authority",
                &[&user.0],
            )
            .await?
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        tx.commit().await?;
        Ok(RecoveryStart {
            ticket,
            providers,
            codes,
        })
    }

    /// Release the reservation without consuming the code. Cancellation is
    /// idempotent.
    pub async fn cancel_recovery(&self, ticket: &str) -> Result<()> {
        self.pool
            .get()
            .await?
            .client()
            .execute(
                "DELETE FROM recovery_tickets WHERE digest=$1",
                &[&hash_secret(ticket)],
            )
            .await?;
        Ok(())
    }

    /// Atomically replace credentials, end prior sessions and issue a new
    /// session.
    pub async fn complete_recovery(
        &self,
        ticket: &str,
        password: &str,
        disconnect: &[String],
        acknowledged: bool,
    ) -> Result<(SignIn, Revocation)> {
        if !acknowledged {
            return Err(Error::Invalid("save and confirm recovery codes"));
        }
        validate_password(password).map_err(Error::Invalid)?;
        let digest = hash_secret(ticket);
        // Avoid password hashing for arbitrary input. Recheck after hashing and
        // locking.
        let id = UserId(self.pool.get().await?.client().query_opt(
            "SELECT user_id FROM recovery_tickets WHERE digest=$1 AND expires_at>clock_timestamp()",
            &[&digest],
        ).await?.ok_or(Error::Token)?.get(0));
        let hash = self.pool.config().password_hashing.hash(password).await?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = operations::lock(&tx, UserRef::Id(id))
            .await?
            .ok_or(Error::Token)?;
        let pending: Vec<String> = tx
            .query_opt(
                "DELETE FROM recovery_tickets t USING users u,recovery_codes c
             WHERE t.user_id=$1 AND t.digest=$2 AND t.expires_at>clock_timestamp()
             AND t.user_id=u.id AND t.revision=u.credential_revision
             AND u.kind='person' AND u.verified_at IS NOT NULL AND u.suspended_at IS NULL
             AND c.user_id=t.user_id AND c.digest=t.code_digest RETURNING t.pending",
                &[&id.0, &digest],
            )
            .await?
            .ok_or(Error::Token)?
            .get(0);
        operations::replace_password(&tx, id, &hash).await?;
        let removed = tx
            .execute(
                "DELETE FROM external_identities WHERE user_id=$1 AND authority=ANY($2::text[])",
                &[&id.0, &disconnect],
            )
            .await?;
        if removed != disconnect.len() as u64 {
            return Err(Error::Stale);
        }
        activate(&tx, id, &pending).await?;
        let revoked = self.revoke_in(&tx, id).await?;
        self.audit(&tx, "user.recover", id).await?;
        jobs::enqueue(&tx, Purpose::SecurityNotice, id.0).await?;
        let token = operations::issue_password_session_in(&tx, id, DEFAULT_SESSION_TTL).await?;
        tx.commit().await?;
        Ok((SignIn { user, token }, revoked))
    }
}
