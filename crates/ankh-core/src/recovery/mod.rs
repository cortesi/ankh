//! Single-use recovery codes and their two distinct confirmation flows.

#[cfg(test)]
mod tests;
mod ticket;

use ankh_db::{Session, UserId, hash_secret};
pub use ticket::RecoveryStart;
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::{Accounts, Error, Result, authorize, methods};

/// Number of independent single-use codes offered per set.
const CODE_COUNT: usize = 10;

/// Return the display set and the only values suitable for storage.
pub(crate) fn generate() -> (Vec<String>, Vec<String>) {
    let codes: Vec<_> = (0..CODE_COUNT)
        .map(|_| Uuid::new_v4().to_string())
        .collect();
    let digests = codes.iter().map(|code| hash_secret(code)).collect();
    (codes, digests)
}

/// Install an acknowledged set under the user lock. Invalidate any other
/// outstanding preparations so no stale confirmation can overwrite it.
pub(crate) async fn activate(tx: &Transaction<'_>, user: UserId, digests: &[String]) -> Result<()> {
    if digests.len() != CODE_COUNT {
        return Err(Error::Stale);
    }
    for query in [
        "DELETE FROM recovery_tickets WHERE user_id=$1",
        "DELETE FROM pending_recovery_codes WHERE user_id=$1",
        "DELETE FROM recovery_codes WHERE user_id=$1",
    ] {
        tx.execute(query, &[&user.0]).await?;
    }
    tx.execute(
        "INSERT INTO recovery_codes(user_id,digest) SELECT $1,unnest($2::text[])",
        &[&user.0, &digests],
    )
    .await?;
    Ok(())
}

/// Exclude reservations. Callers that make a decision must hold the user lock.
pub(crate) async fn available(tx: &Transaction<'_>, user: UserId) -> Result<i64> {
    Ok(tx
        .query_one(
            "SELECT count(*) FROM recovery_codes c WHERE c.user_id=$1
         AND NOT EXISTS (SELECT FROM recovery_tickets t JOIN users u ON t.user_id=u.id
            WHERE t.user_id=c.user_id AND t.code_digest=c.digest
              AND t.revision=u.credential_revision AND t.expires_at>clock_timestamp())",
            &[&user.0],
        )
        .await?
        .get(0))
}

/// Consume in the transaction performing the authorized change. Only closure
/// and replacement can spend the last usable code through this path.
pub(crate) async fn consume(
    tx: &Transaction<'_>,
    user: UserId,
    code: &str,
    allow_last: bool,
) -> Result<()> {
    if !allow_last && available(tx, user).await? <= 1 {
        return Err(Error::LastCode);
    }
    if tx
        .execute(
            "DELETE FROM recovery_codes c WHERE c.user_id=$1 AND c.digest=$2
         AND NOT EXISTS (SELECT FROM recovery_tickets t JOIN users u ON t.user_id=u.id
            WHERE t.user_id=c.user_id AND t.code_digest=c.digest
              AND t.revision=u.credential_revision AND t.expires_at>clock_timestamp())",
            &[&user.0, &hash_secret(code.trim())],
        )
        .await?
        != 1
    {
        return Err(Error::Token);
    }
    Ok(())
}

impl Accounts {
    /// Prepare codes for display once. Return the confirmation ID and plaintext
    /// codes.
    pub async fn prepare_recovery_codes(&self, session: &Session) -> Result<(String, Vec<String>)> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize(&tx, session, false).await?;
        let (codes, pending) = generate();
        let id = Uuid::new_v4().to_string();
        let count = tx.execute(
            "INSERT INTO pending_recovery_codes(user_id,session_id,digest,revision,pending,expires_at)
                SELECT id,$2,$3,credential_revision,$4,clock_timestamp()+interval '10 minutes'
                FROM users WHERE id=$1 AND kind='person' AND verified_at IS NOT NULL
             ON CONFLICT (user_id) DO UPDATE SET
                session_id=EXCLUDED.session_id,digest=EXCLUDED.digest,revision=EXCLUDED.revision,
                pending=EXCLUDED.pending,expires_at=EXCLUDED.expires_at",
            &[&user.id.0,&session.id.0,&hash_secret(&id),&pending],
        ).await?;
        if count != 1 {
            return Err(Error::Unauthorized);
        }
        tx.commit().await?;
        Ok((id, codes))
    }

    /// A confirmation applies to exactly one preparation in this session.
    pub async fn confirm_recovery_codes(
        &self,
        session: &Session,
        set_id: &str,
        code: Option<&str>,
        acknowledged: bool,
    ) -> Result<()> {
        if !acknowledged {
            return Err(Error::Invalid("save and confirm recovery codes"));
        }
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = methods::authorize_change(&tx, session, code, true).await?;
        let pending: Vec<String> = tx
            .query_opt(
                "DELETE FROM pending_recovery_codes p USING users u
             WHERE p.user_id=u.id AND p.user_id=$1 AND p.session_id=$2 AND p.digest=$3
             AND p.revision=u.credential_revision AND p.expires_at>clock_timestamp()
             RETURNING p.pending",
                &[&user.id.0, &session.id.0, &hash_secret(set_id)],
            )
            .await?
            .ok_or(Error::Stale)?
            .get(0);
        activate(&tx, user.id, &pending).await?;
        self.method_changed_in(&tx, user.id, "user.replace_recovery_codes")
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
