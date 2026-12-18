//! Revalidate browser, purpose, client and account under lock before use.

use ankh_db::{ProviderKey, Session, SessionId, hash_secret};
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

use super::{check_session, owner};
use crate::{
    Accounts, Error, Result,
    provider_adapter::Adapter,
    rollout::{self, Action},
};

/// Display fields. No verified subject or binding secret leaves the server.
pub struct Details {
    /// Provider name.
    pub provider: String,
    /// Local return path.
    pub destination: String,
    /// Intent supplied when starting the exchange.
    pub intent: String,
    /// Contact hint only.
    pub email: Option<String>,
    /// Username hint only.
    pub username: Option<String>,
    /// Requested session or device for a revocation.
    pub target: Option<String>,
}

/// Verified identity for registration. Consumed in the signup transaction.
pub struct Pending {
    /// Stable authority.
    pub authority: String,
    /// Case-sensitive external account ID.
    pub subject: String,
    /// Adapter name.
    pub provider: String,
    /// Local return path.
    pub destination: String,
}

/// Lock the account first, then its pending result. Recheck expiry after waits.
async fn lock_pending(
    tx: &Transaction<'_>,
    id: Uuid,
    binding: &str,
    session: Option<&Session>,
    intent: &str,
) -> Result<Row> {
    let row = tx
        .query_opt(
            "SELECT * FROM provider_flows WHERE id=$1 AND binding_hash=$2 AND intent=$3
         AND subject IS NOT NULL AND state_hash IS NULL AND expires_at>clock_timestamp()",
            &[&id, &hash_secret(binding), &intent],
        )
        .await?
        .ok_or(Error::Token)?;
    check_session(tx, &row, session).await?;
    let operation = match intent {
        "signup" => Action::Signup,
        "link" => Action::Link,
        "revoke" => Action::SignIn,
        _ => return Err(Error::Token),
    };
    rollout::check_hashed(
        tx,
        row.get("provider"),
        operation,
        session.map(|s| s.user_id),
        row.get("invite_hash"),
        row.get("subject"),
    )
    .await?;
    // Admin changes lock the rollout row before deleting pending records.
    // Recheck the session selector after a competing password rotation.
    tx.query_opt(
        "SELECT FROM provider_flows WHERE id=$1 AND expires_at>clock_timestamp()
                   AND session_id IS NOT DISTINCT FROM $2 FOR UPDATE",
        &[&id, &session.map(|s| s.id.0)],
    )
    .await?
    .ok_or(Error::Token)?;
    Ok(row)
}

/// Check a signup ticket before contact verification or atomic registration.
pub async fn lock_signup(
    tx: &Transaction<'_>,
    id: Uuid,
    binding: &str,
    client_id: &str,
) -> Result<Pending> {
    let row = lock_pending(tx, id, binding, None, "signup").await?;
    if row.get::<_, &str>("client_id") != client_id {
        return Err(Error::Token);
    }
    Ok(Pending {
        authority: row.get("authority"),
        subject: row.get("subject"),
        provider: row.get("provider"),
        destination: row.get("destination"),
    })
}

/// Carry only the selected link through successful password reauthentication.
pub async fn rebind_link(
    tx: &Transaction<'_>,
    session: &Session,
    id: Uuid,
    binding: &str,
    new_session: SessionId,
) -> Result<()> {
    lock_pending(tx, id, binding, Some(session), "link").await?;
    tx.query_opt(
        "UPDATE provider_flows SET session_id=$2 WHERE id=$1
                  AND expires_at>clock_timestamp() RETURNING id",
        &[&id, &new_session.0],
    )
    .await?
    .ok_or(Error::Token)?;
    Ok(())
}

/// A challenge can authorize only the originally selected revocation.
pub async fn consume_revocation(
    tx: &Transaction<'_>,
    session: &Session,
    id: Uuid,
    binding: &str,
    target: &str,
) -> Result<()> {
    let row = lock_pending(tx, id, binding, Some(session), "revoke").await?;
    let key = ProviderKey {
        authority: row.get("authority"),
        subject: row.get("subject"),
    };
    if row.get::<_, Option<&str>>("target") != Some(target)
        || owner(tx, key).await? != Some(session.user_id)
    {
        return Err(Error::Token);
    }
    consume(tx, id).await
}

/// Final expiry check in the same transaction as the protected operation.
async fn consume(tx: &Transaction<'_>, id: Uuid) -> Result<()> {
    tx.query_opt(
        "DELETE FROM provider_flows WHERE id=$1 AND expires_at>clock_timestamp()
                  RETURNING id",
        &[&id],
    )
    .await?
    .ok_or(Error::Token)?;
    Ok(())
}

impl Accounts {
    /// Read display hints only from a verified exchange in this browser.
    pub async fn pending_provider(
        &self,
        id: Uuid,
        binding: &str,
        session: Option<&Session>,
    ) -> Result<Details> {
        let row = self
            .pool
            .get()
            .await?
            .client()
            .query_opt(
                "SELECT provider,destination,intent,email_hint,username_hint,target
             FROM provider_flows WHERE id=$1 AND binding_hash=$2 AND subject IS NOT NULL
             AND state_hash IS NULL AND expires_at>clock_timestamp()
             AND session_id IS NOT DISTINCT FROM $3 AND user_id IS NOT DISTINCT FROM $4",
                &[
                    &id,
                    &hash_secret(binding),
                    &session.map(|s| s.id.0),
                    &session.map(|s| s.user_id.0),
                ],
            )
            .await?
            .ok_or(Error::Token)?;
        Ok(Details {
            provider: row.get("provider"),
            destination: row.get("destination"),
            intent: row.get("intent"),
            email: row.get("email_hint"),
            username: row.get("username_hint"),
            target: row.get("target"),
        })
    }

    /// Require fresh password proof or consume a recovery code at confirmation.
    pub async fn complete_link(
        &self,
        adapter: &Adapter,
        session: &Session,
        id: Uuid,
        binding: &str,
        code: Option<&str>,
    ) -> Result<()> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let row = lock_pending(&tx, id, binding, Some(session), "link").await?;
        if row.get::<_, &str>("provider") != adapter.provider()
            || row.get::<_, &str>("client_id") != adapter.client_id()
            || row.get::<_, &str>("callback") != adapter.callback()
        {
            return Err(Error::Token);
        }
        self.link_provider_in(
            &tx,
            session,
            row.get("credential_revision"),
            row.get("authority"),
            row.get("subject"),
            code,
        )
        .await?;
        consume(&tx, id).await?;
        tx.commit().await?;
        Ok(())
    }
}
