//! Browser-bound contact verification and atomic provider registration.

use ankh_constants::DEFAULT_SESSION_TTL;
use ankh_db::{
    AccountEvent, ProviderKey, hash_secret, issue_provider_session_in, jobs,
    operations::{self, InitialCredential},
    transition,
};
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::{
    Accounts, Error, Registration, Result, SignIn, normalize_email, provider_flow, recovery,
    validate_email,
};

/// The HTTP layer reads the binding from the original browser cookie. The
/// provider and client ID come from the configured registration.
#[derive(Clone, Copy)]
pub struct SignupFlow<'a> {
    /// Pending provider completion.
    pub id: Uuid,
    /// Secret browser binding.
    pub binding: &'a str,
    /// Provider name.
    pub provider: &'a str,
    /// Configured application identifier.
    pub client_id: &'a str,
}

impl SignupFlow<'_> {
    /// Require the initiating browser and client for the pending signup.
    async fn lock(&self, tx: &Transaction<'_>) -> Result<provider_flow::Pending> {
        let pending = provider_flow::lock_signup(tx, self.id, self.binding, self.client_id).await?;
        if pending.provider != self.provider {
            return Err(Error::Token);
        }
        Ok(pending)
    }
}

impl Accounts {
    /// Queue contact verification or private linking instructions. The caller
    /// always receives the same acknowledgment.
    pub async fn provider_contact(&self, flow: SignupFlow<'_>, email: &str) -> Result<()> {
        let email = normalize_email(email);
        validate_email(&email).map_err(Error::Invalid)?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        flow.lock(&tx).await?;
        tx.execute(
            "UPDATE provider_flows SET contact_email=$2, contact_hash=NULL,
                contact_verified=false, signup_codes=NULL, contact_sent_at=NULL,
                contact_job=NULL, contact_user_id=NULL
             WHERE id=$1 AND contact_email IS DISTINCT FROM $2",
            &[&flow.id, &email],
        )
        .await?;
        jobs::enqueue_provider_contact(&tx, flow.id, &email).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Redeem the link in the original browser and show the codes once.
    /// A link preview, even from this browser, cannot perform this operation.
    pub async fn provider_verify(&self, flow: SignupFlow<'_>, token: &str) -> Result<Vec<String>> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        flow.lock(&tx).await?;
        let (codes, digests) = recovery::generate();
        tx.query_opt(
            "UPDATE provider_flows SET contact_hash=NULL, contact_verified=true, signup_codes=$3
             WHERE id=$1 AND contact_hash=$2 AND NOT contact_verified
             AND contact_email IS NOT NULL AND contact_user_id IS NULL
             AND expires_at>clock_timestamp() RETURNING id",
            &[&flow.id, &hash_secret(token), &digests],
        )
        .await?
        .ok_or(Error::Token)?;
        tx.commit().await?;
        Ok(codes)
    }

    /// Use only the verified contact and provider identity held by the server.
    /// Claim them together with the invitation, recovery codes and session.
    pub async fn provider_register(
        &self,
        flow: SignupFlow<'_>,
        mut input: Registration,
        acknowledged: bool,
    ) -> Result<(SignIn, String)> {
        if !acknowledged || !input.request.password.is_empty() {
            return Err(Error::Invalid("Confirm that you saved your recovery codes"));
        }
        let mut db = self.pool.get().await?;
        let mut tx = db.client_mut().transaction().await?;
        let pending = flow.lock(&tx).await?;
        let row = tx
            .query_opt(
                "SELECT contact_email, signup_codes FROM provider_flows WHERE id=$1 AND contact_verified
             AND signup_codes IS NOT NULL AND contact_email IS NOT NULL
             AND expires_at>clock_timestamp()",
                &[&flow.id],
            )
            .await?
            .ok_or(Error::Token)?;
        let email: String = row.get(0);
        let digests: Vec<String> = row.get(1);
        if !input.request.email.is_empty() && normalize_email(&input.request.email) != email {
            return Err(Error::Stale);
        }
        input.request.email = email;
        let key = ProviderKey {
            authority: &pending.authority,
            subject: &pending.subject,
        };
        // A competing signup or link invalidates the pending codes. Roll back
        // any partial enrollment but commit removal of the stale completion.
        let attempt = tx.transaction().await?;
        let mut user = match self
            .enroll(&attempt, input, InitialCredential::External(key))
            .await
        {
            Ok(user) => user,
            Err(Error::Database(
                ankh_db::Error::UserExists(_) | ankh_db::Error::InvalidCredentials,
            )) => {
                attempt.rollback().await?;
                tx.execute("DELETE FROM provider_flows WHERE id=$1", &[&flow.id])
                    .await?;
                tx.commit().await?;
                return Err(Error::Stale);
            }
            Err(error) => return Err(error),
        };
        attempt.commit().await?;
        recovery::activate(&tx, user.id, &digests).await?;
        // Apply the verification transition after the waitlist decision.
        // Product activation triggers see only the intended standing.
        let after = transition(
            user.state,
            AccountEvent::Verify {
                at: operations::now(&tx).await?,
            },
        )?;
        operations::write_state(&tx, &user, after).await?;
        user.state = after;
        user.verified_at = after.verified_at();
        self.audit(&tx, "user.verify", user.id).await?;
        let revision = tx
            .query_one(
                "SELECT credential_revision FROM users WHERE id=$1",
                &[&user.id.0],
            )
            .await?
            .get(0);
        let token =
            issue_provider_session_in(&tx, user.id, revision, key, DEFAULT_SESSION_TTL).await?;
        tx.query_opt(
            "DELETE FROM provider_flows WHERE id=$1 AND expires_at>clock_timestamp() RETURNING id",
            &[&flow.id],
        )
        .await?
        .ok_or(Error::Token)?;
        tx.commit().await?;
        Ok((SignIn { user, token }, pending.destination))
    }
}

#[cfg(test)]
mod tests;
