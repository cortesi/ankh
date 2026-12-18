//! Authenticate outside locks. Recheck identity and proof under the account
//! lock.

use ankh_constants::{DEFAULT_SESSION_TTL, VERIFICATION_RESEND_COOLDOWN};
use ankh_db::{
    AccountChange, AccountEvent, AccountState, Session, SessionId, UserDetail, UserId, UserRef,
    actions::Action,
    jobs::{self, Purpose},
    operations, topics, transition,
};
use ankh_types::{VerificationStatus, VerifyEmailResponse};
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::{
    Accounts, Error, Result, Revocation, SignIn, authorize,
    methods::{self, RevocationProof},
    normalize_email, provider_flow, validate_email, validate_password,
};

/// Purpose stored in a verification token.
const VERIFY: &str = "email_verification";
/// Purpose stored in a password recovery token.
const RESET: &str = "password_reset";
/// Purpose stored in a new address confirmation.
const EMAIL: &str = "email_change";

/// Check the password and then verify the observed identity under lock.
async fn lock_signin(tx: &Transaction<'_>, proof: operations::PasswordProof) -> Result<UserDetail> {
    let user = operations::lock_proof(tx, proof).await?;
    if user.state.is_suspended() {
        return Err(Error::Suspended);
    }
    Ok(user)
}

/// Every use of a link checks the same revisions and lifetime after the user
/// lock.
async fn redeem(
    tx: &Transaction<'_>,
    user_id: UserId,
    token: &str,
    purpose: &str,
) -> Result<(UserDetail, operations::Consumed)> {
    let user = operations::lock(tx, UserRef::Id(user_id))
        .await?
        .ok_or(Error::Token)?;
    let consumed = operations::consume(tx, user_id, token.trim(), purpose)
        .await?
        .ok_or(Error::Token)?;
    Ok((user, consumed))
}

impl Accounts {
    /// Authenticate a username or email and issue a new browser cookie.
    pub async fn authenticate(&self, identifier: &str, password: &str) -> Result<SignIn> {
        let identifier = identifier.trim().to_lowercase();
        let proof = operations::verify(&self.pool, &identifier, password).await?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = lock_signin(&tx, proof).await?;
        let token =
            operations::issue_password_session_in(&tx, user.id, DEFAULT_SESSION_TTL).await?;
        tx.commit().await?;
        Ok(SignIn { user, token })
    }

    /// Require a live session of the same account and rotate the cookie on
    /// success.
    pub async fn reauthenticate(&self, session: &Session, password: &str) -> Result<String> {
        self.reauthenticate_link(session, password, None).await
    }

    /// Rotate password proof and optionally preserve one bound link
    /// confirmation.
    pub async fn reauthenticate_link(
        &self,
        session: &Session,
        password: &str,
        pending: Option<(Uuid, &str)>,
    ) -> Result<String> {
        let proof = operations::verify(&self.pool, &session.email, password).await?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = lock_signin(&tx, proof).await?;
        if user.id != session.user_id
            || operations::session_proof(&tx, user.id, session.id)
                .await?
                .is_none()
        {
            return Err(Error::Unauthorized);
        }
        let token =
            operations::issue_password_session_in(&tx, user.id, DEFAULT_SESSION_TTL).await?;
        if let Some((id, binding)) = pending {
            let new_id = SessionId(
                tx.query_one(
                    "SELECT id FROM sessions WHERE token_hash=$1 AND user_id=$2",
                    &[&ankh_db::hash_secret(&token), &user.id.0],
                )
                .await?
                .get(0),
            );
            provider_flow::rebind_link(&tx, session, id, binding, new_id).await?;
        }
        operations::remove_session(&tx, user.id, session.id).await?;
        self.audit(&tx, "user.reauthenticate", user.id).await?;
        tx.commit().await?;
        Ok(token)
    }

    /// Return a candidate identity without consuming the link or keeping a
    /// connection.
    async fn owner(&self, token: &str, purpose: &str) -> Result<UserId> {
        operations::token_owner(self.pool.get().await?.client(), token.trim(), purpose)
            .await?
            .ok_or(Error::Token)
    }

    /// Check recovery eligibility without consuming a link.
    pub async fn validate_reset_token(&self, token: &str) -> Result<bool> {
        match self.owner(token, RESET).await {
            Ok(_) => Ok(true),
            Err(Error::Token) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Verify the current contact even if the account is suspended.
    pub async fn verify_email(&self, token: &str) -> Result<AccountChange> {
        let id = self.owner(token, VERIFY).await?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let (user, _) = redeem(&tx, id, token, VERIFY).await?;
        let after = transition(
            user.state,
            AccountEvent::Verify {
                at: operations::now(&tx).await?,
            },
        )?;
        let change = operations::write_state(&tx, &user, after).await?;
        self.audit(&tx, "user.verify", id).await?;
        tx.commit().await?;
        Ok(change)
    }

    /// Commit verification first. An invalid continuation or a failure to
    /// reload the browser session must never turn success into a failed link.
    pub async fn verify_browser_email(
        &self,
        token: &str,
        session_token: Option<&str>,
        action: Option<&Action>,
    ) -> Result<VerifyEmailResponse> {
        let change = self.verify_email(token).await?;
        let Some(cookie) = session_token else {
            return Ok(VerifyEmailResponse::default());
        };
        let Ok(db) = self.pool.get().await else {
            return Ok(VerifyEmailResponse::default());
        };
        let Ok(session) = db.get_session(cookie).await else {
            return Ok(VerifyEmailResponse::default());
        };
        if session.user_id != change.user_id || session.email != change.email {
            return Ok(VerifyEmailResponse::default());
        }
        let next_step = match action {
            Some(action) => action
                .verification_step(&db, &session, self.organization_invites)
                .await
                .unwrap_or_default(),
            None => None,
        };
        Ok(VerifyEmailResponse {
            matched_session: true,
            next_step,
        })
    }

    /// Return the worker outcome and authoritative cooldown for the current
    /// account.
    pub async fn verification_status(&self, session: &Session) -> Result<VerificationStatus> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize(&tx, session, false).await?;
        let status = if user.state.verified_at().is_some() {
            VerificationStatus {
                state: "verified".into(),
                resend_after_seconds: 0,
            }
        } else {
            operations::verification_status(&tx, user.id, VERIFICATION_RESEND_COOLDOWN).await?
        };
        tx.commit().await?;
        Ok(status)
    }

    /// Serialize replacement and cooldown checks with token consumption.
    pub async fn resend_verification(&self, session: &Session) -> Result<Option<Uuid>> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize(&tx, session, false).await?;
        if user.state.verified_at().is_some() {
            return Ok(None);
        }
        if operations::verification_status(&tx, user.id, VERIFICATION_RESEND_COOLDOWN)
            .await?
            .resend_after_seconds
            > 0
        {
            return Err(Error::Cooldown);
        }
        let id = jobs::enqueue(&tx, Purpose::Verify, user.id.0).await?;
        self.audit(&tx, "user.resend_verification", user.id).await?;
        tx.commit().await?;
        Ok(Some(id))
    }

    /// Queue recovery only for accounts that support password recovery.
    pub async fn request_password_reset(&self, email: &str) -> Result<()> {
        let email = normalize_email(email);
        validate_email(&email).map_err(Error::Invalid)?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        if let Some(user) = operations::lock(&tx, UserRef::Email(&email)).await?
            && operations::recoverable(&tx, user.id).await?
        {
            jobs::enqueue(&tx, Purpose::Reset, user.id.0).await?;
            self.audit(&tx, "user.request_reset", user.id).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Commit the password, invalidations, device work and notification
    /// together.
    async fn replace_password(
        &self,
        tx: &Transaction<'_>,
        user: UserId,
        hash: &str,
    ) -> Result<Revocation> {
        if !operations::recoverable(tx, user).await? {
            return Err(Error::Token);
        }
        operations::replace_password(tx, user, hash).await?;
        let revoked = self.revoke_in(tx, user).await?;
        jobs::enqueue(tx, Purpose::PasswordChanged, user.0).await?;
        Ok(revoked)
    }

    /// Redeem a recovery link without granting a browser session.
    pub async fn reset_password(&self, token: &str, password: &str) -> Result<Revocation> {
        validate_password(password).map_err(Error::Invalid)?;
        let id = self.owner(token, RESET).await?;
        let hash = self.pool.config().password_hashing.hash(password).await?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        redeem(&tx, id, token, RESET).await?;
        let revoked = self.replace_password(&tx, id, &hash).await?;
        self.audit(&tx, "user.reset_password", id).await?;
        tx.commit().await?;
        Ok(revoked)
    }

    /// Rotate the current cookie after invalidating every old credential.
    pub async fn change_password(
        &self,
        session: &Session,
        password: &str,
    ) -> Result<(String, Revocation)> {
        self.change_password_with(session, password, None).await
    }

    /// Accept a recovery code instead of recent password proof.
    pub async fn change_password_with(
        &self,
        session: &Session,
        password: &str,
        code: Option<&str>,
    ) -> Result<(String, Revocation)> {
        validate_password(password).map_err(Error::Invalid)?;
        let hash = self.pool.config().password_hashing.hash(password).await?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = methods::authorize_change(&tx, session, code, false).await?;
        let revoked = self.replace_password(&tx, user.id, &hash).await?;
        let token =
            operations::issue_password_session_in(&tx, user.id, DEFAULT_SESSION_TTL).await?;
        self.audit(&tx, "user.change_password", user.id).await?;
        tx.commit().await?;
        Ok((token, revoked))
    }

    /// Keep the current contact until the new address has been confirmed.
    pub async fn request_email_change(&self, session: &Session, address: &str) -> Result<Uuid> {
        self.request_email_change_with(session, address, None).await
    }

    /// Consume code proof when queuing the confirmation.
    pub async fn request_email_change_with(
        &self,
        session: &Session,
        address: &str,
        code: Option<&str>,
    ) -> Result<Uuid> {
        let address = normalize_email(address);
        validate_email(&address).map_err(Error::Invalid)?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = methods::authorize_change(&tx, session, code, false).await?;
        operations::check_available(&tx, &address).await?;
        let id = jobs::enqueue_address(&tx, Purpose::ConfirmEmail, user.id.0, &address).await?;
        self.audit(&tx, "user.request_email_change", user.id)
            .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// End subscriptions at their original addresses and notify the old
    /// address.
    pub async fn confirm_email_change(&self, token: &str) -> Result<Revocation> {
        let id = self.owner(token, EMAIL).await?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        topics::lock_subscriptions_in(&tx, id).await?;
        let (user, proof) = redeem(&tx, id, token, EMAIL).await?;
        if user.state.is_suspended() {
            return Err(Error::Suspended);
        }
        let address = proof.destination.ok_or(Error::Token)?;
        validate_email(&address).map_err(Error::Invalid)?;
        operations::check_available(&tx, &address).await?;
        topics::end_subscriptions_in(&tx, id).await?;
        // The old verification time belongs to the previous address.
        let unverified = AccountState::from_facts(None, user.state.is_waitlisted(), None);
        let verified = transition(
            unverified,
            AccountEvent::Verify {
                at: operations::now(&tx).await?,
            },
        )?;
        operations::write_state(&tx, &user, verified).await?;
        operations::change_address(&tx, id, &address).await?;
        let revoked = self.revoke_in(&tx, id).await?;
        jobs::enqueue_address(&tx, Purpose::EmailChanged, id.0, &user.email).await?;
        self.audit(&tx, "user.change_email", id).await?;
        tx.commit().await?;
        Ok(revoked)
    }

    /// Remove one browser session belonging to the caller.
    pub async fn revoke_web_session(&self, session: &Session, id: SessionId) -> Result<()> {
        self.revoke_web_session_with(session, id, RevocationProof::Password)
            .await
    }

    /// Require targeted proof when removing another browser session.
    pub async fn revoke_web_session_with(
        &self,
        session: &Session,
        id: SessionId,
        proof: RevocationProof<'_>,
    ) -> Result<()> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = if id == session.id {
            authorize(&tx, session, false).await?
        } else {
            methods::authorize_revocation(&tx, session, proof, &format!("web:{}", id.0)).await?
        };
        if !operations::remove_session(&tx, user.id, id).await? {
            return Err(Error::Missing);
        }
        self.audit(&tx, "user.revoke_session", user.id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Sign out all browsers and devices and invalidate pending exchanges.
    pub async fn revoke_all(&self, session: &Session) -> Result<Revocation> {
        self.revoke_all_with(session, RevocationProof::Password)
            .await
    }

    /// Consume proof scoped to global revocation.
    pub async fn revoke_all_with(
        &self,
        session: &Session,
        proof: RevocationProof<'_>,
    ) -> Result<Revocation> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = methods::authorize_revocation(&tx, session, proof, "all").await?;
        let revoked = self.revoke_in(&tx, user.id).await?;
        self.audit(&tx, "user.revoke_all", user.id).await?;
        tx.commit().await?;
        Ok(revoked)
    }
}
