//! Signup, invitation acceptance, and the owner's optional answer.

use std::result;

use ankh_constants::DEFAULT_SESSION_TTL;
pub use ankh_db::password::validate_password;
use ankh_db::{
    AccountEvent, Session, UserDetail, UserRef,
    actions::OrgInvitation,
    hash_secret,
    jobs::{self, Purpose},
    operations::{self, InitialCredential},
    transition,
};
use ankh_types::{SignupAnswer, SignupQuestion, SignupRequest, WaitlistStatusResponse};
use tokio_postgres::Transaction;

use crate::{Accounts, Error, Result, SignIn, authorize};

/// A registration, with an optional validated invitation from the browser.
pub struct Registration {
    /// Supplied username, contact, password and optional answers.
    pub request: SignupRequest,
    /// Browser-bound organization invitation.
    pub invitation: Option<OrgInvitation>,
}

/// Use the same address for account lookup and limiter keys.
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Reject invalid addresses before use as an account key.
pub fn validate_email(email: &str) -> result::Result<(), &'static str> {
    const INVALID: &str = "Invalid email address";
    let email = normalize_email(email);
    let (local, domain) = email.split_once('@').ok_or(INVALID)?;
    if email.len() > 254
        || local.is_empty()
        || local.len() > 64
        || domain.contains('@')
        || !domain.contains('.')
        || domain.split('.').any(str::is_empty)
        || email
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(INVALID);
    }
    Ok(())
}

/// New or edited answers use the configured limit in Unicode code points.
fn validate_answer<'a>(
    question: &SignupQuestion,
    key: Option<&str>,
    answer: &'a str,
) -> Result<&'a str> {
    if key != Some(&question.key) {
        return Err(Error::Stale);
    }
    let answer = answer.trim();
    if question.required && answer.is_empty() {
        return Err(Error::Invalid("An answer is required"));
    }
    if answer.chars().count() > question.limit as usize {
        return Err(Error::Invalid("Answer too long"));
    }
    Ok(answer)
}

/// Treat empty form fields as absent.
fn supplied(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

impl Accounts {
    /// Read the mutable policy when displaying the form.
    pub async fn waitlist_status(&self) -> Result<WaitlistStatusResponse> {
        let waitlist_enabled = self
            .pool
            .get()
            .await?
            .get_app_settings()
            .await?
            .waitlist_enabled;
        let question = if waitlist_enabled {
            self.question.clone()
        } else {
            None
        };
        Ok(WaitlistStatusResponse {
            waitlist_enabled,
            question,
        })
    }

    /// Claim the username, invitation, enrollment, hold, mail and cookie
    /// atomically.
    pub async fn register(&self, input: Registration) -> Result<SignIn> {
        validate_email(&input.request.email).map_err(Error::Invalid)?;
        self.pool
            .name_policy()
            .validate_namespace_name(&input.request.username)
            .map_err(Error::Invalid)?;
        validate_password(&input.request.password).map_err(Error::Invalid)?;
        let hash = self
            .pool
            .config()
            .password_hashing
            .hash(&input.request.password)
            .await?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = self
            .enroll(&tx, input, InitialCredential::Password(&hash))
            .await?;
        jobs::enqueue(&tx, Purpose::Verify, user.id.0).await?;
        let token =
            operations::issue_password_session_in(&tx, user.id, DEFAULT_SESSION_TTL).await?;
        tx.commit().await?;
        Ok(SignIn { user, token })
    }

    /// Both signup paths claim an identity under the same admission policy.
    pub(crate) async fn enroll(
        &self,
        tx: &Transaction<'_>,
        input: Registration,
        credential: InitialCredential<'_>,
    ) -> Result<UserDetail> {
        let Registration {
            request,
            invitation,
        } = input;
        let email = normalize_email(&request.email);
        let invite = supplied(&request.invite_token);
        let org = supplied(&request.org_invite_token);
        if org.is_some() && invitation.is_some() {
            return Err(Error::OrgInvite);
        }
        let digest = org.map(hash_secret).or_else(|| {
            invitation
                .as_ref()
                .map(|action| action.token_digest.clone())
        });
        if digest.is_some() && (!self.organization_invites || invite.is_some()) {
            return Err(Error::OrgInvite);
        }
        let config = self.pool.config();
        let enabled = operations::lock_signup(tx).await?;
        let waitlisted = enabled && digest.is_none() && invite.is_none();
        if let Some(token) = invite
            && !operations::consume_invite(tx, token, &email).await?
        {
            return Err(Error::Invite);
        }
        let id =
            operations::insert_user_in(tx, config, &request.username, &email, credential).await?;
        if let Some(digest) = digest {
            operations::accept_invite_in(tx, digest, id)
                .await
                .map_err(|err| match err {
                    ankh_db::Error::OrgInviteNotFound(_)
                    | ankh_db::Error::OrgInviteExpired(_)
                    | ankh_db::Error::OrgInviteRevoked
                    | ankh_db::Error::OrgInviteAlreadyAccepted
                    | ankh_db::Error::EmailMismatch { .. } => Error::OrgInvite,
                    other => other.into(),
                })?;
            if let Some(action) = invitation {
                action.consume(tx).await.map_err(|_| Error::OrgInvite)?;
            }
        }
        let mut user = operations::lock(tx, UserRef::Id(id))
            .await?
            .ok_or(Error::Missing)?;
        if waitlisted {
            let after = transition(user.state, AccountEvent::Hold)?;
            operations::write_state(tx, &user, after).await?;
            user.state = after;
            if let Some(question) = &self.question {
                let answer = validate_answer(
                    question,
                    request.question_key.as_deref(),
                    request.answer.as_deref().unwrap_or_default(),
                )?;
                operations::save_answer(tx, id, &question.key, answer).await?;
            } else if request.question_key.is_some() || request.answer.is_some() {
                return Err(Error::Stale);
            }
        } else if !enabled && (request.question_key.is_some() || request.answer.is_some()) {
            return Err(Error::Stale);
        }
        self.audit(tx, "user.register", id).await?;
        Ok(user)
    }

    /// Read only the authenticated owner's answer.
    pub async fn signup_answer(&self, session: &Session) -> Result<SignupAnswer> {
        let question = self.question.as_ref().ok_or(Error::Missing)?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize(&tx, session, false).await?;
        let answer = operations::answer(&tx, user.id, &question.key)
            .await?
            .unwrap_or_default();
        tx.commit().await?;
        Ok(SignupAnswer {
            question_key: question.key.clone(),
            answer,
        })
    }

    /// Update or clear the owner's answer, including after release.
    pub async fn save_signup_answer(&self, session: &Session, input: &SignupAnswer) -> Result<()> {
        let question = self.question.as_ref().ok_or(Error::Missing)?;
        let answer = validate_answer(question, Some(&input.question_key), &input.answer)?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize(&tx, session, false).await?;
        if !operations::save_answer(&tx, user.id, &question.key, answer).await? {
            return Err(Error::Stale);
        }
        self.audit(&tx, "signup.answer", user.id).await?;
        tx.commit().await?;
        Ok(())
    }
}
