//! HTTP adapters for account operations. Set cookies only from committed
//! results.

use ankh_core::{Deletion, Error, Registration, Revocation, SignIn};
pub use ankh_core::{normalize_email, validate_email};
use ankh_db::{Session, UserDetail, actions::OrgInvitation};
use ankh_types::{InactiveState, SignupAnswer, SignupRequest, UserInfo, WaitlistStatusResponse};

use crate::{
    api::{ApiError, ApiResult},
    auth::bad_request,
    errors,
    hooks::{DeviceSessionsRevoked, NamespaceDeleted},
    state::AnkhWebState,
};

impl From<Error> for ApiError {
    fn from(error: Error) -> Self {
        match error {
            Error::Database(ankh_db::Error::InvalidCredentials) => {
                Self::unauthorized(errors::INVALID_CREDENTIALS)
            }
            Error::Database(ankh_db::Error::PasswordBusy | ankh_db::Error::Pool(_)) => {
                Self::service_unavailable("Please try again shortly")
            }
            Error::Database(ankh_db::Error::UserExists(_)) => {
                Self::conflict(errors::ACCOUNT_EXISTS)
            }
            Error::Database(ankh_db::Error::NamespaceExists(_)) => {
                Self::conflict(errors::USERNAME_TAKEN)
            }
            Error::Database(ankh_db::Error::InvalidNamespaceName(msg)) | Error::Invalid(msg) => {
                Self::bad_request(msg)
            }
            Error::Missing => Self::not_found("Resource not found"),
            Error::Token => Self::bad_request(errors::INVALID_TOKEN),
            Error::Invite => Self::bad_request(errors::INVALID_INVITE),
            Error::OrgInvite => Self::bad_request(errors::INVALID_ORG_INVITE),
            Error::Cooldown => Self::too_many_requests(errors::RESEND_TOO_SOON),
            Error::ReauthRequired => Self::reauth_required("Confirm your identity to continue"),
            Error::LastCode => Self::last_code(),
            Error::Suspended => Self::inactive(InactiveState::Suspended),
            Error::Unauthorized => Self::unauthorized(errors::UNAUTHORIZED),
            Error::Owner | Error::Stale | Error::Refused(_) => Self::conflict(error.to_string()),
            _ => Self::internal(error.to_string()),
        }
    }
}

/// An authenticated identity and the cookie to issue.
pub struct AuthSuccess {
    /// Public account details.
    pub user: UserInfo,
    /// New browser session token.
    pub session_id: String,
}

impl From<SignIn> for AuthSuccess {
    fn from(result: SignIn) -> Self {
        Self {
            user: user_info(result.user),
            session_id: result.token,
        }
    }
}

/// Validate transport limits and register the account.
pub async fn signup(
    state: &AnkhWebState,
    mut request: SignupRequest,
    invitation: Option<OrgInvitation>,
) -> ApiResult<AuthSuccess> {
    validate_username(&request.username, state.db_pool().name_policy()).map_err(bad_request)?;
    let email = normalize_email(&request.email);
    validate_email(&email).map_err(bad_request)?;
    state.rate_limiters().check_signup(&email)?;
    // The HTTP field carries the browser action ID. Only the resolved action
    // supplies the invitation digest to the registration transaction.
    if invitation.is_some() {
        request.org_invite_token = None;
    }
    Ok(state
        .accounts()
        .register(Registration {
            request,
            invitation,
        })
        .await?
        .into())
}

/// Authenticate a bounded identifier and return the cookie after commit.
pub async fn login(
    state: &AnkhWebState,
    email: String,
    password: String,
) -> ApiResult<AuthSuccess> {
    let identifier = login_identifier(state, &email)?;
    Ok(state
        .accounts()
        .authenticate(&identifier, &password)
        .await?
        .into())
}

/// Browser and installed device clients share the same login limits.
pub fn login_identifier(state: &AnkhWebState, email: &str) -> ApiResult<String> {
    if email.len() > 512 {
        return Err(bad_request(errors::INVALID_EMAIL));
    }
    let identifier = normalize_email(email);
    if identifier.contains('@') {
        validate_email(&identifier).map_err(bad_request)?;
    }
    state.rate_limiters().check_login(&identifier)?;
    Ok(identifier)
}

/// Project the account consistently for signup, login and current-session
/// queries.
pub fn user_info(user: UserDetail) -> UserInfo {
    UserInfo {
        id: user.id.to_string(),
        username: user.username,
        email: user.email,
        state: user.state.kind(),
    }
}

/// Clear the current session and revoke the server-side state.
pub async fn logout(state: &AnkhWebState, session_id: Option<String>) -> ApiResult<()> {
    let Some(session_id) = session_id else {
        return Ok(());
    };
    let db = state.db_pool().get().await.map_err(Error::from)?;
    match db.delete_session(&session_id).await {
        Ok(()) | Err(ankh_db::Error::SessionMissing(_)) => Ok(()),
        Err(err) => Err(Error::from(err).into()),
    }
}

/// Resolve the authenticated account by UUID.
pub async fn get_current_user(
    state: &AnkhWebState,
    session: Option<Session>,
) -> ApiResult<Option<UserInfo>> {
    let Some(session) = session else {
        return Ok(None);
    };
    let db = state.db_pool().get().await.map_err(Error::from)?;
    match db.get_user_by_id(session.user_id).await {
        Ok(user) if !user.state.is_suspended() && user.email == session.email => {
            Ok(Some(user_info(user)))
        }
        Ok(_) | Err(ankh_db::Error::UserMissing(_)) => Ok(None),
        Err(err) => Err(Error::from(err).into()),
    }
}

/// Return the current signup policy.
pub async fn waitlist_status(state: &AnkhWebState) -> ApiResult<WaitlistStatusResponse> {
    Ok(state.accounts().waitlist_status().await?)
}

/// Return the authenticated owner's answer.
pub async fn signup_answer(state: &AnkhWebState, session: &Session) -> ApiResult<SignupAnswer> {
    Ok(state.accounts().signup_answer(session).await?)
}

/// Save or clear the authenticated owner's answer.
pub async fn save_signup_answer(
    state: &AnkhWebState,
    session: &Session,
    answer: SignupAnswer,
) -> ApiResult<()> {
    Ok(state
        .accounts()
        .save_signup_answer(session, &answer)
        .await?)
}

/// Queue a replacement request when verification is still required.
pub async fn resend_verification(state: &AnkhWebState, session: &Session) -> ApiResult<()> {
    state.accounts().resend_verification(session).await?;
    Ok(())
}

/// Keep the public response independent of account existence and mail
/// availability.
pub async fn request_password_reset(state: &AnkhWebState, email: String) -> ApiResult<()> {
    let email = normalize_email(&email);
    validate_email(&email).map_err(bad_request)?;
    state.rate_limiters().check_password_reset(&email)?;
    if state
        .accounts()
        .request_password_reset(&email)
        .await
        .is_err()
    {
        tracing::warn!("failed to queue account recovery");
    }
    Ok(())
}

/// Validate a password reset token without consuming it.
pub async fn validate_reset_token(state: &AnkhWebState, token: String) -> ApiResult<bool> {
    Ok(state.accounts().validate_reset_token(&token).await?)
}

/// Replace the password and notify optional listeners only after commit.
pub async fn reset_password(
    state: &AnkhWebState,
    token: String,
    new_password: String,
) -> ApiResult<()> {
    let revoked = state
        .accounts()
        .reset_password(&token, &new_password)
        .await?;
    dispatch_revocation(state, revoked).await;
    Ok(())
}

/// Map username syntax and configured reservations to signup messages.
pub fn validate_username(
    username: &str,
    policy: &ankh_names::NamePolicy,
) -> Result<(), &'static str> {
    ankh_names::validate_name_format(username).map_err(|_| errors::INVALID_USERNAME)?;
    policy
        .validate_namespace_name(username)
        .map_err(|_| errors::RESERVED_USERNAME)
}

/// Dispatch optional device notifications with their original namespace
/// targets.
pub async fn dispatch_revocation(state: &AnkhWebState, revoked: Revocation) {
    if revoked.session_ids.is_empty() {
        return;
    }
    let payload = DeviceSessionsRevoked {
        user_id: revoked.user_id,
        session_ids: revoked.session_ids,
        namespaces: revoked.namespaces,
    };
    if let Err(error) = state.hooks().on_device_sessions_revoked(payload).await {
        state.record_hook_failure("on_device_sessions_revoked", error);
    }
}

/// Notify optional listeners after either form of account deletion.
pub async fn dispatch_deletion(state: &AnkhWebState, deleted: Deletion) {
    dispatch_revocation(state, deleted.revocation).await;
    let payload = NamespaceDeleted {
        namespace_id: deleted.namespace.id,
        namespace: deleted.namespace.name,
    };
    if let Err(error) = state.hooks().on_namespaces_deleted(vec![payload]).await {
        state.record_hook_failure("on_namespaces_deleted", error);
    }
}
