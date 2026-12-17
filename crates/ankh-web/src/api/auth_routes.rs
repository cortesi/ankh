//! Auth handlers for `/api/v1`.

use std::time::Duration;

use ankh_db::{
    AnkhDb, Error, Session,
    actions::{Action, OrgInvitation},
};
use ankh_types::{
    AuthMeResponse, ForgotPasswordRequest, LoginRequest, PendingInvitation, ResetPasswordRequest,
    SignupAnswer, SignupRequest, ValidateResetTokenRequest, ValidateResetTokenResponse,
    VerificationRequest, VerificationStatus, VerifyEmailRequest, VerifyEmailResponse,
    WaitlistStatusResponse,
};
use axum::{
    Extension, Json,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
};
use uuid::Uuid;

use super::{ApiError, sensitive::AccountSession};
use crate::{
    AnkhWebState, AuthSession, CookieConfig, RequireSession,
    api::ApiResult,
    auth::{
        SET_COOKIE_HEADER, current_session_id, session_clear_cookie_header, session_cookie_header,
        session_set_cookie_header,
    },
    services::auth,
};

/// Create a session-backed account and return the current user.
pub async fn signup(
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
    Json(request): Json<SignupRequest>,
) -> ApiResult<impl IntoResponse> {
    let pending = match &request.org_invite_token {
        Some(id) => Some(invitation(&state, &headers, id.clone()).await?),
        None => None,
    };
    let auth = auth::signup(&state, request, pending).await?;
    Ok((
        [(
            SET_COOKIE_HEADER,
            session_set_cookie_header(auth.session_id.as_str(), &state.config().cookie),
        )],
        Json(auth.user),
    ))
}

/// Authenticate a user and set the session cookie.
pub async fn login(
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<LoginRequest>,
) -> ApiResult<impl IntoResponse> {
    let auth = auth::login(&state, request.email, request.password).await?;
    Ok((
        [(
            SET_COOKIE_HEADER,
            session_set_cookie_header(auth.session_id.as_str(), &state.config().cookie),
        )],
        Json(auth.user),
    ))
}

/// Clear the current session cookie.
pub async fn logout(
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    if headers.contains_key("x-ankh-user") {
        let id = current_session_id(&headers, &state.config().cookie)
            .ok_or_else(|| ApiError::unauthorized("Sign in first"))?;
        let session = connect(&state)
            .await?
            .get_session(&id)
            .await
            .map_err(|error| action_error(&error))?;
        check_displayed_user(&headers, &session)?;
    }
    auth::logout(&state, current_session_id(&headers, &state.config().cookie)).await?;
    Ok((
        [(
            SET_COOKIE_HEADER,
            session_clear_cookie_header(&state.config().cookie),
        )],
        Json(()),
    ))
}

/// Return the current authenticated user, if any.
pub async fn me(
    Extension(state): Extension<AnkhWebState>,
    AuthSession(session): AuthSession,
) -> ApiResult<Json<AuthMeResponse>> {
    let user = auth::get_current_user(&state, session).await?;
    Ok(Json(AuthMeResponse { user }))
}

/// Report whether waitlist mode is enabled.
pub async fn waitlist_status(
    Extension(state): Extension<AnkhWebState>,
) -> ApiResult<Json<WaitlistStatusResponse>> {
    Ok(Json(auth::waitlist_status(&state).await?))
}

/// Report the current delivery attempt without exposing job or link
/// identifiers.
pub async fn verification_status(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
) -> ApiResult<Json<VerificationStatus>> {
    Ok(Json(state.accounts().verification_status(&session).await?))
}

/// Consume an email verification token.
pub async fn verify_email(
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
    Json(request): Json<VerifyEmailRequest>,
) -> ApiResult<Json<VerifyEmailResponse>> {
    let pending = request
        .request
        .as_deref()
        .and_then(|id| action(&state, &headers, id).ok());
    let cookie = current_session_id(&headers, &state.config().cookie);
    let result = state
        .accounts()
        .verify_browser_email(&request.token, cookie.as_deref(), pending.as_ref())
        .await?;
    Ok(Json(result))
}

/// Resend the verification email for the current session. A waitlisted
/// account can resend.
pub async fn resend_verification(
    Extension(state): Extension<AnkhWebState>,
    RequireSession(session): RequireSession,
    headers: HeaderMap,
) -> ApiResult<Json<()>> {
    check_displayed_user(&headers, &session)?;
    auth::resend_verification(&state, &session).await?;
    Ok(Json(()))
}

/// Request a password reset email.
pub async fn forgot_password(
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<ForgotPasswordRequest>,
) -> ApiResult<Json<()>> {
    auth::request_password_reset(&state, request.email).await?;
    Ok(Json(()))
}

/// Check whether a password reset token is still valid.
pub async fn validate_reset_token(
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<ValidateResetTokenRequest>,
) -> ApiResult<Json<ValidateResetTokenResponse>> {
    let valid = auth::validate_reset_token(&state, request.token).await?;
    Ok(Json(ValidateResetTokenResponse { valid }))
}

/// Reset the password for the supplied token and clear any active session.
pub async fn reset_password(
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<ResetPasswordRequest>,
) -> ApiResult<impl IntoResponse> {
    auth::reset_password(&state, request.token, request.new_password).await?;
    Ok((
        [(
            SET_COOKIE_HEADER,
            session_clear_cookie_header(&state.config().cookie),
        )],
        Json(()),
    ))
}

/// Reject a stale browser form after an account switch in another tab.
fn check_displayed_user(headers: &HeaderMap, session: &Session) -> ApiResult<()> {
    if headers
        .get("x-ankh-user")
        .is_some_and(|id| id.as_bytes() != session.user_id.to_string().as_bytes())
    {
        return Err(ApiError::conflict(
            "Your account changed. Reload this page.",
        ));
    }
    Ok(())
}

/// Show the signed-in user's current waitlist answer.
pub async fn signup_answer(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
) -> ApiResult<Json<SignupAnswer>> {
    Ok(Json(auth::signup_answer(&state, &session).await?))
}

/// Replace or clear the answer to the current question.
pub async fn save_signup_answer(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Json(request): Json<SignupAnswer>,
) -> ApiResult<StatusCode> {
    auth::save_signup_answer(&state, &session, request).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Return a retryable response if the account database is unavailable.
pub(super) async fn connect(state: &AnkhWebState) -> ApiResult<AnkhDb> {
    state
        .db_pool()
        .get()
        .await
        .map_err(|_| ApiError::service_unavailable("Try again shortly"))
}

/// Hide action and credential details in public errors.
pub(super) fn action_error(error: &Error) -> ApiError {
    match error {
        Error::InvalidCredentials | Error::SessionMissing(_) => {
            ApiError::bad_request("Invalid or expired request. Start again.")
        }
        Error::DeviceSessionLimitReached(_) => ApiError::conflict("Device session limit reached"),
        _ => ApiError::internal("Could not process request"),
    }
}

/// Scope each action to its own cookie so two tabs can continue independently.
fn binding_cookie(state: &AnkhWebState, id: Uuid) -> CookieConfig {
    let secure = state.config().cookie.secure;
    let prefix = if secure { "__Host-" } else { "" };
    CookieConfig {
        session_cookie_name: format!("{prefix}ankh_action_{id}"),
        secure,
    }
}

/// Issue an opaque request ID and a separate, short-lived browser secret.
pub(super) fn new_action(state: &AnkhWebState) -> ApiResult<(Action, String, HeaderValue)> {
    state.rate_limiters().check_action_start()?;
    let id = Uuid::new_v4();
    let binding = Uuid::new_v4().to_string();
    let config = binding_cookie(state, id);
    let cookie = session_cookie_header(&binding, &config, Duration::from_secs(900));
    Ok((
        Action::new(id, state.origin(), &binding),
        id.to_string(),
        cookie,
    ))
}

/// Require the original browser binding before resolving a request ID.
pub(super) fn action(state: &AnkhWebState, headers: &HeaderMap, id: &str) -> ApiResult<Action> {
    let id = Uuid::parse_str(id).map_err(|_| ApiError::bad_request("Invalid request"))?;
    let binding = current_session_id(headers, &binding_cookie(state, id))
        .ok_or_else(|| ApiError::forbidden("Open this request in the original browser"))?;
    Ok(Action::new(id, state.origin(), &binding))
}

/// Replace the secret from the invitation email with a short-lived reference.
pub async fn begin_invite(
    Extension(state): Extension<AnkhWebState>,
    Json(input): Json<VerificationRequest>,
) -> ApiResult<impl IntoResponse> {
    if !state.config().organizations.accepts_invites() || input.token.len() > 512 {
        return Err(ApiError::bad_request("Invalid invitation"));
    }
    let (action, request, cookie) = new_action(&state)?;
    action
        .begin_invitation(&connect(&state).await?, &input.token)
        .await
        .map_err(|error| action_error(&error))?;
    Ok((
        [(SET_COOKIE_HEADER, cookie)],
        Json(PendingInvitation { request }),
    ))
}

/// Resolve a pending organization invitation for display, acceptance or signup.
pub(super) async fn invitation(
    state: &AnkhWebState,
    headers: &HeaderMap,
    id: String,
) -> ApiResult<OrgInvitation> {
    if !state.config().organizations.accepts_invites() {
        return Err(ApiError::bad_request("Invitations are unavailable"));
    }
    action(state, headers, &id)?
        .invitation(&connect(state).await?)
        .await
        .map_err(|error| action_error(&error))
}
