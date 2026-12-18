//! Browser account controls. Only the cookie selects the acting account.

use ankh_constants::ADMIN_LIST_DEFAULT_LIMIT;
use ankh_db::{Session, SessionStatus};
use ankh_types::{
    ChangeEmailRequest, ChangePasswordRequest, ClosurePreview, ReauthenticateRequest, SessionId,
    UserId, VerificationRequest, WebSessionInfo, WebSessionsResponse,
};
use axum::{
    Extension, Json, Router,
    extract::{FromRequestParts, Path, Query},
    http::{HeaderMap, HeaderValue, Method, StatusCode, request::Parts},
    response::{IntoResponse, Response},
    routing,
};
use serde::Deserialize;
use uuid::Uuid;

use super::{
    providers,
    webmethods::{Proof, code},
};
use crate::{
    AnkhWebState, ApiError, ApiResult, RequireSession,
    auth::{SET_COOKIE_HEADER, session_clear_cookie_header, session_set_cookie_header},
    services::auth::{dispatch_deletion, dispatch_revocation},
};

/// Mount browser session and credential controls under the public API.
pub(super) fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/api/v1/sessions", routing::get(list_sessions))
        .route("/api/v1/sessions/{id}", routing::delete(revoke_session))
        .route("/api/v1/auth/logout-everywhere", routing::post(revoke_all))
        .route("/api/v1/auth/reauthenticate", routing::post(reauthenticate))
        .route(
            "/api/v1/auth/change-password",
            routing::post(change_password),
        )
        .route("/api/v1/auth/change-email", routing::post(change_email))
        .route(
            "/api/v1/auth/confirm-email-change",
            routing::post(confirm_email_change),
        )
        .route(
            "/api/v1/account/closure",
            routing::get(preview_closure).delete(close),
        )
}

/// Match the displayed account on browser writes and scoped reads.
/// Another tab may have replaced the cookie since the page loaded.
pub(super) struct AccountSession(pub Session);

impl<S: Send + Sync> FromRequestParts<S> for AccountSession {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
        let RequireSession(session) = RequireSession::from_request_parts(parts, state).await?;
        // A direct read can omit the display identity. Check it on every
        // paginated panel request to avoid mixing data from two accounts.
        if matches!(parts.method, Method::GET | Method::HEAD)
            && !parts.headers.contains_key("x-ankh-user")
        {
            return Ok(Self(session));
        }
        let mut ids = parts.headers.get_all("x-ankh-user").iter();
        let displayed = ids
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<UserId>().ok());
        if displayed != Some(session.user_id) || ids.next().is_some() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "account_changed",
                "Reload the page to check the signed-in account.",
            ));
        }
        Ok(Self(session))
    }
}

/// Public callers can page through their own live browser sessions only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionQuery {
    /// Opaque cursor from the preceding page.
    cursor: Option<String>,
}

/// Exclude tokens, hashes and contact information from the session list.
async fn list_sessions(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Query(query): Query<SessionQuery>,
) -> ApiResult<Json<WebSessionsResponse>> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|_| ApiError::service_unavailable("Sessions unavailable"))?;
    let (sessions, next_cursor) = db
        .list_sessions(
            ADMIN_LIST_DEFAULT_LIMIT,
            query.cursor.as_deref(),
            Some(session.user_id),
            Some(SessionStatus::Active),
        )
        .await
        .map_err(|err| match err {
            ankh_db::Error::InvalidCursor(_) => ApiError::bad_request("Invalid session cursor"),
            _ => ApiError::internal("Could not list sessions"),
        })?;
    let sessions = sessions
        .into_iter()
        .map(|item| WebSessionInfo {
            id: item.id,
            current: item.id == session.id,
            created_at: item.created_at,
            last_used_at: item.touched_at,
            expires_at: item.expires_at,
        })
        .collect();
    Ok(Json(WebSessionsResponse {
        sessions,
        next_cursor,
    }))
}

/// Return a cookie change only after the account operation commits.
fn cookie_response(cookie: HeaderValue) -> Response {
    (StatusCode::NO_CONTENT, [(SET_COOKIE_HEADER, cookie)]).into_response()
}

/// Revoking another browser session leaves this cookie intact.
async fn revoke_session(
    headers: HeaderMap,
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Path(id): Path<SessionId>,
) -> ApiResult<Response> {
    let proof = Proof::read(&state, &session, &headers)?;
    state
        .accounts()
        .revoke_web_session_with(&session, id, proof.proof())
        .await?;
    if id == session.id {
        Ok(cookie_response(session_clear_cookie_header(
            &state.config().cookie,
        )))
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

/// Revoke web sessions, devices and pending grants in one operation.
async fn revoke_all(
    headers: HeaderMap,
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
) -> ApiResult<Response> {
    let proof = Proof::read(&state, &session, &headers)?;
    let revoked = state
        .accounts()
        .revoke_all_with(&session, proof.proof())
        .await?;
    dispatch_revocation(&state, revoked).await;
    Ok(cookie_response(session_clear_cookie_header(
        &state.config().cookie,
    )))
}

/// A named link may follow this session rotation after a browser binding check.
#[derive(Deserialize)]
struct PasswordProof {
    /// Existing password challenge.
    #[serde(flatten)]
    credentials: ReauthenticateRequest,
    /// Link to carry into the replacement session.
    pending_id: Option<Uuid>,
}

/// Replace the cookie after a fresh password check.
async fn reauthenticate(
    headers: HeaderMap,
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Json(request): Json<PasswordProof>,
) -> ApiResult<Response> {
    state
        .rate_limiters()
        .check_login(&session.user_id.to_string())?;
    let binding = request
        .pending_id
        .map(|id| providers::binding(&state, &headers, id))
        .transpose()?;
    let token = state
        .accounts()
        .reauthenticate_link(
            &session,
            &request.credentials.password,
            request.pending_id.zip(binding.as_deref()),
        )
        .await?;
    Ok(cookie_response(session_set_cookie_header(
        &token,
        &state.config().cookie,
    )))
}

/// Keep the new cookie on this browser and revoke the other sessions.
async fn change_password(
    headers: HeaderMap,
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Json(request): Json<ChangePasswordRequest>,
) -> ApiResult<Response> {
    let recovery = code(&state, &session, &headers)?;
    if recovery.is_none() {
        state
            .rate_limiters()
            .check_login(&session.user_id.to_string())?;
    }
    let (token, revoked) = state
        .accounts()
        .change_password_with(&session, &request.new_password, recovery)
        .await?;
    dispatch_revocation(&state, revoked).await;
    Ok(cookie_response(session_set_cookie_header(
        &token,
        &state.config().cookie,
    )))
}

/// Queue confirmation without changing the current contact address.
async fn change_email(
    headers: HeaderMap,
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Json(request): Json<ChangeEmailRequest>,
) -> ApiResult<StatusCode> {
    state
        .rate_limiters()
        .check_password_reset(&session.user_id.to_string())?;
    state
        .accounts()
        .request_email_change_with(&session, &request.email, code(&state, &session, &headers)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The link identifies the account. Leave any unrelated browser cookie alone.
async fn confirm_email_change(
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<VerificationRequest>,
) -> ApiResult<StatusCode> {
    let revoked = state
        .accounts()
        .confirm_email_change(&request.token)
        .await?;
    dispatch_revocation(&state, revoked).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Products must specify what they retain before enabling self-service closure.
fn retention(state: &AnkhWebState) -> ApiResult<&str> {
    state
        .config()
        .closure_retention
        .as_deref()
        .map(str::trim)
        .filter(|terms| !terms.is_empty())
        .ok_or_else(|| ApiError::not_found("Account closure is unavailable"))
}

/// Report ownership blockers, dependent records and the product policy.
async fn preview_closure(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
) -> ApiResult<Json<ClosurePreview>> {
    let retention = retention(&state)?.to_owned();
    let preview = state.accounts().preview_closure(&session).await?;
    Ok(Json(ClosurePreview {
        owned_organizations: preview.owned.into_iter().map(|org| org.name).collect(),
        memberships: preview.memberships.len(),
        web_sessions: preview.web_sessions.len(),
        device_sessions: preview.device_sessions.len(),
        product: preview.product,
        retention,
    }))
}

/// Recheck ownership and proof through the same operation used by
/// administrators.
async fn close(
    headers: HeaderMap,
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
) -> ApiResult<Response> {
    retention(&state)?;
    let deletion = state
        .accounts()
        .close_with(&session, code(&state, &session, &headers)?)
        .await?;
    dispatch_deletion(&state, deletion).await;
    Ok(cookie_response(session_clear_cookie_header(
        &state.config().cookie,
    )))
}
