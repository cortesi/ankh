//! Account sign-in methods and browser-bound recovery.
use std::{net::SocketAddr, time::Duration};

use ankh_core::methods::{RevocationProof, SignInMethods};
use ankh_db::Session;
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Path},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{ApiError, ApiResult, providers, sensitive::AccountSession};
use crate::{
    AnkhWebState, CookieConfig,
    auth::{
        SET_COOKIE_HEADER, current_session_id, session_clear_cookie_header, session_cookie_header,
        session_set_cookie_header,
    },
    services::auth::dispatch_revocation,
};

/// Mount account actions and signed-out recovery under the public API.
pub(super) fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/api/v1/me/sign-in-methods", routing::get(methods))
        .route(
            "/api/v1/me/sign-in-methods/{provider}",
            routing::delete(unlink),
        )
        .route("/api/v1/me/password", routing::delete(remove_password))
        .route("/api/v1/me/password/enroll", routing::post(enroll_password))
        .route("/api/v1/me/recovery-codes/prepare", routing::post(prepare))
        .route("/api/v1/me/recovery-codes/confirm", routing::post(confirm))
        .route("/api/v1/auth/recovery/start", routing::post(start))
        .route("/api/v1/auth/recovery/complete", routing::post(complete))
        .route("/api/v1/auth/recovery/cancel", routing::post(cancel))
}

/// A supplied but malformed proof must never fall back to password freshness.
fn header<'a>(headers: &'a HeaderMap, name: &'static str) -> ApiResult<Option<&'a str>> {
    let mut entries = headers.get_all(name).iter();
    let Some(value) = entries.next() else {
        return Ok(None);
    };
    let text = value.to_str().ok().filter(|v| !v.trim().is_empty());
    if entries.next().is_some() {
        return Err(ApiError::bad_request("Duplicate proof"));
    }
    text.map(Some)
        .ok_or_else(|| ApiError::bad_request("Invalid proof"))
}

/// Validate a recovery code header for an operation that excludes provider
/// proof.
pub(super) fn code<'a>(
    state: &AnkhWebState,
    session: &Session,
    headers: &'a HeaderMap,
) -> ApiResult<Option<&'a str>> {
    if headers.contains_key("x-ankh-provider-proof") {
        return Err(ApiError::bad_request("Use a password or recovery code"));
    }
    let value = header(headers, "x-ankh-recovery-code")?;
    if value.is_some() {
        state
            .rate_limiters()
            .check_login(&session.user_id.to_string())?;
    }
    Ok(value)
}

/// Keep the browser binding alive until the transaction consumes the proof.
pub(super) enum Proof<'a> {
    /// Check fresh password proof on the current session.
    Password,
    /// Single-use code supplied at confirmation.
    Code(&'a str),
    /// Challenge ID and binding from the original browser.
    Provider(Uuid, String),
}

impl<'a> Proof<'a> {
    /// Reject combinations of proofs before loading a provider binding.
    pub(super) fn read(
        state: &AnkhWebState,
        session: &Session,
        headers: &'a HeaderMap,
    ) -> ApiResult<Self> {
        if let Some(raw) = header(headers, "x-ankh-provider-proof")? {
            if headers.contains_key("x-ankh-recovery-code") {
                return Err(ApiError::bad_request("Choose one proof"));
            }
            let id = raw
                .parse()
                .map_err(|_| ApiError::bad_request("Invalid proof"))?;
            return Ok(Self::Provider(id, providers::binding(state, headers, id)?));
        }
        Ok(code(state, session, headers)?.map_or(Self::Password, Self::Code))
    }

    /// Borrow credentials only for the requested operation.
    pub(super) fn proof(&self) -> RevocationProof<'_> {
        match self {
            Self::Password => RevocationProof::Password,
            Self::Code(value) => RevocationProof::Code(value),
            Self::Provider(id, binding) => RevocationProof::Provider { id: *id, binding },
        }
    }
}

/// Show method names and counts without disclosing credentials.
async fn methods(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
) -> ApiResult<Json<SignInMethods>> {
    Ok(Json(state.accounts().sign_in_methods(&session).await?))
}

/// Remove an identity after verifying that the user can still sign in.
async fn unlink(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Path(provider): Path<String>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    state
        .accounts()
        .unlink_provider(&session, &provider, code(&state, &session, &headers)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Check the product rollout switch alongside account eligibility.
async fn remove_password(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    state
        .accounts()
        .remove_password(&session, code(&state, &session, &headers)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// First password and proof.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    /// New password.
    password: String,
    /// Single-use recovery code.
    code: String,
}

/// Add the first password to a provider account.
async fn enroll_password(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Json(request): Json<Enrollment>,
) -> ApiResult<StatusCode> {
    state
        .rate_limiters()
        .check_login(&session.user_id.to_string())?;
    state
        .accounts()
        .enroll_password(&session, &request.password, &request.code)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A set awaiting acknowledgment.
#[derive(Serialize)]
struct Prepared {
    /// Confirmation ID for the displayed set.
    set_id: String,
    /// Replacement codes for independent storage.
    codes: Vec<String>,
}

/// Return a replacement set once, without invalidating active codes.
async fn prepare(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
) -> ApiResult<Json<Prepared>> {
    state
        .rate_limiters()
        .check_login(&session.user_id.to_string())?;
    // An initial code set queues a notice that the old workers cannot handle.
    // Keep replacements available if a provider is temporarily disabled.
    if !state.providers.is_empty()
        && !state
            .accounts()
            .provider_controls(None)
            .await?
            .iter()
            .any(|control| control.sign_in)
    {
        let methods = state.accounts().sign_in_methods(&session).await?;
        if methods.providers.is_empty() && methods.recovery_codes == 0 {
            return Err(ApiError::forbidden(
                "Recovery code setup is not available yet",
            ));
        }
    }
    let (set_id, codes) = state.accounts().prepare_recovery_codes(&session).await?;
    Ok(Json(Prepared { set_id, codes }))
}

/// User confirmation of a specific set.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    /// Confirmation ID for the displayed set.
    set_id: String,
    /// Single-use recovery code.
    code: Option<String>,
    /// Owner confirmed storage of replacement codes.
    acknowledged: bool,
}

/// Activate the exact set the user saved.
async fn confirm(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Json(request): Json<Confirmation>,
) -> ApiResult<StatusCode> {
    state
        .rate_limiters()
        .check_login(&session.user_id.to_string())?;
    state
        .accounts()
        .confirm_recovery_codes(
            &session,
            &request.set_id,
            request.code.as_deref(),
            request.acknowledged,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Recovery credentials.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    /// Account username or contact email.
    identifier: String,
    /// Single-use recovery code.
    code: String,
}

/// Recovery options visible only after code verification.
#[derive(Serialize)]
struct Started {
    /// Public ID selecting the browser ticket cookie.
    recovery_id: Uuid,
    /// Linked authorities.
    providers: Vec<String>,
    /// Replacement codes for independent storage.
    codes: Vec<String>,
}

/// A second tab can start recovery without replacing this tab's pending set.
fn recovery_cookie(state: &AnkhWebState, id: Uuid) -> CookieConfig {
    let config = &state.config().cookie;
    let prefix = if config.secure { "__Host-" } else { "" };
    CookieConfig {
        session_cookie_name: format!("{prefix}{}_recovery_{id}", config.session_cookie_name),
        secure: config.secure,
    }
}

/// Store only a short-lived ticket in the recovery cookie.
async fn start(
    Extension(state): Extension<AnkhWebState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(request): Json<Start>,
) -> ApiResult<Response> {
    let identifier = request.identifier.trim().to_lowercase();
    state.rate_limiters().check_recovery(
        &identifier,
        peer.map(|Extension(ConnectInfo(addr))| addr.ip()),
    )?;
    let result = state
        .accounts()
        .start_recovery(&identifier, &request.code)
        .await;
    state.record_provider(
        "local",
        "recovery_start",
        if result.is_ok() { "ok" } else { "refused" },
    );
    let result = result?;
    let recovery_id = Uuid::new_v4();
    let cookie = session_cookie_header(
        &result.ticket,
        &recovery_cookie(&state, recovery_id),
        Duration::from_secs(600),
    );
    Ok((
        [(SET_COOKIE_HEADER, cookie)],
        Json(Started {
            recovery_id,
            providers: result.providers,
            codes: result.codes,
        }),
    )
        .into_response())
}

/// Changes selected by the recovering owner.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    /// Public ID selecting the browser ticket cookie.
    recovery_id: Uuid,
    /// New password.
    password: String,
    /// Compromised identities to remove.
    disconnect: Vec<String>,
    /// Owner confirmed storage of replacement codes.
    acknowledged: bool,
}

/// Issue the new session only after recovery commits.
async fn complete(
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
    Json(request): Json<Completion>,
) -> ApiResult<Response> {
    let cookie = recovery_cookie(&state, request.recovery_id);
    let ticket = current_session_id(&headers, &cookie)
        .ok_or_else(|| ApiError::bad_request("Restart recovery in the original browser"))?;
    let result = state
        .accounts()
        .complete_recovery(
            &ticket,
            &request.password,
            &request.disconnect,
            request.acknowledged,
        )
        .await;
    state.record_provider(
        "local",
        "recovery_complete",
        if result.is_ok() { "ok" } else { "refused" },
    );
    let (login, revoked) = result?;
    dispatch_revocation(&state, revoked).await;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().append(
        SET_COOKIE_HEADER,
        session_set_cookie_header(&login.token, &state.config().cookie),
    );
    response
        .headers_mut()
        .append(SET_COOKIE_HEADER, session_clear_cookie_header(&cookie));
    Ok(response)
}

/// The recovery to cancel.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancellation {
    /// Public ID selecting the browser ticket cookie.
    recovery_id: Uuid,
}

/// Release a reservation and clear the corresponding ticket.
async fn cancel(
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
    Json(request): Json<Cancellation>,
) -> ApiResult<Response> {
    let cookie = recovery_cookie(&state, request.recovery_id);
    if let Some(ticket) = current_session_id(&headers, &cookie) {
        state.accounts().cancel_recovery(&ticket).await?;
    }
    Ok((
        StatusCode::NO_CONTENT,
        [(SET_COOKIE_HEADER, session_clear_cookie_header(&cookie))],
    )
        .into_response())
}
