//! Browser confirmation and native device sessions.

use std::net::SocketAddr;

use ankh_db::actions::Callback;
use ankh_types::{
    DeviceAuthorizationDetails, DeviceAuthorizationRequest, DeviceAuthorizationResponse,
    DeviceConfirmationRequest, DeviceSessionInfo, DeviceTokenRequest, DeviceTokenResponse,
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, Query},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect},
};
use chrono::DateTime;
use serde::Deserialize;

use super::{
    ApiError, ApiResult, DeviceAuthError,
    auth_routes::{action, action_error, connect, new_action},
    sensitive::AccountSession,
};
use crate::{
    AnkhWebState, AuthSession, DeviceBearerSession, RequireActiveUser,
    auth::SET_COOKIE_HEADER,
    services::{auth, device_sessions},
};

/// List active device sessions for the current user.
pub async fn list_device_sessions(
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
) -> ApiResult<Json<Vec<DeviceSessionInfo>>> {
    Ok(Json(
        device_sessions::list_device_sessions(&state, &session).await?,
    ))
}

/// Revoke a device session by ID.
pub async fn revoke_device_session(
    headers: HeaderMap,
    Extension(state): Extension<AnkhWebState>,
    AccountSession(session): AccountSession,
    Path(id): Path<String>,
) -> ApiResult<Json<()>> {
    let proof = super::webmethods::Proof::read(&state, &session, &headers)?;
    device_sessions::revoke_device_session(&state, &session, id, proof.proof()).await?;
    Ok(Json(()))
}

/// Revoke the device session of the bearer.
pub async fn revoke_own_device_session(
    Extension(state): Extension<AnkhWebState>,
    DeviceBearerSession(session): DeviceBearerSession,
) -> ApiResult<StatusCode> {
    device_sessions::revoke_own_device_session(&state, &session).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The native listener has a fixed deadline even if the first browser
/// navigation is delayed. Older entry links receive the server time limit.
#[derive(Deserialize)]
pub struct AttemptDeadline {
    /// Unix seconds. The database caps this at its own maximum lifetime.
    deadline: Option<i64>,
}

/// Record the application request. Even a signed-in user must approve it.
pub async fn authorize(
    Extension(state): Extension<AnkhWebState>,
    Query(mut request): Query<DeviceAuthorizationRequest>,
    Query(attempt): Query<AttemptDeadline>,
) -> ApiResult<impl IntoResponse> {
    device_sessions::validate_authorization_request(&mut request)?;
    let deadline = attempt
        .deadline
        .map(|seconds| {
            DateTime::from_timestamp(seconds, 0)
                .ok_or_else(|| ApiError::bad_request("Invalid deadline"))
        })
        .transpose()?;
    let (action, id, cookie) = new_action(&state)?;
    let request_id = action
        .begin_device(&connect(&state).await?, &request, deadline)
        .await
        .map_err(|error| action_error(&error))?;
    let mut headers = HeaderMap::new();
    if request_id.to_string() == id {
        headers.insert(SET_COOKIE_HEADER, cookie);
    }
    Ok((
        headers,
        Redirect::to(&format!("/authorize-device?request={request_id}")),
    ))
}

/// Reload the signed-in account and eligibility after login or verification.
pub async fn details(
    Extension(state): Extension<AnkhWebState>,
    AuthSession(session): AuthSession,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<DeviceAuthorizationDetails>> {
    let display = action(&state, &headers, &id)?
        .display(
            &connect(&state).await?,
            session.as_ref(),
            state.config().device_auth.session_limit,
        )
        .await
        .map_err(|error| action_error(&error))?;
    let account = auth::get_current_user(&state, session).await?;
    Ok(Json(DeviceAuthorizationDetails {
        device_name: display.device_name,
        platform: display.platform,
        account,
        at_limit: display.at_limit,
        confirmation: display.confirmation,
    }))
}

/// Approve the displayed account and issue one PKCE grant.
pub async fn confirm(
    Extension(state): Extension<AnkhWebState>,
    RequireActiveUser(session): RequireActiveUser,
    headers: HeaderMap,
    Json(input): Json<DeviceConfirmationRequest>,
) -> ApiResult<Json<DeviceAuthorizationResponse>> {
    let callback = action(&state, &headers, &input.request)?
        .confirm(
            &mut connect(&state).await?,
            &session,
            &input.confirmation,
            state.config().device_auth.session_limit,
        )
        .await
        .map_err(|error| action_error(&error))?;
    callback_response(&callback)
}

/// Allow the initiating browser to cancel before signing in.
pub async fn cancel(
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<DeviceAuthorizationResponse>> {
    let callback = action(&state, &headers, &id)?
        .cancel_device(&connect(&state).await?)
        .await
        .map_err(|error| action_error(&error))?;
    callback_response(&callback)
}

/// Use only the port and state from the stored device request.
fn callback_response(callback: &Callback) -> ApiResult<Json<DeviceAuthorizationResponse>> {
    Ok(Json(DeviceAuthorizationResponse {
        callback_url: device_sessions::build_callback_redirect_url(
            callback.port,
            callback.code.as_deref(),
            &callback.state,
        )?,
    }))
}

/// Exchange the code and PKCE verifier without a browser session.
pub async fn token(
    Extension(state): Extension<AnkhWebState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(request): Json<DeviceTokenRequest>,
) -> Result<Json<DeviceTokenResponse>, DeviceAuthError> {
    state
        .rate_limiters()
        .check_device_exchange(peer.map(|Extension(ConnectInfo(addr))| addr.ip()))?;
    Ok(Json(
        device_sessions::exchange_device_token(&state, request).await?,
    ))
}
