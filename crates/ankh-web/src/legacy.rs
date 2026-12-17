//! Temporary password exchange for installed native clients.

use ankh_types::{AccountRefusal, DevicePlatform};
use axum::{
    Extension, Json, Router,
    http::{
        HeaderMap, StatusCode,
        header::{CACHE_CONTROL, ORIGIN},
    },
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    AnkhWebState, ApiError, ApiResult, errors,
    services::{auth, device_sessions},
};

/// Mount only while installed clients need password sign-in. The default
/// Ankh router exposes only the browser authorization flow for devices.
pub fn legacy_device_login_router() -> Router {
    Router::new().route("/api/v1/device/login", post(login))
}

/// Request sent by versions of Privacy Desktop with password entry.
#[derive(Deserialize)]
struct Login {
    /// Login identifier in the original email field.
    email: String,
    /// Password to verify without issuing a cookie.
    password: String,
    /// Label shown in account settings.
    device_name: String,
    /// Platform reported by the device.
    platform: DevicePlatform,
}

/// This route never reads a cookie. Native clients send no browser origin.
async fn login(
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
    Json(input): Json<Login>,
) -> ApiResult<Response> {
    if headers.contains_key(ORIGIN) {
        return Err(ApiError::forbidden("Use browser sign-in"));
    }
    let name =
        device_sessions::validate_device_name(&input.device_name).map_err(ApiError::bad_request)?;
    device_sessions::validate_platform(input.platform.as_str())?;
    let identifier = auth::login_identifier(&state, &input.email)?;
    let result = ankh_db::legacy_device_login(
        state.db_pool(),
        &identifier,
        &input.password,
        name,
        &input.platform,
        state.config().device_auth.session_limit,
    )
    .await;
    match result {
        Ok((created, email)) => Ok((
            [(CACHE_CONTROL, "no-store")],
            Json(json!({
                "token": created.token,
                "session_id": created.session.id.to_string(),
                "account": {"email": email},
            })),
        )
            .into_response()),
        // Older devices read the refusal at the top level.
        Err(ankh_db::Error::AccountInactive(state)) => Ok((
            StatusCode::FORBIDDEN,
            Json(AccountRefusal {
                state,
                message: errors::inactive_message(state).to_owned(),
            }),
        )
            .into_response()),
        Err(ankh_db::Error::DeviceSessionLimitReached(_)) => Err(ApiError::device_limit()),
        Err(error) => Err(ankh_core::Error::from(error).into()),
    }
}
