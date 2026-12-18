//! Public API error envelope and mountable Ankh router.

mod auth_routes;
mod device_routes;
mod org_routes;
mod providers;
mod sensitive;
mod topics;
mod webmethods;
use std::{error::Error, fmt};

use ankh_types::{AccountRefusal, ErrorDetail, ErrorEnvelope, InactiveState};
use axum::{
    Json, Router,
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing,
};
pub use topics::{email_settings_router, email_settings_router_for_topics};

use crate::{browser_protection, errors};

/// Public API error type that can be converted into an HTTP response.
#[derive(Debug)]
pub struct ApiError {
    /// HTTP status code for the response.
    status: StatusCode,
    /// Machine-readable error code.
    code: &'static str,
    /// Human-readable error message.
    message: String,
    /// Inactive account state for clients that can explain the refusal.
    refusal: Option<InactiveState>,
}

impl ApiError {
    /// Create a new API error.
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            refusal: None,
        }
    }

    /// Create a 400 Bad Request error.
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    /// A concurrent device login occupied the last slot.
    #[must_use]
    pub fn device_limit() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "device_limit",
            "device session limit reached",
        )
    }

    /// Create a 401 Unauthorized error.
    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    /// Create a 403 Forbidden error.
    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    /// Require a recent proof of identity before a sensitive write.
    #[must_use]
    pub fn reauth_required(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "reauth_required", message)
    }

    /// Reserve the last recovery code for replacement, recovery or closure.
    pub(super) fn last_code() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "last_code",
            "Save replacement recovery codes first",
        )
    }

    /// Reject an authenticated action on an inactive account.
    #[must_use]
    pub fn inactive(state: InactiveState) -> Self {
        let mut error = Self::new(
            StatusCode::FORBIDDEN,
            "inactive",
            errors::inactive_message(state),
        );
        error.refusal = Some(state);
        error
    }

    /// Create a 404 Not Found error.
    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    /// Create a 409 Conflict error.
    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }

    /// Create a 500 Internal Server Error.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }

    /// Create a 429 Too Many Requests error.
    #[must_use]
    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message)
    }

    /// Create a 503 Service Unavailable error.
    #[must_use]
    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let request_id = crate::request_id().to_string();
        let message = if self.status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(%request_id, error = %self.message, "internal error");
            errors::INTERNAL_ERROR.to_owned()
        } else {
            self.message
        };
        let body = ErrorEnvelope {
            request_id,
            refusal: self.refusal.map(|state| AccountRefusal {
                state,
                message: message.clone(),
            }),
            error: ErrorDetail {
                code: self.code.to_owned(),
                message,
            },
        };
        (self.status, Json(body)).into_response()
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message.as_str())
    }
}

impl Error for ApiError {}

/// Result type for public API handlers.
pub type ApiResult<T> = Result<T, ApiError>;

/// Error of a device sign-in route.
#[derive(Debug)]
pub enum DeviceAuthError {
    /// A request, credential, rate, or server error.
    Api(ApiError),
    /// The account is not active.
    Inactive(InactiveState),
}

impl From<ApiError> for DeviceAuthError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl IntoResponse for DeviceAuthError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(error) => error.into_response(),
            Self::Inactive(state) => ApiError::inactive(state).into_response(),
        }
    }
}

/// Build the mountable Ankh public API router.
pub fn router<S>(config: &crate::AnkhWebConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let mut router = Router::new();
    if config.organizations == crate::Organizations::Enabled {
        router = router
            .route("/api/v1/orgs", routing::get(org_routes::list_orgs))
            .route("/api/v1/orgs", routing::post(org_routes::create_org))
            .route("/api/v1/orgs/{id}", routing::get(org_routes::get_org))
            .route(
                "/api/v1/orgs/{id}/membership",
                routing::get(org_routes::get_my_membership),
            )
            .route(
                "/api/v1/orgs/{id}/leave",
                routing::post(org_routes::leave_org),
            )
            .route(
                "/api/v1/orgs/{id}/members",
                routing::get(org_routes::list_members),
            )
            .route(
                "/api/v1/orgs/{id}/invites",
                routing::get(org_routes::list_invites),
            )
            .route(
                "/api/v1/orgs/{id}/invites",
                routing::post(org_routes::invite_to_org),
            )
            .route(
                "/api/v1/orgs/{org_id}/members/{member_id}",
                routing::delete(org_routes::remove_member),
            )
            .route(
                "/api/v1/orgs/{org_id}/invites/{invite_id}",
                routing::delete(org_routes::cancel_invite),
            );
    }
    if config.organizations.accepts_invites() {
        router = router
            .route(
                "/api/v1/org-invites",
                routing::post(auth_routes::begin_invite),
            )
            .route(
                "/api/v1/org-invites/{token}",
                routing::get(org_routes::get_invite_details),
            )
            .route(
                "/api/v1/org-invites/{token}/accept",
                routing::post(org_routes::accept_invite),
            );
    }
    if config.signup_question.is_some() {
        router = router.route(
            "/api/v1/auth/signup-answer",
            routing::get(auth_routes::signup_answer).put(auth_routes::save_signup_answer),
        );
    }
    router
        .merge(sensitive::router())
        .merge(webmethods::router())
        .merge(providers::router())
        .merge(topics::router())
        .route("/api/v1/auth/signup", routing::post(auth_routes::signup))
        .route("/api/v1/auth/login", routing::post(auth_routes::login))
        .route("/api/v1/auth/logout", routing::post(auth_routes::logout))
        .route("/api/v1/auth/me", routing::get(auth_routes::me))
        .route(
            "/api/v1/auth/verification-status",
            routing::get(auth_routes::verification_status),
        )
        .route(
            "/api/v1/auth/waitlist-status",
            routing::get(auth_routes::waitlist_status),
        )
        .route(
            "/api/v1/auth/verify-email",
            routing::post(auth_routes::verify_email),
        )
        .route(
            "/api/v1/auth/resend-verification",
            routing::post(auth_routes::resend_verification),
        )
        .route(
            "/api/v1/auth/forgot-password",
            routing::post(auth_routes::forgot_password),
        )
        .route(
            "/api/v1/auth/validate-reset-token",
            routing::post(auth_routes::validate_reset_token),
        )
        .route(
            "/api/v1/auth/reset-password",
            routing::post(auth_routes::reset_password),
        )
        .route(
            "/api/v1/device-sessions",
            routing::get(device_routes::list_device_sessions),
        )
        .route(
            "/api/v1/device-sessions/{id}",
            routing::delete(device_routes::revoke_device_session),
        )
        .route(
            "/api/v1/device/authorize",
            routing::get(device_routes::authorize),
        )
        .route("/api/v1/device/token", routing::post(device_routes::token))
        .route(
            "/api/v1/device/authorize",
            routing::post(device_routes::confirm),
        )
        .route(
            "/api/v1/device/authorize/{request}",
            routing::get(device_routes::details).delete(device_routes::cancel),
        )
        .route(
            "/api/v1/device/session",
            routing::delete(device_routes::revoke_own_device_session),
        )
        .route_layer(middleware::from_fn(browser_protection))
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use serde_json::Value;

    use super::*;

    #[tokio::test]
    async fn internal_errors_hide_their_cause() {
        let response = ApiError::internal("relation \"users\" does not exist").into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let body: Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(body["error"]["code"], "internal_error");
        assert_eq!(body["error"]["message"], errors::INTERNAL_ERROR);
    }

    #[tokio::test]
    async fn client_errors_keep_their_message() {
        let response = ApiError::bad_request("Invalid username").into_response();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let body: Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(body["error"]["message"], "Invalid username");
    }
}
