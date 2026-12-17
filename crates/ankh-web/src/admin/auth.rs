//! Shared sysadmin authentication handlers.

use ankh_constants::DEFAULT_SYSADMIN_TOKEN_TTL;
use ankh_db::Error as DbError;
use ankh_types::admin::{AdminLoginRequest, LoginResponse};
use axum::{
    Extension, Json,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;

use super::{
    SysadminAuth,
    audit::{AdminAuditEvent, AdminAuditResult, RequestContext, emit_admin_audit},
    conversions::sysadmin_identity,
    error::{AdminError, AdminResult},
    middleware::bearer,
};
use crate::AnkhWebState;

/// Authenticate a sysadmin and return a bearer token.
pub async fn login(
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<AdminLoginRequest>,
) -> AdminResult<impl IntoResponse> {
    if request.email.len() > 320 {
        return Err(AdminError::bad_request("email too long"));
    }
    let email = request.email.trim().to_lowercase();
    if email.is_empty() {
        return Err(AdminError::bad_request("email is required"));
    }
    if request.password.is_empty() {
        return Err(AdminError::bad_request("password is required"));
    }
    state.rate_limiters().check_admin_login(&email)?;
    let password = request.password;
    let result = state
        .db_pool()
        .sysadmin_login(&email, &password, DEFAULT_SYSADMIN_TOKEN_TTL)
        .await
        .map_err(|error| match error {
            DbError::InvalidCredentials | DbError::SysadminDisabled(_) => {
                AdminError::unauthorized("invalid credentials")
            }
            DbError::PasswordBusy => {
                AdminError::new(StatusCode::SERVICE_UNAVAILABLE, "busy", "Try again shortly")
            }
            _ => AdminError::internal("Could not authenticate operator"),
        });

    let audit = match &result {
        Ok((_, info)) => AdminAuditEvent::new(
            Some(info.id),
            "admin.login",
            "sysadmin",
            email.as_str(),
            AdminAuditResult::Success,
            &ctx,
        ),
        Err(_) => AdminAuditEvent::new(
            None,
            "admin.login",
            "sysadmin",
            email.as_str(),
            AdminAuditResult::Failure,
            &ctx,
        ),
    };
    emit_admin_audit(&state, audit).await;

    let (token, sysadmin_info) = result?;
    let expires_at = Utc::now()
        + chrono::Duration::from_std(DEFAULT_SYSADMIN_TOKEN_TTL)
            .expect("sysadmin ttl fits chrono duration");
    let response = LoginResponse {
        token,
        expires_at,
        sysadmin: sysadmin_identity(sysadmin_info),
    };

    Ok((StatusCode::OK, Json(response)))
}

/// End the caller's own session, even if another session uses the same profile
/// name.
pub async fn logout(
    _auth: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
) -> AdminResult<StatusCode> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|_| AdminError::internal("database unavailable"))?;
    db.revoke_sysadmin_token(bearer(&headers)?)
        .await
        .map_err(|_| AdminError::internal("could not revoke session"))?;
    Ok(StatusCode::NO_CONTENT)
}

/// End every other session of this operator.
pub async fn revoke_others(
    SysadminAuth(actor): SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
) -> AdminResult<StatusCode> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|_| AdminError::internal("database unavailable"))?;
    db.revoke_other_sysadmin_tokens(actor.id, bearer(&headers)?)
        .await
        .map_err(|_| AdminError::internal("could not revoke operator sessions"))?;
    Ok(StatusCode::NO_CONTENT)
}
