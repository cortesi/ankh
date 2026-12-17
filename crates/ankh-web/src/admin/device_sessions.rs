//! Shared device session administration handlers.

use ankh_constants::DEVICE_SESSION_TTL;
use ankh_db::{DevicePlatform, DeviceSessionStatus, Error as DbError, UserId, UserRef};
use ankh_types::admin::{
    CreateDeviceSessionRequest, CreateDeviceSessionResponse, ListDeviceSessionsResponse,
};
use axum::{
    Extension, Json,
    extract::{Path, Query},
    http::StatusCode,
    response::IntoResponse,
};
use chrono::Utc;
use serde::Deserialize;

use super::{
    audit::{AdminAuditEvent, AdminAuditResult, RequestContext, emit_admin_audit},
    conversions::device_session_summary_at,
    error::{AdminError, AdminResult},
    ids::{parse_device_session_id, parse_user_id},
    middleware::SysadminAuth,
    pagination::{clamp_limit, default_limit, validate_cursor},
};
use crate::{AnkhWebState, DeviceSessionsRevoked, services::device_sessions::validate_device_name};

/// Query parameters for listing device sessions.
#[derive(Debug, Deserialize)]
pub struct ListDeviceSessionsQuery {
    /// Maximum number of sessions to return.
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Pagination cursor for fetching subsequent pages.
    pub cursor: Option<String>,
    /// Filter sessions by user ID.
    pub user_id: Option<String>,
    /// Filter sessions by status.
    pub status: Option<String>,
}

/// Parse a status filter into a device session status.
fn parse_status(status: &str) -> Option<DeviceSessionStatus> {
    match status.to_lowercase().as_str() {
        "active" => Some(DeviceSessionStatus::Active),
        "revoked" => Some(DeviceSessionStatus::Revoked),
        "expired" => Some(DeviceSessionStatus::Expired),
        _ => None,
    }
}

/// List device sessions with optional filtering and pagination.
pub async fn list_device_sessions(
    _auth: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
    Query(query): Query<ListDeviceSessionsQuery>,
) -> AdminResult<impl IntoResponse> {
    let user_id: Option<UserId> = query.user_id.map(|id| parse_user_id(&id)).transpose()?;
    let status = query
        .status
        .map(|status| {
            parse_status(status.as_str())
                .ok_or_else(|| AdminError::bad_request("invalid status value"))
        })
        .transpose()?;

    validate_cursor(query.cursor.as_deref())?;

    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
    let (sessions, next_cursor) = db
        .list_device_sessions(
            clamp_limit(query.limit),
            query.cursor.as_deref(),
            user_id,
            status,
        )
        .await
        .map_err(|error| match error {
            DbError::InvalidCursor(_) => AdminError::bad_request("invalid cursor"),
            _ => AdminError::internal(format!("list device sessions error: {error}")),
        })?;

    let now = Utc::now();
    Ok((
        StatusCode::OK,
        Json(ListDeviceSessionsResponse {
            sessions: sessions
                .into_iter()
                .map(|summary| device_session_summary_at(summary, now))
                .collect(),
            next_cursor,
        }),
    ))
}

/// Issue a device session to an active user without a password, and return
/// its bearer token.
///
/// A user with a password is refused, so that an administrator cannot act as
/// a real user. The session has the standard TTL and the configured session
/// limit, as a device sign-in has.
pub async fn create_device_session(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<CreateDeviceSessionRequest>,
) -> AdminResult<impl IntoResponse> {
    let user_id = parse_user_id(request.user_id.as_str())?;
    let device_name =
        validate_device_name(request.device_name.as_str()).map_err(AdminError::bad_request)?;
    let result = create_device_session_inner(&state, user_id, device_name, &request.platform).await;
    emit_admin_audit(
        &state,
        AdminAuditEvent::new(
            Some(admin.id),
            "device_session.create",
            "user",
            user_id.to_string(),
            AdminAuditResult::from(result.is_ok()),
            &ctx,
        ),
    )
    .await;

    Ok((StatusCode::CREATED, Json(result?)))
}

/// Check that the user has no password and is active, then create its
/// device session.
async fn create_device_session_inner(
    state: &AnkhWebState,
    user_id: UserId,
    device_name: &str,
    platform: &DevicePlatform,
) -> AdminResult<CreateDeviceSessionResponse> {
    let mut db = state
        .db_pool()
        .get()
        .await
        .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
    let locked = db
        .password_locked(user_id)
        .await
        .map_err(|error| match error {
            DbError::UserMissing(_) => AdminError::not_found("user not found"),
            _ => AdminError::internal(format!("get user error: {error}")),
        })?;
    if !locked {
        return Err(AdminError::conflict(
            "device sessions can be issued only for an account without a password, \
             made with `users create`",
        ));
    }
    let account = db
        .account_state(UserRef::Id(user_id))
        .await
        .map_err(|error| match error {
            DbError::UserMissing(_) => AdminError::not_found("user not found"),
            _ => AdminError::internal(format!("account state error: {error}")),
        })?;
    if let Some(inactive) = account.inactive_state() {
        return Err(AdminError::conflict(format!(
            "account is {}",
            inactive.as_str()
        )));
    }
    let created = db
        .create_device_session_with_limit(
            user_id,
            device_name,
            platform,
            DEVICE_SESSION_TTL,
            state.config().device_auth.session_limit,
        )
        .await
        .map_err(|error| match error {
            DbError::DeviceSessionLimitReached(_) => {
                AdminError::conflict("device session limit reached")
            }
            _ => AdminError::internal(format!("create device session error: {error}")),
        })?;
    Ok(CreateDeviceSessionResponse {
        id: created.session.id.to_string(),
        token: created.token,
        expires_at: created.session.expires_at,
    })
}

/// Revoke an active device session.
pub async fn revoke_device_session(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Path(id): Path<String>,
) -> AdminResult<impl IntoResponse> {
    let session_id = parse_device_session_id(id.as_str())?;
    let result: AdminResult<_> = async {
        let db = state
            .db_pool()
            .get()
            .await
            .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
        let session = db
            .get_device_session(session_id)
            .await
            .map_err(|error| match error {
                DbError::DeviceSessionMissing(_) => {
                    AdminError::not_found("device session not found")
                }
                _ => AdminError::internal(format!("get device session error: {error}")),
            })?;
        db.revoke_device_session_by_id(session_id)
            .await
            .map_err(|error| match error {
                DbError::DeviceSessionMissing(_) => {
                    AdminError::not_found("device session not found")
                }
                _ => AdminError::internal(format!("revoke device session error: {error}")),
            })?;
        Ok(session.user_id)
    }
    .await;

    let audit_result = AdminAuditResult::from(result.is_ok());
    emit_admin_audit(
        &state,
        AdminAuditEvent::new(
            Some(admin.id),
            "device_session.revoke",
            "device_session",
            id,
            audit_result,
            &ctx,
        ),
    )
    .await;

    let user_id = result?;
    if let Err(error) = state
        .hooks()
        .on_device_sessions_revoked(DeviceSessionsRevoked {
            user_id,
            session_ids: vec![session_id],
        })
        .await
    {
        state.record_hook_failure("on_device_sessions_revoked", error);
    }
    Ok(StatusCode::NO_CONTENT)
}
