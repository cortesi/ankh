//! Shared admin user management handlers.

use ankh_core::{Error, Invitation, Operator};
use ankh_db::{SysadminId, UserId, UserRef};
use ankh_types::admin::{
    AccountStateResponse, CreateUserRequest, InviteAction, InviteUserRequest, InviteUserResponse,
    ListUsersResponse, ReleaseUserRequest, ReleaseUserResponse, UserTargetRequest,
};
use axum::{
    Extension, Json,
    extract::{Path, Query},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;
use uuid::Uuid;

use super::{
    audit::{AdminAuditEvent, AdminAuditResult, RequestContext, emit_admin_audit},
    conversions::{user_detail, user_summary},
    error::{AdminError, AdminResult},
    ids::parse_user_id,
    middleware::SysadminAuth,
    pagination::{clamp_limit, default_limit, validate_cursor},
};
use crate::{
    AnkhWebState,
    services::auth::{dispatch_deletion, dispatch_revocation, normalize_email, validate_email},
};

/// Query parameters for listing users.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListUsersQuery {
    /// Maximum number of users to return.
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Pagination cursor for fetching subsequent pages.
    pub cursor: Option<String>,
}

/// Target selector for user account operations.
enum UserTarget {
    /// Target by email address.
    Email(String),
    /// Target by user ID.
    Id(UserId),
}

impl UserTarget {
    /// Borrow the target as a database user selector.
    fn as_ref(&self) -> UserRef<'_> {
        match self {
            Self::Email(email) => UserRef::Email(email.as_str()),
            Self::Id(id) => UserRef::Id(*id),
        }
    }
}

/// List users with optional filtering and pagination.
pub async fn list_users(
    _auth: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
    Query(query): Query<ListUsersQuery>,
) -> AdminResult<impl IntoResponse> {
    validate_cursor(query.cursor.as_deref())?;
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
    let (users, next_cursor) = db
        .list_users(clamp_limit(query.limit), query.cursor.as_deref(), None)
        .await
        .map_err(|error| match error {
            ankh_db::Error::InvalidCursor(_) => AdminError::bad_request("invalid cursor"),
            _ => AdminError::internal(format!("list users error: {error}")),
        })?;

    Ok((
        StatusCode::OK,
        Json(ListUsersResponse {
            users: users.into_iter().map(user_summary).collect(),
            next_cursor,
        }),
    ))
}

/// Get detailed information about a specific user.
pub async fn get_user(
    _auth: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
    Path(id): Path<String>,
) -> AdminResult<impl IntoResponse> {
    let user_id = parse_user_id(id.as_str())?;
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
    let user = db
        .get_user_by_id(user_id)
        .await
        .map_err(|error| match error {
            ankh_db::Error::UserMissing(_) => AdminError::not_found("user not found"),
            _ => AdminError::internal(format!("get user error: {error}")),
        })?;

    Ok((StatusCode::OK, Json(user_detail(user))))
}

impl From<Error> for AdminError {
    fn from(error: Error) -> Self {
        match error {
            Error::Database(ankh_db::Error::UserExists(_)) => Self::conflict("user already exists"),
            Error::Database(ankh_db::Error::NamespaceExists(_)) => {
                Self::conflict("username already taken")
            }
            Error::Database(ankh_db::Error::InvalidNamespaceName(message))
            | Error::Invalid(message) => Self::bad_request(message),
            Error::Missing | Error::Database(ankh_db::Error::UserMissing(_)) => {
                Self::not_found("user not found")
            }
            Error::Refused(_) | Error::Owner | Error::Stale | Error::SeparateAdmission => {
                Self::conflict(error.to_string())
            }
            Error::Operator => Self::forbidden("operator access denied"),
            _ => Self::internal(error.to_string()),
        }
    }
}

/// Carry the operator and request identity into the database transaction.
pub(super) fn operator(id: SysadminId, ctx: &RequestContext) -> Operator {
    Operator {
        id,
        request_id: Uuid::parse_str(&ctx.request_id).unwrap_or_else(|_| crate::request_id()),
    }
}

/// Mirror the decision, including refusals, to the operational audit sink.
/// Committed account mutations have a separate durable record.
async fn report<T>(
    state: &AnkhWebState,
    ctx: &RequestContext,
    actor: Operator,
    action: &'static str,
    target: String,
    result: ankh_core::Result<T>,
) -> AdminResult<T> {
    emit_admin_audit(
        state,
        AdminAuditEvent::new(
            Some(actor.id),
            action,
            "user",
            target,
            AdminAuditResult::from(result.is_ok()),
            ctx,
        ),
    )
    .await;
    Ok(result?)
}

/// Create a verified operator test account with no password or mail.
pub async fn create_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<CreateUserRequest>,
) -> AdminResult<impl IntoResponse> {
    let actor = operator(admin.id, &ctx);
    let result = state
        .accounts()
        .create_test(actor, &request.username, &request.email)
        .await;
    let id = result
        .as_ref()
        .map(|user| user.id.to_string())
        .unwrap_or_else(|_| "unassigned".into());
    let user = report(&state, &ctx, actor, "user.create", id, result).await?;
    Ok((StatusCode::CREATED, Json(user_detail(user))))
}

/// Delete an account only after resolving ownership and scheduling cleanup.
pub async fn delete_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Path(id): Path<String>,
) -> AdminResult<impl IntoResponse> {
    let actor = operator(admin.id, &ctx);
    let result = state.accounts().delete(actor, parse_user_id(&id)?).await;
    let deletion = report(&state, &ctx, actor, "user.delete", id, result).await?;
    dispatch_deletion(&state, deletion).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Release a verified account after checking the state observed by the
/// operator.
pub async fn release_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<ReleaseUserRequest>,
) -> AdminResult<impl IntoResponse> {
    let actor = operator(admin.id, &ctx);
    let id = parse_user_id(&request.id)?;
    let result = state
        .accounts()
        .release(actor, UserRef::Id(id), Some(request.expected_state))
        .await;
    let release = report(&state, &ctx, actor, "user.release", request.id, result).await?;
    Ok(Json(ReleaseUserResponse {
        email: release.change.email,
        id: id.to_string(),
        state: release.change.after.kind(),
        notice_id: release.notice_id.map(|id| id.to_string()),
    }))
}

/// Validate and normalize a user target.
fn user_target(id: Option<String>, email: Option<String>) -> AdminResult<UserTarget> {
    match (id, email) {
        (Some(_), Some(_)) => Err(AdminError::bad_request("provide id or email, not both")),
        (Some(id), None) => Ok(UserTarget::Id(parse_user_id(&id)?)),
        (None, Some(email)) => {
            let email = normalize_email(&email);
            validate_email(&email).map_err(AdminError::bad_request)?;
            Ok(UserTarget::Email(email))
        }
        (None, None) => Err(AdminError::bad_request("missing id or email")),
    }
}

/// Use UUIDs for both successful mutations and refused UUID requests.
fn audit_target(target: &UserTarget, id: Option<UserId>) -> String {
    match (id, target) {
        (Some(id), _) => id.to_string(),
        (None, UserTarget::Id(id)) => id.to_string(),
        (None, UserTarget::Email(_)) => "unresolved".into(),
    }
}

/// Suspend a user and revoke every session in one transaction.
pub async fn suspend_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<UserTargetRequest>,
) -> AdminResult<impl IntoResponse> {
    let actor = operator(admin.id, &ctx);
    let target = user_target(request.id, request.email)?;
    let result = state.accounts().suspend(actor, target.as_ref()).await;
    let id = audit_target(
        &target,
        result.as_ref().ok().map(|(change, _)| change.user_id),
    );
    let (change, revoked) = report(&state, &ctx, actor, "user.suspend", id, result).await?;
    let response = AccountStateResponse {
        email: change.email,
        state: change.after.kind(),
        revoked_web_sessions: revoked.web_sessions,
        revoked_device_sessions: revoked.session_ids.len() as u64,
    };
    dispatch_revocation(&state, revoked).await;
    Ok(Json(response))
}

/// Restore standing while retaining revocations.
pub async fn reinstate_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<UserTargetRequest>,
) -> AdminResult<impl IntoResponse> {
    let actor = operator(admin.id, &ctx);
    let target = user_target(request.id, request.email)?;
    let result = state.accounts().reinstate(actor, target.as_ref()).await;
    let id = audit_target(&target, result.as_ref().ok().map(|change| change.user_id));
    let change = report(&state, &ctx, actor, "user.reinstate", id, result).await?;
    Ok(Json(AccountStateResponse {
        email: change.email,
        state: change.after.kind(),
        revoked_web_sessions: 0,
        revoked_device_sessions: 0,
    }))
}

/// Queue a signup invitation or apply the configured admission policy.
pub async fn invite_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<InviteUserRequest>,
) -> AdminResult<impl IntoResponse> {
    let actor = operator(admin.id, &ctx);
    let email = normalize_email(&request.email);
    validate_email(&email).map_err(AdminError::bad_request)?;
    let result = state
        .accounts()
        .invite(actor, &email, !state.config().product_release)
        .await;
    let target = match &result {
        Ok(Invitation::Existing(release)) => release.change.user_id.to_string(),
        Ok(Invitation::Queued(job)) => job.to_string(),
        Err(_) => email.clone(),
    };
    let action = match report(&state, &ctx, actor, "user.invite", target, result).await? {
        Invitation::Queued(_) => InviteAction::Invited,
        Invitation::Existing(release) if release.change.before.is_waitlisted() => {
            InviteAction::Released
        }
        Invitation::Existing(_) => InviteAction::AlreadyActive,
    };
    Ok(Json(InviteUserResponse { email, action }))
}
