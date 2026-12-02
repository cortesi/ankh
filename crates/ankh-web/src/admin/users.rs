//! Shared admin user management handlers.

use std::collections::HashMap;

use ankh_constants::USER_INVITE_TTL;
use ankh_db::{AccountError, AccountEvent, Error as DbError, TokenKind, UserId, UserRef};
use ankh_mail::template;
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
use chrono::Utc;
use serde::Deserialize;

use super::{
    audit::{AdminAuditEvent, AdminAuditResult, RequestContext, emit_admin_audit},
    conversions::{user_detail, user_summary},
    error::{AdminError, AdminResult},
    ids::parse_user_id,
    middleware::SysadminAuth,
    pagination::{clamp_limit, default_limit, validate_cursor},
};
use crate::{
    AnkhWebState, DeviceSessionsRevoked, NamespaceDeleted,
    services::auth::{normalize_email, validate_email},
};

/// Query parameters for listing users.
#[derive(Debug, Deserialize)]
pub struct ListUsersQuery {
    /// Maximum number of users to return.
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Pagination cursor for fetching subsequent pages.
    pub cursor: Option<String>,
    /// Filter users by email.
    pub email: Option<String>,
}

/// Internal result for invite operations.
struct InviteOutcome {
    /// Invite action to report.
    action: InviteAction,
    /// Raw invite token, when generated.
    token: Option<String>,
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
        .list_users(
            clamp_limit(query.limit),
            query.cursor.as_deref(),
            query.email.as_deref(),
        )
        .await
        .map_err(|error| match error {
            DbError::InvalidCursor(_) => AdminError::bad_request("invalid cursor"),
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
            DbError::UserMissing(_) => AdminError::not_found("user not found"),
            _ => AdminError::internal(format!("get user error: {error}")),
        })?;

    Ok((StatusCode::OK, Json(user_detail(user))))
}

/// Create an active user without a password, and send no mail.
///
/// The user cannot sign in with a password. An administrator issues its
/// device sessions with `POST /admin/v1/device-sessions`, so the account
/// serves as a test account.
pub async fn create_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<CreateUserRequest>,
) -> AdminResult<impl IntoResponse> {
    let email = normalize_email(request.email.as_str());
    validate_email(email.as_str()).map_err(AdminError::bad_request)?;

    let result = create_user_inner(&state, email.as_str(), request.username.as_str()).await;
    emit_admin_audit(
        &state,
        AdminAuditEvent::new(
            Some(admin.id),
            "user.create",
            "user",
            email.as_str(),
            AdminAuditResult::from(result.is_ok()),
            &ctx,
        ),
    )
    .await;

    Ok((StatusCode::CREATED, Json(user_detail(result?))))
}

/// Add a user without a password, and bring the account to `active`.
async fn create_user_inner(
    state: &AnkhWebState,
    email: &str,
    username: &str,
) -> AdminResult<ankh_db::UserDetail> {
    let mut db = state
        .db_pool()
        .get()
        .await
        .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
    db.add_user_without_password(username, email)
        .await
        .map_err(|error| match error {
            DbError::UserExists(_) => AdminError::conflict("user already exists"),
            DbError::NamespaceExists(_) => AdminError::conflict("username already taken"),
            DbError::InvalidNamespaceName(message) => AdminError::bad_request(message),
            _ => AdminError::internal(format!("create user error: {error}")),
        })?;
    let user = UserRef::Email(email);
    let change = db
        .apply_account_event(user, AccountEvent::Verify { at: Utc::now() })
        .await
        .map_err(account_error)?;
    if change.after.is_waitlisted() {
        db.apply_account_event(user, AccountEvent::Release)
            .await
            .map_err(account_error)?;
    }
    db.get_user_by_email(email)
        .await
        .map_err(|error| AdminError::internal(format!("get user error: {error}")))
}

/// Hard delete a user and revoke their identity sessions.
pub async fn delete_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Path(id): Path<String>,
) -> AdminResult<impl IntoResponse> {
    let user_id = parse_user_id(id.as_str())?;
    let result = delete_user_with_identity_cleanup(&state, user_id).await;
    let audit_result = AdminAuditResult::from(result.is_ok());
    emit_admin_audit(
        &state,
        AdminAuditEvent::new(
            Some(admin.id),
            "user.delete",
            "user",
            id,
            audit_result,
            &ctx,
        ),
    )
    .await;

    result?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete a user while preserving Ankh-owned revocation semantics.
async fn delete_user_with_identity_cleanup(
    state: &AnkhWebState,
    user_id: UserId,
) -> AdminResult<()> {
    let (revoked, deleted) = {
        let mut db = state
            .db_pool()
            .get()
            .await
            .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
        let user = db
            .get_user_by_id(user_id)
            .await
            .map_err(|error| match error {
                DbError::UserMissing(_) => AdminError::not_found("user not found"),
                _ => AdminError::internal(format!("get user error: {error}")),
            })?;
        let deleted = NamespaceDeleted {
            namespace_id: user.namespace_id,
            namespace: user.username.clone(),
        };
        let active_device_sessions =
            db.list_device_sessions_for_user(user.id)
                .await
                .map_err(|error| {
                    AdminError::internal(format!("list device sessions error: {error}"))
                })?;
        db.revoke_all_device_sessions(user.id)
            .await
            .map_err(|error| {
                AdminError::internal(format!("revoke device sessions error: {error}"))
            })?;
        db.delete_sessions_for_email(user.email.as_str())
            .await
            .map_err(|error| AdminError::internal(format!("delete sessions error: {error}")))?;
        db.delete_tokens_for_email(user.email.as_str(), TokenKind::PasswordReset)
            .await
            .map_err(|error| AdminError::internal(format!("delete reset tokens error: {error}")))?;
        db.delete_tokens_for_email(user.email.as_str(), TokenKind::EmailVerification)
            .await
            .map_err(|error| {
                AdminError::internal(format!("delete verification tokens error: {error}"))
            })?;
        db.delete_user_by_id(user.id)
            .await
            .map_err(|error| match error {
                DbError::UserMissing(_) => AdminError::not_found("user not found"),
                _ => AdminError::internal(format!("delete user error: {error}")),
            })?;
        (
            DeviceSessionsRevoked {
                user_id: user.id,
                session_ids: active_device_sessions
                    .into_iter()
                    .map(|session| session.id)
                    .collect(),
            },
            deleted,
        )
    };

    if let Err(error) = state.hooks().on_device_sessions_revoked(revoked).await {
        state.record_hook_failure("on_device_sessions_revoked", error);
    }
    if let Err(error) = state.hooks().on_namespaces_deleted(vec![deleted]).await {
        state.record_hook_failure("on_namespaces_deleted", error);
    }
    Ok(())
}

/// Release a waitlisted user and send a notification email.
pub async fn release_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<ReleaseUserRequest>,
) -> AdminResult<impl IntoResponse> {
    let target = user_target(request.id, request.email)?;
    let result = release_user_inner(&state, &target).await;
    let target_id = audit_target(&target, result.as_ref().ok().map(String::as_str));
    emit_admin_audit(
        &state,
        AdminAuditEvent::new(
            Some(admin.id),
            "user.release",
            "user",
            target_id,
            AdminAuditResult::from(result.is_ok()),
            &ctx,
        ),
    )
    .await;

    let email = result?;
    Ok((StatusCode::OK, Json(ReleaseUserResponse { email })))
}

/// Validate and normalize a user target.
fn user_target(id: Option<String>, email: Option<String>) -> AdminResult<UserTarget> {
    match (id, email) {
        (Some(_), Some(_)) => Err(AdminError::bad_request("provide id or email, not both")),
        (Some(id), None) => Ok(UserTarget::Id(parse_user_id(id.as_str())?)),
        (None, Some(email)) => {
            let email = normalize_email(email.as_str());
            validate_email(email.as_str()).map_err(AdminError::bad_request)?;
            Ok(UserTarget::Email(email))
        }
        (None, None) => Err(AdminError::bad_request("missing id or email")),
    }
}

/// Return the audit target: the email when known, else the requested target.
fn audit_target(target: &UserTarget, email: Option<&str>) -> String {
    match (email, target) {
        (Some(email), _) => email.to_owned(),
        (None, UserTarget::Email(email)) => email.clone(),
        (None, UserTarget::Id(id)) => id.to_string(),
    }
}

/// Map an account state error to an admin error.
fn account_error(error: AccountError) -> AdminError {
    match error {
        AccountError::Refused(refusal) => AdminError::conflict(refusal.to_string()),
        AccountError::Db(DbError::UserMissing(_)) => AdminError::not_found("user not found"),
        AccountError::Db(error) => AdminError::internal(format!("account state error: {error}")),
    }
}

/// Release a user by target and send release mail.
async fn release_user_inner(state: &AnkhWebState, target: &UserTarget) -> AdminResult<String> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
    let change = db
        .apply_account_event(target.as_ref(), AccountEvent::Release)
        .await
        .map_err(account_error)?;
    let email = change.email;

    let login_url = state.mail().link_url("/login");
    let vars = HashMap::from([("login_url".to_owned(), login_url)]);
    let email_to_send = state
        .mail()
        .render_email(template::WAITLIST_RELEASE, email.as_str(), &vars)
        .map_err(|error| AdminError::internal(format!("mail render error: {error}")))?;
    state
        .mail()
        .send(&email_to_send)
        .await
        .map_err(|error| AdminError::internal(format!("mail send error: {error}")))?;

    Ok(email)
}

/// Suspend a user, revoke each web and device session, and dispatch the
/// device-session revocation hook.
pub async fn suspend_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<UserTargetRequest>,
) -> AdminResult<impl IntoResponse> {
    let target = user_target(request.id, request.email)?;
    let result = suspend_user_inner(&state, &target).await;
    let target_id = audit_target(&target, result.as_ref().ok().map(|r| r.email.as_str()));
    emit_admin_audit(
        &state,
        AdminAuditEvent::new(
            Some(admin.id),
            "user.suspend",
            "user",
            target_id,
            AdminAuditResult::from(result.is_ok()),
            &ctx,
        ),
    )
    .await;

    Ok((StatusCode::OK, Json(result?)))
}

/// Suspend a user in the database, then dispatch the revocation hook.
async fn suspend_user_inner(
    state: &AnkhWebState,
    target: &UserTarget,
) -> AdminResult<AccountStateResponse> {
    let suspension = {
        let mut db = state
            .db_pool()
            .get()
            .await
            .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
        db.suspend_user(target.as_ref(), Utc::now())
            .await
            .map_err(account_error)?
    };
    let response = AccountStateResponse {
        email: suspension.email,
        state: suspension.state.kind(),
        revoked_web_sessions: suspension.web_sessions_revoked,
        revoked_device_sessions: suspension.device_session_ids.len() as u64,
    };
    if !suspension.device_session_ids.is_empty() {
        let revoked = DeviceSessionsRevoked {
            user_id: suspension.user_id,
            session_ids: suspension.device_session_ids,
        };
        if let Err(error) = state.hooks().on_device_sessions_revoked(revoked).await {
            state.record_hook_failure("on_device_sessions_revoked", error);
        }
    }
    Ok(response)
}

/// Reinstate a suspended user. The sessions that the suspension revoked stay
/// revoked.
pub async fn reinstate_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<UserTargetRequest>,
) -> AdminResult<impl IntoResponse> {
    let target = user_target(request.id, request.email)?;
    let result = async {
        let db = state
            .db_pool()
            .get()
            .await
            .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
        db.apply_account_event(target.as_ref(), AccountEvent::Reinstate)
            .await
            .map_err(account_error)
    }
    .await;
    let target_id = audit_target(&target, result.as_ref().ok().map(|c| c.email.as_str()));
    emit_admin_audit(
        &state,
        AdminAuditEvent::new(
            Some(admin.id),
            "user.reinstate",
            "user",
            target_id,
            AdminAuditResult::from(result.is_ok()),
            &ctx,
        ),
    )
    .await;

    let change = result?;
    Ok((
        StatusCode::OK,
        Json(AccountStateResponse {
            email: change.email,
            state: change.after.kind(),
            revoked_web_sessions: 0,
            revoked_device_sessions: 0,
        }),
    ))
}

/// Invite a user to bypass the waitlist.
pub async fn invite_user(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<InviteUserRequest>,
) -> AdminResult<impl IntoResponse> {
    let email = normalize_email(request.email.as_str());
    validate_email(email.as_str()).map_err(AdminError::bad_request)?;

    let result = invite_user_inner(&state, email.as_str()).await;
    let audit_result = AdminAuditResult::from(result.is_ok());
    emit_admin_audit(
        &state,
        AdminAuditEvent::new(
            Some(admin.id),
            "user.invite",
            "user",
            email.as_str(),
            audit_result,
            &ctx,
        ),
    )
    .await;

    let action = result?;
    Ok((StatusCode::OK, Json(InviteUserResponse { email, action })))
}

/// Create or release an invited user and send any required mail.
async fn invite_user_inner(state: &AnkhWebState, email: &str) -> AdminResult<InviteAction> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|error| AdminError::internal(format!("database error: {error}")))?;
    let outcome = match db
        .apply_account_event(UserRef::Email(email), AccountEvent::Release)
        .await
    {
        Ok(change) => InviteOutcome {
            action: if change.before.is_waitlisted() {
                InviteAction::Released
            } else {
                InviteAction::AlreadyActive
            },
            token: None,
        },
        Err(AccountError::Db(DbError::UserMissing(_))) => {
            db.delete_invites_for_email(email)
                .await
                .map_err(|error| AdminError::internal(format!("invite cleanup error: {error}")))?;
            let token = db
                .create_invite(email, USER_INVITE_TTL)
                .await
                .map_err(|error| AdminError::internal(format!("invite token error: {error}")))?;
            InviteOutcome {
                action: InviteAction::Invited,
                token: Some(token),
            }
        }
        Err(error) => return Err(account_error(error)),
    };

    send_invite_outcome_mail(state, email, &outcome).await?;
    Ok(outcome.action)
}

/// Send mail for an invite outcome when one is needed.
async fn send_invite_outcome_mail(
    state: &AnkhWebState,
    email: &str,
    outcome: &InviteOutcome,
) -> AdminResult<()> {
    let rendered = match outcome.action {
        InviteAction::Invited => {
            let token = outcome.token.as_deref().expect("invite token");
            let invite_url = format!("{}?invite={token}", state.mail().link_url("/signup"));
            let vars = HashMap::from([("invite_url".to_owned(), invite_url)]);
            Some(
                state
                    .mail()
                    .render_email(template::WAITLIST_INVITE, email, &vars),
            )
        }
        InviteAction::Released => {
            let login_url = state.mail().link_url("/login");
            let vars = HashMap::from([("login_url".to_owned(), login_url)]);
            Some(
                state
                    .mail()
                    .render_email(template::WAITLIST_RELEASE, email, &vars),
            )
        }
        InviteAction::AlreadyActive => None,
    };

    if let Some(email) = rendered {
        let email =
            email.map_err(|error| AdminError::internal(format!("mail render error: {error}")))?;
        state
            .mail()
            .send(&email)
            .await
            .map_err(|error| AdminError::internal(format!("mail send error: {error}")))?;
    }
    Ok(())
}
