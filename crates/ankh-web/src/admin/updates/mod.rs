//! Administrative controls for topics and release mail.

mod accounts;
mod catalog;
mod dispatch;
mod page;
mod releases;
#[cfg(test)]
mod tests;

use ankh_db::{AnkhDb, delivery, topics::TopicError};
use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{MethodRouter, get, post, put},
};
use serde_json::Value;
use uuid::Uuid;

use super::{
    AdminAuditEvent, AdminError, AdminResult, RequestContext, SysadminAuth, emit_admin_audit,
};
use crate::AnkhWebState;

/// Administrative read or write that returns a JSON object.
type Reply = AdminResult<Json<Value>>;

/// Mount each operation with authentication and a stable audit action.
pub(super) fn router() -> Router {
    Router::new()
        .route("/doctor", audited("updates.doctor", get(dispatch::doctor)))
        .route("/mode", audited("updates.mode", put(dispatch::mode)))
        .route(
            "/topics",
            audited("updates.topics", get(catalog::list).post(catalog::create)),
        )
        .route(
            "/topics/{key}",
            audited(
                "updates.topic",
                get(catalog::show)
                    .patch(catalog::edit)
                    .delete(catalog::retire),
            ),
        )
        .route(
            "/releases/{id}/dry-run",
            audited("updates.dry-run", post(dispatch::dry_run)),
        )
        .route(
            "/topics/{key}/subscribers",
            audited("updates.subscribers", get(accounts::subscribers)),
        )
        .route(
            "/users/lookup",
            audited("updates.user", post(accounts::lookup)),
        )
        .route(
            "/subscribe",
            audited("updates.subscribe", post(accounts::subscribe)),
        )
        .route(
            "/unsubscribe",
            audited("updates.unsubscribe", post(accounts::unsubscribe)),
        )
        .route(
            "/releases",
            audited("updates.releases", get(releases::list)),
        )
        .route(
            "/releases/preview",
            audited("updates.preview", post(dispatch::preview)),
        )
        .route(
            "/releases/{id}",
            audited("updates.show", get(releases::show)),
        )
        .route(
            "/releases/{id}/discard",
            audited("updates.discard", post(dispatch::discard)),
        )
        .route(
            "/releases/{id}/cancel",
            audited("updates.cancel", post(dispatch::cancel)),
        )
        .route(
            "/releases/{id}/confirm",
            audited("updates.confirm", post(dispatch::confirm)),
        )
        .route(
            "/releases/{id}/test",
            audited("updates.test", post(dispatch::test)),
        )
        .route(
            "/releases/{id}/step",
            audited("updates.step", post(dispatch::step)),
        )
        .route(
            "/releases/{id}/recipients",
            audited("updates.recipients", post(accounts::recipients)),
        )
        .route(
            "/recipients/{id}/attempts",
            audited("updates.attempts", get(releases::attempts)),
        )
        .route(
            "/attempts/{id}/resolve",
            audited("updates.resolve", post(dispatch::resolve)),
        )
}

/// Attach a fixed action instead of logging paths or query strings.
fn audited(action: &'static str, route: MethodRouter) -> MethodRouter {
    route.layer(middleware::from_fn_with_state(action, authorize))
}

/// Distinguish catalog operations on the same resource.
fn action_for_method(action: &'static str, method: &Method) -> &'static str {
    match (action, method) {
        ("updates.topics", &Method::POST) => "updates.topic.create",
        ("updates.topic", &Method::PATCH) => "updates.topic.edit",
        ("updates.topic", &Method::DELETE) => "updates.topic.delete",
        _ => action,
    }
}

/// Reject ambiguous confirmations. Read-only POST requests carry sensitive
/// selectors.
fn confirmed_host(action: &str, request: &Request, current: &str) -> bool {
    if matches!(*request.method(), Method::GET | Method::HEAD)
        || matches!(
            action,
            "updates.dry-run" | "updates.user" | "updates.recipients"
        )
    {
        return true;
    }
    let mut confirmations = request.headers().get_all("x-confirm-host").iter();
    !current.is_empty()
        && confirmations
            .next()
            .is_some_and(|v| v.as_bytes() == current.as_bytes())
        && confirmations.next().is_none()
}

/// Buffer submission bodies before registering work. Log only validated keys.
async fn audit_request(
    mut request: Request,
    action: &str,
    submission: bool,
) -> AdminResult<(Request, Option<String>, bool)> {
    let mut key = None;
    let mut valid_body = true;
    if submission || matches!(action, "updates.topic.create" | "updates.topic.delete") {
        let (parts, body) = request.into_parts();
        let json = to_bytes(body, 2 * 1024 * 1024)
            .await
            .map_err(|_| invalid())?;
        if action == "updates.topic.create" {
            key = serde_json::from_slice::<Value>(&json).ok().and_then(|v| {
                v["key"]
                    .as_str()
                    .filter(|k| catalog::valid(k))
                    .map(str::to_owned)
            });
        } else if action == "updates.topic.delete" {
            valid_body = json.is_empty();
        }
        request = Request::from_parts(parts, Body::from(json));
    }
    if action.starts_with("updates.topic.") && action != "updates.topic.create" {
        key = request
            .uri()
            .path()
            .rsplit('/')
            .next()
            .filter(|k| catalog::valid(k))
            .map(str::to_owned);
    }
    Ok((request, key, valid_body))
}

/// A disconnected client can drop its wait, but the server owns the submission
/// and audit.
async fn authorize(
    State(action): State<&'static str>,
    SysadminAuth(admin): SysadminAuth,
    mut ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    mut request: Request,
    next: Next,
) -> AdminResult<Response> {
    let action = action_for_method(action, request.method());
    // Charge the confirmation once. Subsequent steps use the delivery budget.
    if matches!(action, "updates.confirm" | "updates.test") {
        state
            .rate_limiters()
            .check_admin_update(&admin.id.to_string())?;
    }
    let id = request
        .uri()
        .path()
        .split('/')
        .find_map(|s| Uuid::parse_str(s).ok());
    request.extensions_mut().insert(admin.id.0);
    ctx.user_agent = None;
    let submission = matches!(action, "updates.test" | "updates.step");
    let current = dispatch::host(&state).unwrap_or_default();
    let confirmed = confirmed_host(action, &request, &current);
    let (request, key, valid_body) = audit_request(request, action, submission).await?;
    let server = state.clone();
    let run = async move {
        let response = if confirmed && valid_body {
            next.run(request).await
        } else {
            invalid().into_response()
        };
        let target = response
            .extensions()
            .get::<Uuid>()
            .copied()
            .or(id)
            .map_or_else(|| "updates".into(), |value| value.to_string());
        let target = if action.starts_with("updates.topic.") {
            format!("{current}/{}", key.as_deref().unwrap_or("invalid"))
        } else {
            target
        };
        emit_admin_audit(
            &server,
            AdminAuditEvent::new(
                Some(admin.id),
                action,
                "updates",
                target,
                response.status().is_success().into(),
                &ctx,
            ),
        )
        .await;
        // Extractor rejections can quote request data.
        if response.status().is_client_error()
            && !response
                .headers()
                .get("content-type")
                .is_some_and(|s| s == "application/json")
        {
            return invalid().into_response();
        }
        response
    };
    if submission {
        let activity = state.lifecycle.background().ok_or_else(disabled)?;
        state
            .track(async move {
                let _activity = activity;
                run.await
            })
            .ok_or_else(disabled)?
            .await
            .map_err(|_| AdminError::internal("submission interrupted"))
    } else {
        Ok(run.await)
    }
}

/// Attach the new object ID for the audit sink.
fn created(id: Uuid, body: Value) -> Response {
    let mut response = Json(body).into_response();
    response.extensions_mut().insert(id);
    response
}

/// Get one connection for a bounded database operation.
async fn connect(state: &AnkhWebState) -> AdminResult<AnkhDb> {
    state
        .db_pool()
        .get()
        .await
        .map_err(|_| AdminError::internal("database unavailable"))
}

/// Reject malformed selectors without echoing input.
fn invalid() -> AdminError {
    AdminError::new(
        StatusCode::BAD_REQUEST,
        "invalid_input",
        "Invalid updates request",
    )
}

/// Report a missing account or delivery record.
fn missing() -> AdminError {
    AdminError::not_found("Record not found")
}

/// Reject dispatch when a prerequisite fails.
fn disabled() -> AdminError {
    AdminError::new(
        StatusCode::CONFLICT,
        "disabled",
        "Sending disabled. Check updates doctor.",
    )
}

impl From<tokio_postgres::Error> for AdminError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::internal(format!("updates database error: {error}"))
    }
}

impl From<TopicError> for AdminError {
    fn from(error: TopicError) -> Self {
        match error {
            TopicError::Missing => missing(),
            TopicError::Conflict => Self::conflict("Subscription has changed"),
            TopicError::Unverified => Self::conflict("Account is not verified"),
            TopicError::Database(err) => err.into(),
        }
    }
}

impl From<delivery::Error> for AdminError {
    fn from(error: delivery::Error) -> Self {
        match error {
            delivery::Error::Database(err) => err.into(),
            delivery::Error::Invalid => invalid(),
            delivery::Error::Missing => missing(),
            delivery::Error::Conflict => {
                Self::conflict("Delivery state or confirmation does not match")
            }
            delivery::Error::Disabled => disabled(),
            delivery::Error::Paused => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "maintenance",
                "Workers are paused",
            ),
            delivery::Error::Budget => Self::rate_limited("Hourly mail budget exhausted"),
            delivery::Error::Revision => Self::new(
                StatusCode::CONFLICT,
                "revision_conflict",
                "Mode revision changed",
            ),
            delivery::Error::Exhausted => {
                Self::new(StatusCode::CONFLICT, "exhausted", "Attempt limit reached")
            }
            delivery::Error::Existing(id) => Self::conflict(format!("Existing release {id}")),
        }
    }
}
