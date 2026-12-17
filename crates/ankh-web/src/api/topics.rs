//! Authenticated preferences and anonymous, single-subscription unsubscribe
//! links.
use ankh_db::{
    AnkhDb,
    topics::{self, TopicError},
};
use ankh_types::{EmailTopicPreference, EmailTopicsResponse, UpdateEmailTopicRequest};
use axum::{
    Extension, Form, Json, Router,
    extract::{DefaultBodyLimit, FromRequest, Multipart, Path, RawQuery, Request},
    http::{
        StatusCode,
        header::{CACHE_CONTROL, CONTENT_TYPE, REFERRER_POLICY},
    },
    middleware,
    response::{Html, IntoResponse, Response},
    routing,
};
use sha2::{Digest, Sha256};

use crate::{AnkhWebState, ApiError, ApiResult, RequireSession, browser_protection};

/// The unsubscribe endpoints never resolve the browser session.
pub(super) fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new().route(
        "/api/v1/email/unsubscribe/{token}",
        routing::get(form)
            .post(unsubscribe)
            .layer(DefaultBodyLimit::max(8192)),
    )
}

/// Mount settings for the single optional key chosen by the product.
pub fn email_settings_router<S: Clone + Send + Sync + 'static>(key: &str) -> Router<S> {
    email_settings_router_for_topics(&[key])
}

/// Keys the product offers through this router, independent of the admin
/// catalog.
#[derive(Clone)]
struct Offered(Vec<String>);

/// Mount settings for explicit product keys. The demo offers two.
pub fn email_settings_router_for_topics<S: Clone + Send + Sync + 'static>(
    keys: &[&str],
) -> Router<S> {
    let offered = Offered(
        keys.iter()
            .filter(|key| **key != "users")
            .map(|key| (*key).to_owned())
            .collect(),
    );
    Router::new()
        .route("/api/v1/me/email-topics", routing::get(list))
        .route("/api/v1/me/email-topics/{key}", routing::put(save))
        .layer(Extension(offered))
        .route_layer(middleware::from_fn(browser_protection))
}

/// Map storage errors to non-identifying messages.
fn refusal(e: &TopicError) -> ApiError {
    match e {
        TopicError::Missing => ApiError::not_found("Account or topic not found"),
        TopicError::Conflict => ApiError::conflict("Reload email settings and choose again"),
        TopicError::Unverified => ApiError::forbidden("Verify your email to subscribe"),
        TopicError::Database(_) => ApiError::internal("Could not access email settings"),
    }
}

/// Acquire a connection without exposing database details.
async fn connect(state: &AnkhWebState) -> ApiResult<AnkhDb> {
    state
        .db_pool()
        .get()
        .await
        .map_err(|_| ApiError::service_unavailable("Email settings unavailable"))
}

/// Read the keys configured by the product. Clients cannot change the
/// selection.
async fn list(
    Extension(state): Extension<AnkhWebState>,
    RequireSession(session): RequireSession,
    Extension(offered): Extension<Offered>,
    RawQuery(query): RawQuery,
) -> ApiResult<impl IntoResponse> {
    if query.is_some_and(|q| !q.is_empty()) {
        return Err(ApiError::bad_request(
            "This form accepts no query parameters",
        ));
    }
    let settings: EmailTopicsResponse =
        topics::preferences(&connect(&state).await?, session.user_id, &offered.0)
            .await
            .map_err(|e| refusal(&e))?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(settings)))
}

/// Save a preference under the authenticated user's lock.
async fn save(
    Extension(state): Extension<AnkhWebState>,
    RequireSession(session): RequireSession,
    Extension(offered): Extension<Offered>,
    Path(key): Path<String>,
    Json(input): Json<UpdateEmailTopicRequest>,
) -> ApiResult<Json<EmailTopicPreference>> {
    if !offered.0.contains(&key) {
        return Err(ApiError::not_found("Unknown email topic"));
    }
    topics::save(&mut connect(&state).await?, session.user_id, &key, &input)
        .await
        .map(Json)
        .map_err(|e| refusal(&e))
}

/// Never embed the token, a destination or a remote resource.
fn page(status: StatusCode, body: &'static str) -> Response {
    (
        status,
        [
            (CACHE_CONTROL, "no-store"),
            (REFERRER_POLICY, "no-referrer"),
        ],
        Html(body),
    )
        .into_response()
}

/// GET and HEAD cannot change consent, including visits from scanners.
async fn form() -> Response {
    page(
        StatusCode::OK,
        r#"<!doctype html><html lang="en"><title>Email updates</title><form method="post"><button type="submit" name="List-Unsubscribe" value="One-Click">Unsubscribe</button></form></html>"#,
    )
}

/// Require exactly one named field, with no attachments.
async fn one_click(req: Request) -> bool {
    const FIELD: &str = "List-Unsubscribe";
    const VALUE: &str = "One-Click";
    if req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("multipart/form-data"))
        })
    {
        let Ok(mut body) = Multipart::from_request(req, &()).await else {
            return false;
        };
        let Ok(Some(field)) = body.next_field().await else {
            return false;
        };
        if field.name() != Some(FIELD)
            || field.file_name().is_some()
            || !matches!(field.text().await.as_deref(), Ok(VALUE))
        {
            return false;
        }
        matches!(body.next_field().await, Ok(None))
    } else {
        let Ok(Form(fields)) = Form::<Vec<(String, String)>>::from_request(req, &()).await else {
            return false;
        };
        matches!(fields.as_slice(),[(key,value)] if key==FIELD && value==VALUE)
    }
}

/// Ignore cookies and respond identically to expired, repeated and successful
/// links.
async fn unsubscribe(
    Extension(state): Extension<AnkhWebState>,
    Path(token): Path<String>,
    req: Request,
) -> Response {
    if !one_click(req).await {
        return page(StatusCode::BAD_REQUEST, "Invalid unsubscribe request");
    }
    let Ok(mut db) = connect(&state).await else {
        return page(StatusCode::SERVICE_UNAVAILABLE, "Please try again");
    };
    if topics::unsubscribe_link(&mut db, &Sha256::digest(token.as_bytes()))
        .await
        .is_err()
    {
        return page(StatusCode::SERVICE_UNAVAILABLE, "Please try again");
    }
    page(
        StatusCode::OK,
        "If the subscription was active, it has been cancelled.",
    )
}
