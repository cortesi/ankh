//! Product configuration for optional mail. The database controls the sending
//! mode.
use std::{env, str::FromStr, time::Instant};

use axum::{
    extract::{MatchedPath, Request},
    middleware::Next,
    response::Response,
};
use tracing::Instrument;
use uuid::Uuid;

/// Deployment settings for the mail transport and operator checks.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct UpdatesConfig {
    /// Product-local operator account for test messages.
    pub test_user_id: Option<Uuid>,
    /// Minimum time between any two submissions in this database.
    pub min_interval_ms: i64,
    /// Total submissions allowed per subscriber and release.
    pub max_attempts: i32,
}

impl UpdatesConfig {
    /// Missing or malformed settings disable dispatch and leave account mail
    /// available.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            test_user_id: setting("UPDATES_TEST_USER_ID"),
            min_interval_ms: setting("UPDATES_MIN_INTERVAL_MS").unwrap_or_default(),
            max_attempts: setting("UPDATES_MAX_ATTEMPTS").unwrap_or_default(),
        }
    }
}

/// Missing or malformed settings block optional mail only. Doctor lists each
/// blocker.
fn setting<T: FromStr>(key: &str) -> Option<T> {
    env::var(key).ok()?.parse().ok()
}

/// Log route patterns only. A fallback request may contain a bearer token.
pub async fn trace_request(request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("<unmatched>", MatchedPath::as_str);
    let span = tracing::info_span!("http",method=%request.method(),route);
    let start = Instant::now();
    let response = next.run(request).instrument(span.clone()).await;
    tracing::debug!(parent:&span,status=%response.status(),elapsed_ms=start.elapsed().as_millis(),"completed");
    response
}
