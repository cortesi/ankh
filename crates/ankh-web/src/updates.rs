//! Product configuration for optional mail. The database controls the sending
//! mode.
use std::{collections::HashSet, env, time::Instant};

use ankh_types::EmailTopic;
use axum::{
    extract::{MatchedPath, Request},
    middleware::Next,
    response::Response,
};
use tracing::Instrument;
use uuid::Uuid;

/// The caller supplied an invalid catalog or deployment setting.
#[derive(Debug, thiserror::Error)]
#[error("invalid email updates setting: {0}")]
pub struct UpdatesConfigError(&'static str);

/// A product's topics and limits. Without an operator account the service
/// cannot send.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct UpdatesConfig {
    /// Display in this order. Empty catalogs disable enrollment.
    pub topics: Vec<EmailTopic>,
    /// Product-local operator account, excluded from subscriber mail.
    pub test_user_id: Option<Uuid>,
    /// Minimum time between any two submissions in this database.
    pub min_interval_ms: i64,
    /// Total submissions allowed per subscriber and release.
    pub max_attempts: i32,
    /// Product-local path for the account preferences link.
    pub settings_path: String,
}

impl UpdatesConfig {
    /// Read the deployment limits and optional test account for a single
    /// product topic.
    pub fn app_updates(description: &str, settings_path: &str) -> Result<Self, UpdatesConfigError> {
        let config = Self {
            topics: vec![EmailTopic {
                key: "app-updates".into(),
                label: "App updates".into(),
                description: description.into(),
                consent_version: "1".into(),
            }],
            settings_path: settings_path.into(),
            test_user_id: setting("UPDATES_TEST_USER_ID")?,
            min_interval_ms: setting("UPDATES_MIN_INTERVAL_MS")?.unwrap_or(1000),
            max_attempts: setting("UPDATES_MAX_ATTEMPTS")?.unwrap_or(3),
        };
        config.validate()?;
        if config.min_interval_ms <= 0 || config.max_attempts <= 0 {
            return Err(UpdatesConfigError("send limits must be positive"));
        }
        Ok(config)
    }

    /// Reject duplicate keys and missing consent text before serving a request.
    pub fn validate(&self) -> Result<(), UpdatesConfigError> {
        let mut seen = HashSet::new();
        for t in &self.topics {
            if t.key.is_empty()
                || !t
                    .key
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                || !seen.insert(&t.key)
                || t.label.trim().is_empty()
                || t.description.trim().is_empty()
                || t.consent_version.trim().is_empty()
            {
                return Err(UpdatesConfigError("topic catalog"));
            }
        }
        Ok(())
    }
}

/// Missing settings use defaults. Malformed settings stop startup.
fn setting<T: std::str::FromStr>(key: &'static str) -> Result<Option<T>, UpdatesConfigError> {
    match env::var(key) {
        Ok(v) => v.parse().map(Some).map_err(|_| UpdatesConfigError(key)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(UpdatesConfigError(key)),
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_or_blank_consent_fails() {
        let mut c = UpdatesConfig::default();
        assert!(c.validate().is_ok());
        let topic = EmailTopic {
            key: "news".into(),
            label: "News".into(),
            description: "Send me news".into(),
            consent_version: "1".into(),
        };
        c.topics.push(topic.clone());
        assert!(c.validate().is_ok());
        c.topics.push(topic);
        assert!(c.validate().is_err());
        c.topics.pop();
        c.topics[0].description.clear();
        assert!(c.validate().is_err());
    }
}
