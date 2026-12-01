//! Server-side authentication helpers and extractors.

use std::{
    hash::Hash,
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ankh_constants::SESSION_TOUCH_STALE_AFTER;
use ankh_db::{DeviceSession, Error as DbError, Session, UserRef};
use axum::{
    extract::FromRequestParts,
    http::{
        HeaderMap, HeaderValue,
        header::{AUTHORIZATION, COOKIE, HeaderName, SET_COOKIE},
        request::Parts,
    },
};
use governor::{DefaultDirectRateLimiter, DefaultKeyedRateLimiter, Quota, RateLimiter};

use crate::{
    admin::AdminError,
    api::ApiError,
    errors,
    state::{AnkhWebState, CookieConfig, RateLimitConfig},
};

/// Number of keyed rate-limit checks between opportunistic idle-key evictions.
const KEYED_EVICTION_INTERVAL: u64 = 1024;

/// Instance-scoped rate limiters for public authentication, device exchange,
/// and admin login endpoints.
pub struct RateLimiters {
    /// Per-identifier login limiter.
    login_by_email: DefaultKeyedRateLimiter<String>,
    /// Global login limiter.
    login_global: DefaultDirectRateLimiter,
    /// Per-email signup limiter.
    signup_by_email: DefaultKeyedRateLimiter<String>,
    /// Global signup limiter.
    signup_global: DefaultDirectRateLimiter,
    /// Per-email password reset limiter.
    reset_by_email: DefaultKeyedRateLimiter<String>,
    /// Global password reset limiter.
    reset_global: DefaultDirectRateLimiter,
    /// Per-IP device authorization exchange limiter (`None` for absent or
    /// unparseable client IP headers).
    device_exchange_by_ip: DefaultKeyedRateLimiter<Option<IpAddr>>,
    /// Global sysadmin login limiter.
    admin_login_global: DefaultDirectRateLimiter,
    /// Counter driving periodic idle-key cleanup without background tasks.
    keyed_checks: AtomicU64,
}

impl RateLimiters {
    /// Build a fresh limiter set from the supplied rate-limit configuration.
    pub fn new(config: &RateLimitConfig) -> Self {
        Self {
            login_by_email: RateLimiter::keyed(Quota::per_minute(config.user_login_per_minute)),
            login_global: RateLimiter::direct(Quota::per_minute(
                config.user_login_global_per_minute,
            )),
            signup_by_email: RateLimiter::keyed(Quota::per_hour(config.signup_per_hour)),
            signup_global: RateLimiter::direct(Quota::per_hour(config.signup_global_per_hour)),
            reset_by_email: RateLimiter::keyed(Quota::per_hour(config.password_reset_per_hour)),
            reset_global: RateLimiter::direct(Quota::per_hour(
                config.password_reset_global_per_hour,
            )),
            device_exchange_by_ip: RateLimiter::keyed(Quota::per_minute(
                config.device_auth_exchange_per_minute,
            )),
            admin_login_global: RateLimiter::direct(Quota::per_minute(
                config.admin_login_global_per_minute,
            )),
            keyed_checks: AtomicU64::new(0),
        }
    }

    /// Opportunistically evict idle keys so long-running servers bound memory
    /// without spawning background tasks.
    fn maybe_prune_keyed<K>(&self, limiter: &DefaultKeyedRateLimiter<K>)
    where
        K: Eq + Hash + Clone,
    {
        let count = self.keyed_checks.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_multiple_of(KEYED_EVICTION_INTERVAL) {
            limiter.retain_recent();
            limiter.shrink_to_fit();
        }
    }

    /// Enforce a per-key limiter before the global limiter so a flood targeting
    /// one identifier cannot drain global quota for unrelated users.
    fn check_keyed_and_global(
        &self,
        by_key: &DefaultKeyedRateLimiter<String>,
        global: &DefaultDirectRateLimiter,
        key: &str,
    ) -> Result<(), ApiError> {
        self.maybe_prune_keyed(by_key);
        if by_key.check_key(&key.to_owned()).is_err() {
            return Err(rate_limited());
        }
        if global.check().is_err() {
            return Err(rate_limited());
        }
        Ok(())
    }

    /// Apply per-identifier and global login rate limits.
    pub fn check_login(&self, identifier: &str) -> Result<(), ApiError> {
        self.check_keyed_and_global(&self.login_by_email, &self.login_global, identifier)
    }

    /// Apply per-email and global signup rate limits.
    pub fn check_signup(&self, email: &str) -> Result<(), ApiError> {
        self.check_keyed_and_global(&self.signup_by_email, &self.signup_global, email)
    }

    /// Apply per-email and global password reset rate limits.
    pub fn check_password_reset(&self, email: &str) -> Result<(), ApiError> {
        self.check_keyed_and_global(&self.reset_by_email, &self.reset_global, email)
    }

    /// Apply the per-IP device token exchange rate limit.
    pub fn check_device_exchange(&self, ip: Option<IpAddr>) -> Result<(), ApiError> {
        self.maybe_prune_keyed(&self.device_exchange_by_ip);
        if self.device_exchange_by_ip.check_key(&ip).is_err() {
            return Err(too_many_requests("too many auth attempts"));
        }
        Ok(())
    }

    /// Apply the global sysadmin login rate limit.
    pub fn check_admin_login(&self) -> Result<(), AdminError> {
        if self.admin_login_global.check().is_err() {
            return Err(AdminError::rate_limited("too many login attempts"));
        }
        Ok(())
    }
}

/// Current unix epoch timestamp in seconds.
#[must_use]
pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs()
}

/// Create a bad-request error with a message.
#[must_use]
pub fn bad_request(message: &'static str) -> ApiError {
    ApiError::bad_request(message)
}

/// Create an unauthorized error with a message.
#[must_use]
pub fn unauthorized(message: &'static str) -> ApiError {
    ApiError::unauthorized(message)
}

/// Create a too-many-requests error with a message.
#[must_use]
pub fn too_many_requests(message: &'static str) -> ApiError {
    ApiError::too_many_requests(message)
}

/// Create a rate-limited error for auth endpoints.
#[must_use]
pub fn rate_limited() -> ApiError {
    too_many_requests(errors::RATE_LIMITED)
}

/// Build a session `Set-Cookie` header.
#[must_use]
pub fn session_set_cookie_header(session_token: &str, config: &CookieConfig) -> HeaderValue {
    session_cookie_header(session_token, config, ankh_constants::DEFAULT_SESSION_TTL)
}

/// Build a clearing `Set-Cookie` header.
#[must_use]
pub fn session_clear_cookie_header(config: &CookieConfig) -> HeaderValue {
    session_cookie_header("", config, Duration::from_secs(0))
}

/// Extract the current session token from request headers.
#[must_use]
pub fn current_session_id(headers: &HeaderMap, config: &CookieConfig) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|cookie| session_id_from_cookie(cookie, config.session_cookie_name.as_str()))
}

/// Extract a bearer token from request headers.
pub fn bearer_token(headers: &HeaderMap) -> Result<String, ApiError> {
    let auth = headers
        .get(AUTHORIZATION)
        .ok_or_else(|| ApiError::unauthorized("Missing authorization header"))?
        .to_str()
        .map_err(|_| ApiError::unauthorized("Invalid authorization header"))?;

    let token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or_else(|| ApiError::unauthorized("Invalid authorization header format"))?;

    if token.is_empty() {
        return Err(ApiError::unauthorized("Empty bearer token"));
    }

    Ok(token.to_string())
}

/// Build the raw `Set-Cookie` header value for a session token.
fn session_cookie_header(
    session_token: &str,
    config: &CookieConfig,
    max_age: Duration,
) -> HeaderValue {
    let max_age_seconds: i64 = max_age.as_secs().try_into().unwrap_or(i64::MAX);
    let secure = if config.secure { "; Secure" } else { "" };

    let value = format!(
        "{}={session_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_seconds}{secure}",
        config.session_cookie_name
    );
    HeaderValue::from_str(value.as_str()).expect("valid session Set-Cookie header")
}

/// Extract the session ID from a raw `Cookie` header value.
fn session_id_from_cookie(cookie: &str, session_cookie_name: &str) -> Option<String> {
    cookie.split(';').find_map(|part| {
        let part = part.trim();
        part.strip_prefix(session_cookie_name)
            .and_then(|suffix| suffix.strip_prefix('='))
            .map(|value| value.to_string())
            .filter(|value| !value.is_empty())
    })
}

/// Extracted auth session, if available.
pub struct AuthSession(
    /// Session data when authenticated.
    pub Option<Session>,
);

impl<S> FromRequestParts<S> for AuthSession
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let Some(state) = parts.extensions.get::<AnkhWebState>().cloned() else {
            return Err(ApiError::internal("missing Ankh web state"));
        };
        let Some(session_id) = current_session_id(&parts.headers, &state.config().cookie) else {
            return Ok(Self(None));
        };

        let mut db = state
            .db_pool()
            .get()
            .await
            .map_err(|err| ApiError::internal(err.to_string()))?;
        let session = match db
            .touch_session_if_stale(session_id.as_str(), SESSION_TOUCH_STALE_AFTER)
            .await
        {
            Ok(session) => Some(session),
            Err(DbError::SessionMissing(_)) => None,
            Err(err) => return Err(ApiError::internal(err.to_string())),
        };

        Ok(Self(session))
    }
}

/// Extractor that requires a valid web session.
pub struct RequireSession(
    /// Session data when authenticated.
    pub Session,
);

impl<S> FromRequestParts<S> for RequireSession
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let AuthSession(session) = AuthSession::from_request_parts(parts, state).await?;
        let session = session.ok_or_else(|| unauthorized(errors::UNAUTHORIZED))?;
        Ok(Self(session))
    }
}

/// Extractor that requires a valid web session for a user who is neither
/// waitlisted nor suspended.
///
/// Resolves the session like [`RequireSession`], then rejects with 403 when the
/// account is waitlisted or suspended. An unverified account passes. Use this
/// on product routes that a waitlisted user must not reach; use
/// [`RequireSession`] for routes a waitlisted user still needs (e.g. `me`,
/// `logout`, waitlist status).
pub struct RequireActiveUser(
    /// Session data for the authenticated, non-waitlisted, non-suspended user.
    pub Session,
);

impl<S> FromRequestParts<S> for RequireActiveUser
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Some(web_state) = parts.extensions.get::<AnkhWebState>().cloned() else {
            return Err(ApiError::internal("missing Ankh web state"));
        };
        let RequireSession(session) = RequireSession::from_request_parts(parts, state).await?;

        let db = web_state
            .db_pool()
            .get()
            .await
            .map_err(|err| ApiError::internal(err.to_string()))?;
        let account = db
            .account_state(UserRef::Email(session.email.as_str()))
            .await
            .map_err(|err| ApiError::internal(err.to_string()))?;
        if account.is_suspended() {
            return Err(ApiError::forbidden(errors::SUSPENDED));
        }
        if account.is_waitlisted() {
            return Err(ApiError::forbidden(errors::WAITLISTED));
        }

        Ok(Self(session))
    }
}

/// Extractor that requires a valid device bearer session.
///
/// Each valid use extends the session. A missing, expired, or revoked session,
/// and a session of a suspended user, get 401.
pub struct DeviceBearerSession(
    /// Validated device session.
    pub DeviceSession,
);

impl<S> FromRequestParts<S> for DeviceBearerSession
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let Some(state) = parts.extensions.get::<AnkhWebState>().cloned() else {
            return Err(ApiError::internal("missing Ankh web state"));
        };
        let token = bearer_token(&parts.headers)?;
        let db = state
            .db_pool()
            .get()
            .await
            .map_err(|err| ApiError::internal(err.to_string()))?;
        let session =
            db.validate_device_session(token.as_str())
                .await
                .map_err(|err| match err {
                    DbError::DeviceSessionMissing(_)
                    | DbError::DeviceSessionExpired(_)
                    | DbError::DeviceSessionRevoked(_) => ApiError::unauthorized("Unauthorized"),
                    _ => ApiError::internal(err.to_string()),
                })?;
        Ok(Self(session))
    }
}

/// Header key for a `Set-Cookie` response.
pub const SET_COOKIE_HEADER: HeaderName = SET_COOKIE;

#[cfg(test)]
mod tests {
    //! Unit tests for cookie extraction and instance-scoped rate limiters.

    use std::{
        net::{IpAddr, Ipv4Addr},
        num::NonZeroU32,
    };

    use axum::http::{HeaderMap, HeaderValue, header::COOKIE};

    use super::{RateLimiters, current_session_id};
    use crate::{CookieConfig, RateLimitConfig};

    fn nz(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).expect("non-zero test rate limit")
    }

    /// A session cookie in a subsequent `Cookie` header (HTTP/2 style) is
    /// found.
    #[test]
    fn finds_session_cookie_across_multiple_cookie_headers() {
        let config = CookieConfig::default();
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_static("theme=dark"));
        headers.append(
            COOKIE,
            HeaderValue::from_str(&format!("{}=tok-123; other=1", config.session_cookie_name))
                .expect("cookie header"),
        );

        assert_eq!(
            current_session_id(&headers, &config).as_deref(),
            Some("tok-123")
        );
    }

    /// Returns `None` when none of the `Cookie` headers carry the session
    /// cookie.
    #[test]
    fn returns_none_when_session_cookie_absent_across_headers() {
        let config = CookieConfig::default();
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_static("theme=dark"));
        headers.append(COOKIE, HeaderValue::from_static("lang=en"));

        assert_eq!(current_session_id(&headers, &config), None);
    }

    /// Exhausting one identifier's per-key quota rejects further calls for that
    /// identifier without draining the global bucket for other users.
    #[test]
    fn rate_limiters_enforce_per_key_without_draining_global() {
        let limiters = RateLimiters::new(&RateLimitConfig {
            user_login_per_minute: nz(2),
            user_login_global_per_minute: nz(3),
            ..RateLimitConfig::default()
        });

        assert!(limiters.check_login("flood@example.com").is_ok());
        assert!(limiters.check_login("flood@example.com").is_ok());
        assert!(limiters.check_login("flood@example.com").is_err());
        assert!(limiters.check_login("flood@example.com").is_err());
        assert!(limiters.check_login("flood@example.com").is_err());

        // Global bucket still has 1 token left because rejected per-key calls
        // did not consume global quota.
        assert!(limiters.check_login("other@example.com").is_ok());
        assert!(limiters.check_login("third@example.com").is_err());
    }

    /// Global quota caps total attempts across distinct identifiers.
    #[test]
    fn rate_limiters_enforce_global_limit_across_keys() {
        let limiters = RateLimiters::new(&RateLimitConfig {
            user_login_per_minute: nz(5),
            user_login_global_per_minute: nz(2),
            ..RateLimitConfig::default()
        });

        assert!(limiters.check_login("a@example.com").is_ok());
        assert!(limiters.check_login("b@example.com").is_ok());
        assert!(limiters.check_login("c@example.com").is_err());
    }

    /// Two separately constructed `RateLimiters` instances keep completely
    /// independent buckets for every endpoint.
    #[test]
    fn rate_limiters_are_isolated_between_instances() {
        let config = RateLimitConfig {
            user_login_per_minute: nz(2),
            user_login_global_per_minute: nz(2),
            signup_per_hour: nz(2),
            signup_global_per_hour: nz(2),
            password_reset_per_hour: nz(2),
            password_reset_global_per_hour: nz(2),
            device_auth_exchange_per_minute: nz(2),
            admin_login_global_per_minute: nz(2),
        };
        let first = RateLimiters::new(&config);
        let second = RateLimiters::new(&config);
        let ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));

        for _ in 0..2 {
            assert!(first.check_login("alice@example.com").is_ok());
            assert!(first.check_signup("alice@example.com").is_ok());
            assert!(first.check_password_reset("alice@example.com").is_ok());
            assert!(first.check_device_exchange(ip).is_ok());
            assert!(first.check_admin_login().is_ok());
        }
        assert!(first.check_login("alice@example.com").is_err());
        assert!(first.check_signup("alice@example.com").is_err());
        assert!(first.check_password_reset("alice@example.com").is_err());
        assert!(first.check_device_exchange(ip).is_err());
        assert!(first.check_admin_login().is_err());

        // Second instance starts fresh for every limiter.
        assert!(second.check_login("alice@example.com").is_ok());
        assert!(second.check_signup("alice@example.com").is_ok());
        assert!(second.check_password_reset("alice@example.com").is_ok());
        assert!(second.check_device_exchange(ip).is_ok());
        assert!(second.check_admin_login().is_ok());
    }
}
