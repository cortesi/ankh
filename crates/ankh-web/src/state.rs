//! Shared Ankh web application state.

use std::{
    future::Future,
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::Duration,
};

use ankh_constants::{
    ADMIN_LOGIN_GLOBAL_RATE_PER_MINUTE, DEVICE_AUTH_EXCHANGE_RATE_PER_MINUTE, DEVICE_SESSION_LIMIT,
    PASSWORD_RESET_GLOBAL_PER_HOUR, PASSWORD_RESET_RATE_PER_HOUR, SIGNUP_GLOBAL_PER_HOUR,
    SIGNUP_RATE_PER_HOUR, USER_LOGIN_GLOBAL_PER_MINUTE, USER_LOGIN_RATE_PER_MINUTE,
};
use ankh_db::AnkhDbPool;
use tokio::{task::JoinHandle, time::timeout};
use tokio_util::task::TaskTracker;

use super::updates::UpdatesConfig;
use crate::{
    admin::{AdminAudit, TracingAdminAudit},
    auth::RateLimiters,
    hooks::{NoopProductHooks, ProductHooks},
    mail::MailState,
};

/// Cookie behavior for browser web sessions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CookieConfig {
    /// Cookie name used for web sessions.
    pub session_cookie_name: String,
    /// Whether the session cookie should carry the Secure attribute.
    pub secure: bool,
}

impl Default for CookieConfig {
    fn default() -> Self {
        Self {
            session_cookie_name: "session".to_owned(),
            secure: true,
        }
    }
}

/// Device authorization route configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceAuthConfig {
    /// Browser login path used when a device authorize request has no web
    /// session.
    pub login_path: String,
    /// Maximum active device sessions for each user, or `None` for no limit.
    ///
    /// Every device sign-in applies it: the code exchange, the password
    /// login, and the browser device session. The default is
    /// [`DEVICE_SESSION_LIMIT`].
    pub session_limit: Option<u32>,
}

impl Default for DeviceAuthConfig {
    fn default() -> Self {
        Self {
            login_path: "/login".to_owned(),
            session_limit: Some(DEVICE_SESSION_LIMIT),
        }
    }
}

/// Rate limits for public authentication, device exchange, and admin login
/// endpoints.
///
/// Each field is a non-zero request quota for its fixed window (per minute or
/// per hour) and defaults to the corresponding constant in `ankh-constants`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateLimitConfig {
    /// Per-identifier login attempts allowed each minute (shared by web and
    /// device login).
    pub user_login_per_minute: NonZeroU32,
    /// Total login attempts allowed each minute across all identifiers.
    pub user_login_global_per_minute: NonZeroU32,
    /// Per-email signup attempts allowed each hour.
    pub signup_per_hour: NonZeroU32,
    /// Total signup attempts allowed each hour across all emails.
    pub signup_global_per_hour: NonZeroU32,
    /// Per-email password reset attempts allowed each hour.
    pub password_reset_per_hour: NonZeroU32,
    /// Total password reset attempts allowed each hour across all emails.
    pub password_reset_global_per_hour: NonZeroU32,
    /// Per-IP device authorization exchange attempts allowed each minute.
    pub device_auth_exchange_per_minute: NonZeroU32,
    /// Total sysadmin login attempts allowed each minute.
    pub admin_login_global_per_minute: NonZeroU32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            user_login_per_minute: const {
                NonZeroU32::new(USER_LOGIN_RATE_PER_MINUTE).expect("non-zero rate limit")
            },
            user_login_global_per_minute: const {
                NonZeroU32::new(USER_LOGIN_GLOBAL_PER_MINUTE).expect("non-zero rate limit")
            },
            signup_per_hour: const {
                NonZeroU32::new(SIGNUP_RATE_PER_HOUR).expect("non-zero rate limit")
            },
            signup_global_per_hour: const {
                NonZeroU32::new(SIGNUP_GLOBAL_PER_HOUR).expect("non-zero rate limit")
            },
            password_reset_per_hour: const {
                NonZeroU32::new(PASSWORD_RESET_RATE_PER_HOUR).expect("non-zero rate limit")
            },
            password_reset_global_per_hour: const {
                NonZeroU32::new(PASSWORD_RESET_GLOBAL_PER_HOUR).expect("non-zero rate limit")
            },
            device_auth_exchange_per_minute: const {
                NonZeroU32::new(DEVICE_AUTH_EXCHANGE_RATE_PER_MINUTE).expect("non-zero rate limit")
            },
            admin_login_global_per_minute: const {
                NonZeroU32::new(ADMIN_LOGIN_GLOBAL_RATE_PER_MINUTE).expect("non-zero rate limit")
            },
        }
    }
}

/// Shared Ankh web configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AnkhWebConfig {
    /// Optional email topics and dispatch settings.
    pub updates: UpdatesConfig,
    /// Cookie behavior.
    pub cookie: CookieConfig,
    /// Device authorization behavior.
    pub device_auth: DeviceAuthConfig,
    /// Authentication and admin login rate limits.
    pub rate_limits: RateLimitConfig,
}

/// Shared state required by the mountable Ankh public and admin routers.
///
/// Cloning shares the same underlying rate-limiter buckets, pools, and sinks
/// within one server instance, while separately constructed states have
/// independent rate limiters.
#[derive(Clone)]
pub struct AnkhWebState {
    /// Serialize task registration with shutdown. Network I/O runs outside the
    /// lock.
    submissions: Arc<Mutex<TaskTracker>>,
    /// Ankh identity database pool.
    db_pool: AnkhDbPool,
    /// Mail renderer and transport.
    mail: MailState,
    /// Runtime web configuration.
    config: AnkhWebConfig,
    /// Instance-scoped rate limiters for public auth and admin login endpoints.
    rate_limiters: Arc<RateLimiters>,
    /// Product cleanup hooks.
    hooks: Arc<dyn ProductHooks>,
    /// Admin audit event sink.
    admin_audit: Arc<dyn AdminAudit>,
    /// Best-effort hook failure messages recorded for inspection.
    hook_failures: Arc<Mutex<Vec<String>>>,
    /// Best-effort admin audit failure messages recorded for inspection.
    audit_failures: Arc<Mutex<Vec<String>>>,
}

impl AnkhWebState {
    /// Build shared web state with default config and no-op hooks.
    #[must_use]
    pub fn new(db_pool: AnkhDbPool, mail: MailState) -> Self {
        Self::with_config(db_pool, mail, AnkhWebConfig::default())
    }

    /// Build shared web state with explicit config and no-op hooks.
    #[must_use]
    pub fn with_config(db_pool: AnkhDbPool, mail: MailState, config: AnkhWebConfig) -> Self {
        config
            .updates
            .validate()
            .expect("invalid email topic catalog");
        let rate_limiters = Arc::new(RateLimiters::new(&config.rate_limits));
        Self {
            submissions: Arc::new(Mutex::new(TaskTracker::new())),
            db_pool,
            mail,
            config,
            rate_limiters,
            hooks: Arc::new(NoopProductHooks),
            admin_audit: Arc::new(TracingAdminAudit),
            hook_failures: Arc::new(Mutex::new(Vec::new())),
            audit_failures: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Registration and shutdown share a lock so no task can start after a
    /// drain.
    pub(crate) fn track<F>(&self, work: F) -> Option<JoinHandle<F::Output>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let tasks = self.submissions.lock().expect("submission tracker lock");
        (!tasks.is_closed()).then(|| tasks.spawn(work))
    }

    /// Stop accepting submissions and let committed attempts finish before
    /// shutdown.
    pub async fn drain_updates(&self) {
        let tasks = {
            let tasks = self.submissions.lock().expect("submission tracker lock");
            tasks.close();
            tasks.clone()
        };
        if timeout(Duration::from_secs(25), tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!("shutdown left unresolved email attempts");
        }
    }

    /// Return a copy of this state with product hooks installed.
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<dyn ProductHooks>) -> Self {
        self.hooks = hooks;
        self
    }

    /// Return a copy of this state with an admin audit sink installed.
    #[must_use]
    pub fn with_admin_audit(mut self, admin_audit: Arc<dyn AdminAudit>) -> Self {
        self.admin_audit = admin_audit;
        self
    }

    /// Return the Ankh identity database pool.
    #[must_use]
    pub fn db_pool(&self) -> &AnkhDbPool {
        &self.db_pool
    }

    /// Return the shared mail state.
    #[must_use]
    pub fn mail(&self) -> &MailState {
        &self.mail
    }

    /// Return the runtime web configuration.
    #[must_use]
    pub fn config(&self) -> &AnkhWebConfig {
        &self.config
    }

    /// Return the instance-scoped auth and admin rate limiters.
    #[must_use]
    pub(crate) fn rate_limiters(&self) -> &RateLimiters {
        &self.rate_limiters
    }

    /// Return the installed product hooks.
    #[must_use]
    pub fn hooks(&self) -> Arc<dyn ProductHooks> {
        self.hooks.clone()
    }

    /// Return the installed admin audit sink.
    #[must_use]
    pub fn admin_audit(&self) -> Arc<dyn AdminAudit> {
        self.admin_audit.clone()
    }

    /// Record a best-effort hook failure.
    pub fn record_hook_failure(&self, label: impl Into<String>, error: impl Into<String>) {
        let mut failures = self
            .hook_failures
            .lock()
            .expect("hook failure mutex poisoned");
        failures.push(format!("{}: {}", label.into(), error.into()));
    }

    /// Record a best-effort admin audit failure.
    pub fn record_audit_failure(&self, label: impl Into<String>, error: impl Into<String>) {
        let mut failures = self
            .audit_failures
            .lock()
            .expect("audit failure mutex poisoned");
        failures.push(format!("{}: {}", label.into(), error.into()));
    }

    /// Return and clear recorded hook failures.
    #[must_use]
    pub fn take_hook_failures(&self) -> Vec<String> {
        let mut failures = self
            .hook_failures
            .lock()
            .expect("hook failure mutex poisoned");
        failures.drain(..).collect()
    }

    /// Return and clear recorded admin audit failures.
    #[must_use]
    pub fn take_audit_failures(&self) -> Vec<String> {
        let mut failures = self
            .audit_failures
            .lock()
            .expect("audit failure mutex poisoned");
        failures.drain(..).collect()
    }
}
