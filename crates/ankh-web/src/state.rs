//! Shared Ankh web application state.

use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    io, iter,
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::Duration,
};

use ankh_constants::{
    ADMIN_LOGIN_GLOBAL_RATE_PER_MINUTE, DEVICE_AUTH_EXCHANGE_RATE_PER_MINUTE, DEVICE_SESSION_LIMIT,
    PASSWORD_RESET_GLOBAL_PER_HOUR, PASSWORD_RESET_RATE_PER_HOUR, SIGNUP_GLOBAL_PER_HOUR,
    SIGNUP_RATE_PER_HOUR, USER_LOGIN_GLOBAL_PER_MINUTE, USER_LOGIN_RATE_PER_MINUTE,
};
#[cfg(any(test, feature = "provider-fixtures"))]
use ankh_core::provider_adapter::fixtures::Fixture;
use ankh_core::{Accounts, DefaultAdapter, ProductAdapter, provider_adapter::Adapter};
use ankh_db::{
    AnkhDbPool, Migration,
    jobs::{Kind, Progress, progress},
};
use ankh_types::{SignupQuestion, jobs::FailureCounts};
use serde_json::Value;
use tokio::{task::JoinHandle, time::timeout};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::updates::UpdatesConfig;
use crate::{
    admin::{AdminAudit, TracingAdminAudit},
    auth::RateLimiters,
    builder::Organizations,
    hooks::{NoopProductHooks, ProductHooks},
    jobs::{self, Handler},
    lifecycle::{DrainStatus, Lifecycle},
    mail::MailState,
    private_check,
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
    /// Maximum active device sessions per account. The default is
    /// [`DEVICE_SESSION_LIMIT`]. Use `None` for no limit.
    pub session_limit: Option<u32>,
}

impl Default for DeviceAuthConfig {
    fn default() -> Self {
        Self {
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
    /// Per-identifier website login attempts allowed each minute.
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
    /// Public organization and invitation availability.
    pub organizations: Organizations,
    /// Use a product-specific admission operation in place of shared release.
    pub product_release: bool,
    /// Waitlist question offered at registration.
    pub signup_question: Option<SignupQuestion>,
    /// Disclosure to show before account closure. Absence disables closure.
    pub closure_retention: Option<String>,
    /// Email dispatch settings.
    pub updates: UpdatesConfig,
    /// Cookie behavior.
    pub cookie: CookieConfig,
    /// Device authorization behavior.
    pub device_auth: DeviceAuthConfig,
    /// Authentication and admin login rate limits.
    pub rate_limits: RateLimitConfig,
}

/// Retain only static diagnostic categories. A sink may return arbitrary
/// payloads, credentials or very large error messages.
const HISTORY: usize = 32;

/// The process total survives inspection and eviction of old entries.
#[derive(Default)]
struct Failures {
    /// Number observed since process start.
    total: u64,
    /// Ordered, fixed-size samples without error text.
    recent: VecDeque<&'static str>,
}

impl Failures {
    /// Preserve the newest labels and saturate the counter on overflow.
    fn record(&mut self, label: &'static str) {
        self.total = self.total.saturating_add(1);
        if self.recent.len() == HISTORY {
            self.recent.pop_front();
        }
        self.recent.push_back(label);
    }

    /// Drain the samples, preserving totals and allocated capacity.
    fn take(&mut self) -> Vec<String> {
        self.recent.drain(..).map(str::to_owned).collect()
    }
}

/// Diagnostics shared by all clones of this process's web state.
struct Diagnostics {
    /// Static dimensions keep both cardinality and logged content bounded.
    providers: BTreeMap<(&'static str, &'static str, &'static str), u64>,
    /// Optional product callbacks.
    hooks: Failures,
    /// Best-effort audit sink.
    audit: Failures,
    /// A failed database probe has no observed scheduler state.
    progress: Option<Progress>,
}

impl Default for Diagnostics {
    fn default() -> Self {
        Self {
            providers: BTreeMap::new(),
            hooks: Failures::default(),
            audit: Failures::default(),
            progress: Some(Progress::Healthy),
        }
    }
}

/// Shared state required by the mountable Ankh public and admin routers.
///
/// Cloning shares the same underlying rate-limiter buckets, pools, and sinks
/// within one server instance, while separately constructed states have
/// independent rate limiters.
#[derive(Clone)]
pub struct AnkhWebState {
    /// Registered clients for the product origin.
    pub(crate) providers: Vec<Adapter>,
    /// Registered product workers.
    pub(crate) handlers: Vec<Arc<dyn Handler>>,
    /// Local admission and activity accounting.
    pub(crate) lifecycle: Lifecycle,
    /// Keep diagnostics available until the other tasks have drained.
    pub(crate) private_tasks: TaskTracker,
    /// Stop private diagnostics after the application has drained.
    pub(crate) private_shutdown: CancellationToken,
    /// Signal worker loops before closing the task tracker.
    pub(crate) shutdown: CancellationToken,
    /// Prevent duplicate scheduler loops across clones.
    started: Arc<Mutex<bool>>,
    /// Shared account operations and product policy.
    accounts: Arc<Accounts>,
    /// Trusted origin for browser requests and pending actions.
    origin: Arc<str>,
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
    /// Bound diagnostics independently of the lifetime of this process.
    diagnostics: Arc<Mutex<Diagnostics>>,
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
        Self::configured(db_pool, mail, config, Arc::new(DefaultAdapter))
    }

    /// Shared account operations for this product.
    #[must_use]
    pub fn accounts(&self) -> Accounts {
        self.accounts.for_request(crate::request_id())
    }

    /// Install a loopback identity provider for isolated browser tests.
    #[cfg(any(test, feature = "provider-fixtures"))]
    #[must_use]
    pub fn with_provider_fixture(mut self, fixture: &Fixture, name: &str) -> Self {
        let adapter = fixture.adapter(name, self.origin());
        self.providers.retain(|p| p.provider() != name);
        self.providers.push(adapter);
        self
    }

    /// Return the configured client even when public rollout is disabled.
    pub(crate) fn provider(&self, name: &str) -> Option<&Adapter> {
        self.providers.iter().find(|p| p.provider() == name)
    }

    /// Trusted browser origin, from the configured public URL.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Bind the adapter and mail origin to this instance.
    pub(super) fn configured(
        db_pool: AnkhDbPool,
        mail: MailState,
        config: AnkhWebConfig,
        adapter: Arc<dyn ProductAdapter>,
    ) -> Self {
        let accounts = Accounts::new(db_pool.clone(), adapter, config.signup_question.clone())
            .with_organization_invites(config.organizations.accepts_invites());
        let rate_limiters = Arc::new(RateLimiters::new(&config.rate_limits));
        Self {
            providers: Vec::new(),
            handlers: Vec::new(),
            shutdown: CancellationToken::new(),
            private_tasks: TaskTracker::new(),
            private_shutdown: CancellationToken::new(),
            lifecycle: Lifecycle::default(),
            started: Arc::default(),
            origin: Arc::from(mail.link_url("/").trim_end_matches('/')),
            accounts: Arc::new(accounts),
            submissions: Arc::new(Mutex::new(TaskTracker::new())),
            db_pool,
            mail,
            config,
            rate_limiters,
            hooks: Arc::new(NoopProductHooks),
            admin_audit: Arc::new(TracingAdminAudit),
            diagnostics: Arc::default(),
        }
    }

    /// Install a product handler before starting workers.
    #[must_use]
    pub fn with_job_handler(mut self, handler: Arc<dyn Handler>) -> Self {
        self.handlers.push(handler);
        self
    }

    /// The builder requires exactly one handler for each enabled kind.
    #[must_use]
    pub fn has_job_handler(&self, kind: Kind) -> bool {
        self.handlers.iter().filter(|h| h.kind() == kind).count() == 1
    }

    /// Bind the task-local operator socket before activating this server.
    /// Only include non-secret diagnostics in the product callback.
    pub fn serve_private_checks(
        &self,
        migration: Migration<'static>,
        descriptor: Value,
        product: impl Fn() -> Value + Send + Sync + 'static,
    ) -> io::Result<()> {
        private_check::serve(self, migration, descriptor, product)
    }

    /// Run a fresh startup check and monitor the runtime every ten seconds.
    /// Call once before starting workers and routing traffic. A quiesced
    /// instance can activate without admitting requests.
    pub async fn activate(&self, migration: Migration<'static>, development: bool) -> bool {
        self.lifecycle.activate(self, migration, development).await
    }

    /// Serve readiness from local state even if the pool is exhausted.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.lifecycle.ready()
    }

    /// Close local admission synchronously before draining HTTP and workers.
    pub fn begin_drain(&self) {
        self.lifecycle.drain();
        self.shutdown.cancel();
    }

    /// Apply the writer's view of product suspension.
    pub(crate) fn set_quiesced(&self, paused: bool) {
        self.lifecycle.quiesce(paused);
    }

    /// Inspect local unfinished work independently of the product queue.
    #[must_use]
    pub fn drain_status(&self) -> DrainStatus {
        self.lifecycle.status()
    }

    /// Start bounded polling after migration and configuration checks.
    pub fn start_workers(&self) {
        let mut started = self.started.lock().expect("worker registration lock");
        if *started {
            return;
        }
        *started = true;
        for handler in iter::once(None).chain(self.handlers.iter().cloned().map(Some)) {
            drop(self.track(jobs::run(self.clone(), handler)));
        }
    }

    /// Process one pending notification synchronously for a test or local run.
    pub async fn run_mail_once(&self) -> ankh_db::Result<bool> {
        jobs::account(self).await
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
        self.begin_drain();
        self.drain_workers().await;
        self.close_private().await;
    }

    /// Stop the operator socket last, after collecting drain diagnostics.
    pub(crate) async fn close_private(&self) {
        self.private_shutdown.cancel();
        self.private_tasks.close();
        self.private_tasks.wait().await;
    }

    /// Wait for all work that can change application state.
    pub(crate) async fn drain_workers(&self) {
        let tasks = {
            let tasks = self.submissions.lock().expect("submission tracker lock");
            tasks.close();
            tasks.clone()
        };
        if timeout(Duration::from_secs(120), tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!(status = ?self.drain_status(), "shutdown left unresolved worker attempts");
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

    /// Record a best-effort hook failure without retaining caller data.
    pub fn record_hook_failure(&self, label: impl Into<String>, _error: impl Into<String>) {
        let category = match label.into().as_str() {
            "on_device_sessions_revoked" => "on_device_sessions_revoked: hook failed",
            "on_namespaces_deleted" => "on_namespaces_deleted: hook failed",
            "on_namespace_suspended" => "on_namespace_suspended: hook failed",
            "on_namespace_reinstated" => "on_namespace_reinstated: hook failed",
            "on_org_member_removed" => "on_org_member_removed: hook failed",
            _ => "other: hook failed",
        };
        self.diagnostics
            .lock()
            .expect("diagnostic lock")
            .hooks
            .record(category);
    }

    /// Emit one structured event and its process-local count. Never log request
    /// fields.
    pub(crate) fn record_provider(
        &self,
        provider: &str,
        event: &'static str,
        reason: &'static str,
    ) {
        let provider = match provider {
            "google" => "google",
            "github" => "github",
            "local" => "local",
            _ => "unknown",
        };
        let count = {
            let mut diagnostics = self.diagnostics.lock().expect("diagnostic lock");
            let value = diagnostics
                .providers
                .entry((provider, event, reason))
                .or_default();
            *value = value.saturating_add(1);
            *value
        };
        let product = self.mail.branding().app_name.as_str();
        tracing::info!(product, provider, event, reason, count, "provider activity");
    }

    /// Count audit sink failures without storing the sink's message.
    pub fn record_audit_failure(&self, _label: impl Into<String>, _error: impl Into<String>) {
        self.diagnostics
            .lock()
            .expect("diagnostic lock")
            .audit
            .record("admin_audit: audit failed");
    }

    /// Return and clear the latest hook failure labels.
    #[must_use]
    pub fn take_hook_failures(&self) -> Vec<String> {
        self.diagnostics
            .lock()
            .expect("diagnostic lock")
            .hooks
            .take()
    }

    /// Return and clear the latest audit failure labels.
    #[must_use]
    pub fn take_audit_failures(&self) -> Vec<String> {
        self.diagnostics
            .lock()
            .expect("diagnostic lock")
            .audit
            .take()
    }

    /// Return process totals even if earlier samples were drained.
    pub(crate) fn failure_counts(&self) -> FailureCounts {
        let diagnostics = self.diagnostics.lock().expect("diagnostic lock");
        FailureCounts {
            hooks: diagnostics.hooks.total,
            audit: diagnostics.audit.total,
        }
    }

    /// Check scheduler progress on the maintenance cadence. Report a state
    /// change once, even if a database outage persists across many ticks.
    pub(crate) async fn monitor_jobs(&self) {
        let current = match self.db_pool.get().await {
            Ok(db) => progress(db.client()).await.ok(),
            Err(_) => None,
        };
        {
            let mut diagnostics = self.diagnostics.lock().expect("diagnostic lock");
            if diagnostics.progress == current {
                return;
            }
            diagnostics.progress = current;
        }
        self.report_progress(current);
    }

    /// Record the change without queue payloads or database errors.
    fn report_progress(&self, current: Option<Progress>) {
        let product = self.mail.branding().app_name.as_str();
        match current {
            Some(Progress::Healthy | Progress::Paused) => {
                tracing::info!(product, ?current, "worker status changed")
            }
            Some(Progress::Overdue) => tracing::warn!(
                product,
                "work has awaited a claim for over one minute. Run jobs doctor"
            ),
            _ => tracing::error!(
                product,
                ?current,
                "worker health check failed. Run jobs doctor"
            ),
        }
    }
}
