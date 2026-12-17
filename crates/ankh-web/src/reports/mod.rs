//! Opt-in Pinpoint submission and sysadmin routes. The product provides
//! [`crate::AnkhWebState`] to the merged router.

mod admin;
mod limits;
mod submit;

use std::{num::NonZeroU32, sync::Arc};

use axum::{Extension, Router, routing::put};
use governor::{DefaultDirectRateLimiter, DefaultKeyedRateLimiter, Quota, RateLimiter};
pub use limits::{MANIFEST_LIMIT, SubmitLimits};
use pinpoint_types::api::SUBMIT_ROUTE;
pub use pinpoint_types::api::UPLOAD_LIMIT;
use tokio::sync::Semaphore;
use uuid::Uuid;

/// At most eight requests can buffer a bundle at once per server.
const CONCURRENT_UPLOADS: usize = 8;

/// Pinpoint settings and shared admission limits.
#[derive(Clone)]
pub struct BugReports {
    /// The shared state.
    inner: Arc<Inner>,
}

/// The shared state of [`BugReports`].
struct Inner {
    /// A permit covers receipt, verification and insertion of one bundle.
    uploads: Semaphore,
    /// The limits of a submit.
    limits: SubmitLimits,
    /// The rate limiter of each account.
    per_user: DefaultKeyedRateLimiter<Uuid>,
    /// The rate limiter of all accounts together.
    total: DefaultDirectRateLimiter,
}

impl Default for BugReports {
    fn default() -> Self {
        Self::new(SubmitLimits::default())
    }
}

impl BugReports {
    /// Configure lower upload limits or a different rate budget.
    pub fn new(mut limits: SubmitLimits) -> Self {
        limits.upload_limit = limits.upload_limit.min(UPLOAD_LIMIT);
        limits.manifest_limit = limits.manifest_limit.min(MANIFEST_LIMIT);
        let per_user = RateLimiter::keyed(hourly(limits.per_user_per_hour));
        let total = RateLimiter::direct(hourly(limits.total_per_hour));
        Self {
            inner: Arc::new(Inner {
                uploads: Semaphore::new(CONCURRENT_UPLOADS),
                limits,
                per_user,
                total,
            }),
        }
    }

    /// Mount both submission and triage with one shared rate budget.
    pub fn router(self) -> Router {
        Router::new()
            .route(SUBMIT_ROUTE, put(submit::submit))
            .merge(admin::admin_router())
            .layer(Extension(self))
    }

    /// Takes one new bug report of `user` from the rate limits. Returns false
    /// when the account or the server is at its limit.
    fn take_rate(&self, user: Uuid) -> bool {
        self.inner.per_user.check_key(&user).is_ok() && self.inner.total.check().is_ok()
    }
}

/// Returns a quota of `count` in one hour, all available in one burst.
fn hourly(count: NonZeroU32) -> Quota {
    Quota::per_hour(count).allow_burst(count)
}
