//! Admission and activity accounting for one process. Never write a product
//! control during local shutdown.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use ankh_db::{AnkhDbPool, Error, Migration};
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use tokio::{
    sync,
    time::{self, Instant, MissedTickBehavior, timeout},
};
use uuid::Uuid;

use crate::{AnkhWebState, private_check};

/// Do not keep an instance in service indefinitely on a stale result.
const MAX_AGE: Duration = Duration::from_secs(60);
/// Leave time between attempts even when a check times out.
const INTERVAL: Duration = Duration::from_secs(10);
/// Includes time waiting for an application connection.
pub const LIMIT: Duration = Duration::from_secs(8);

/// Snapshot for the operator and the product's acknowledgement loop.
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct DrainStatus {
    /// Irreversible local shutdown.
    pub draining: bool,
    /// Product-wide suspension, independent of shutdown.
    pub quiesced: bool,
    /// HTTP handlers still running.
    pub requests: usize,
    /// Polls that can commit a claim or have work in flight.
    pub claims: usize,
    /// Committed job attempts still in this process.
    pub leases: usize,
    /// Maintenance and detached admin submissions.
    pub background: usize,
    /// Number of active scheduler loops.
    pub workers: usize,
    /// Last compatibility failure, without credentials or query text.
    pub diagnostic: Option<&'static str>,
}

impl DrainStatus {
    /// An idle scheduler may keep polling while the product is paused.
    #[must_use]
    pub fn idle(&self) -> bool {
        self.requests == 0 && self.claims == 0 && self.leases == 0 && self.background == 0
    }
}

/// The admission decision and work registration share one lock. A drain
/// snapshot cannot miss work admitted before its transition.
#[derive(Default)]
struct Local {
    /// Work and control flags.
    status: DrainStatus,
    /// Servers that opt into runtime checks must pass before doing work.
    managed: bool,
    /// A successful private check cannot activate a server.
    active: bool,
    /// Only a successful compatibility check advances this timestamp.
    success: Option<Instant>,
}

impl Local {
    /// An expired or incompatible instance cannot claim new work.
    fn ready(&self) -> bool {
        self.active
            && !self.status.draining
            && !self.status.quiesced
            && self.success.is_some_and(|last| last.elapsed() < MAX_AGE)
    }

    /// Direct job runners and the standalone demo have no deployment monitor.
    fn permitted(&self) -> bool {
        if self.managed {
            self.ready()
        } else {
            !self.status.draining && !self.status.quiesced
        }
    }

    /// Retain a result across connection faults only. A known schema or
    /// privilege mismatch invalidates it immediately.
    fn record(&mut self, fault: Option<Fault>) {
        match fault {
            None => self.success = Some(Instant::now()),
            Some(Fault::Unavailable) => {}
            Some(Fault::Mismatch) => self.success = None,
        }
        self.status.diagnostic = fault.map(|failure| match failure {
            Fault::Unavailable => "database unavailable",
            Fault::Mismatch => "incompatible runtime",
        });
    }
}

/// Sanitized health classification.
#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// A bounded probe could not complete.
    Unavailable,
    /// The connected database does not meet this binary's contract.
    Mismatch,
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        match error {
            Error::Pool(_) => Self::Unavailable,
            Error::Postgres(error)
                if error.code().is_none_or(|code| {
                    matches!(&code.code()[..2], "08" | "40" | "53" | "55" | "57" | "58")
                }) =>
            {
                Self::Unavailable
            }
            _ => Self::Mismatch,
        }
    }
}

/// Locks are independent so HTTP probes never queue behind database I/O.
#[derive(Clone)]
pub struct Lifecycle {
    /// Pin this process's configured test operator across all checks.
    pub operator: Result<Option<Uuid>, Fault>,
    /// Synchronous admission checks.
    local: Arc<Mutex<Local>>,
    /// Serialize periodic and operator checks.
    pub serial: Arc<sync::Mutex<()>>,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            operator: private_check::configured(),
            local: Arc::default(),
            serial: Arc::default(),
        }
    }
}

/// Keep counts correct when a handler is cancelled or panics.
pub struct Activity {
    /// Instance that accepted the work.
    lifecycle: Lifecycle,
    /// Counter to release on drop.
    counter: fn(&mut DrainStatus) -> &mut usize,
}

impl Drop for Activity {
    fn drop(&mut self) {
        let mut local = self.lifecycle.local.lock().expect("lifecycle lock");
        *(self.counter)(&mut local.status) -= 1;
    }
}

impl Lifecycle {
    /// Mark an instance as managed before exposing the private socket.
    pub fn manage(&self) {
        self.local.lock().expect("lifecycle lock").managed = true;
    }

    /// Activation permits serving even while product controls suspend
    /// admission.
    pub fn active(&self) -> bool {
        self.local.lock().expect("lifecycle lock").active
    }

    /// Read the admission decision without waiting for the database.
    pub fn ready(&self) -> bool {
        self.local.lock().expect("lifecycle lock").ready()
    }

    /// Read a consistent snapshot.
    pub fn status(&self) -> DrainStatus {
        self.local.lock().expect("lifecycle lock").status
    }

    /// Prevent admission before cancelling scheduler tasks.
    pub fn drain(&self) {
        self.local.lock().expect("lifecycle lock").status.draining = true;
    }

    /// Pause and resume cannot undo a local drain.
    pub fn quiesce(&self, paused: bool) {
        self.local.lock().expect("lifecycle lock").status.quiesced = paused;
    }

    /// Reject new work after admission closes. Already admitted work can
    /// acquire its lease and finish while draining.
    fn register(&self, counter: fn(&mut DrainStatus) -> &mut usize, new: bool) -> Option<Activity> {
        let mut local = self.local.lock().expect("lifecycle lock");
        if new && !local.permitted() {
            return None;
        }
        *counter(&mut local.status) += 1;
        Some(Activity {
            lifecycle: self.clone(),
            counter,
        })
    }

    /// Count a claim attempt before issuing the first SQL statement.
    pub fn claim(&self) -> Option<Activity> {
        self.register(|s| &mut s.claims, true)
    }

    /// Count a committed claim until its completion.
    pub fn lease(&self) -> Activity {
        self.register(|s| &mut s.leases, false)
            .expect("already admitted")
    }

    /// Count scheduler loops separately from jobs.
    pub fn worker(&self) -> Activity {
        self.register(|s| &mut s.workers, false).expect("scheduler")
    }

    /// Account for work that can outlive an HTTP handler.
    pub fn background(&self) -> Option<Activity> {
        self.register(|s| &mut s.background, true)
    }

    /// Invalidate readiness on a failed private compatibility check too.
    pub fn record(&self, fault: Option<Fault>) {
        self.local.lock().expect("lifecycle lock").record(fault);
    }

    /// Start a single monitor after passing the first check.
    pub async fn activate(
        &self,
        state: &AnkhWebState,
        migration: Migration<'static>,
        development: bool,
    ) -> bool {
        self.manage();
        if !self.refresh(state.db_pool(), &migration, development).await {
            return false;
        }
        {
            let mut local = self.local.lock().expect("lifecycle lock");
            if local.status.draining || local.active || local.success.is_none() {
                return false;
            }
            local.active = true;
        }
        let server = state.clone();
        state.track(async move {
            let mut interval = time::interval_at(Instant::now() + INTERVAL, INTERVAL);
            interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = server.shutdown.cancelled() => break,
                    _ = interval.tick() => {
                        if !server.lifecycle.refresh(server.db_pool(), &migration, development).await {
                            tracing::warn!(diagnostic = ?server.lifecycle.status().diagnostic, "runtime check failed");
                        }
                    }
                }
            }
        }).is_some()
    }

    /// Use the same schema and role checks as the builder. Development
    /// connections can own the schema.
    pub(super) async fn refresh(
        &self,
        pool: &AnkhDbPool,
        migration: &Migration<'_>,
        development: bool,
    ) -> bool {
        let _serial = self.serial.lock().await;
        let check = async {
            let mut db = pool.get().await?;
            if development {
                migration.verify_schema(db.client_mut()).await?;
            } else {
                migration.verify_runtime(db.client_mut()).await?;
                // After activation an operator failure blocks release checks
                // independently of the database health that serves customers.
                if !self.active() {
                    private_check::check_operator(db.client(), self.operator).await?;
                }
            }
            Ok::<(), Fault>(())
        };
        let result = timeout(LIMIT, check)
            .await
            .unwrap_or(Err(Fault::Unavailable));
        self.record(result.err());
        result.is_ok()
    }
}

/// Mount around the complete product router. Diagnostics stay reachable
/// during shutdown and never count as outstanding application work.
pub async fn track_request(
    State(state): State<AnkhWebState>,
    request: Request,
    next: Next,
) -> Response {
    if matches!(
        request.uri().path(),
        "/health/live" | "/health/ready" | "/health/build"
    ) {
        return next.run(request).await;
    }
    let Some(_request) = state.lifecycle.register(|s| &mut s.requests, true) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::{Fault, Lifecycle};

    #[test]
    fn confirmed_mismatch_invalidates_cached_health_and_rejects_claims() {
        let instance = Lifecycle::default();
        instance.manage();
        assert!(instance.claim().is_none());
        instance.record(None);
        assert!(!instance.ready());
        instance.local.lock().unwrap().active = true;
        assert!(instance.ready());
        let work = instance.claim().unwrap();
        let lease = instance.lease();
        instance.record(Some(Fault::Mismatch));
        assert!(!instance.ready());
        assert!(instance.claim().is_none());
        assert_eq!(instance.status().leases, 1);
        instance.record(None);
        assert!(instance.ready());
        instance.quiesce(true);
        assert!(!instance.ready());
        assert!(!instance.status().idle());
        instance.drain();
        instance.quiesce(false);
        assert!(!instance.ready());
        drop((work, lease));
        assert!(instance.status().idle());
    }
}
