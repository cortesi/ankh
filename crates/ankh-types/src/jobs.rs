//! Redacted operator job reports.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A single job. Never include payloads, addresses or provider errors.
#[derive(Debug, Serialize, Deserialize)]
pub struct Job {
    /// Opaque scheduling identifier.
    pub id: Uuid,
    /// Handler or notification.
    pub kind: String,
    /// Elapsed time since enqueue.
    pub age_seconds: i64,
    /// Current dispatch state.
    pub state: String,
    /// Committed claims.
    pub attempts: i32,
    /// UTC time for queued work.
    pub next_attempt: Option<String>,
    /// Fixed diagnostic category.
    pub reason: Option<String>,
}

/// Aggregate job health, including reviewed topic attempts.
#[derive(Debug, Serialize, Deserialize)]
pub struct Doctor {
    /// Account diagnostics, absent on servers without the account report.
    pub account: Option<AccountHealth>,
    /// Failure totals for the responding process.
    pub failures: Option<FailureCounts>,
    /// Maintenance blocks all new claims.
    pub paused: bool,
    /// Leases past their deadlines.
    pub stuck: i64,
    /// Ready for over one minute.
    pub overdue: i64,
    /// Terminal or exhausted failures.
    pub quarantined: i64,
    /// Submissions without a definitive result.
    pub uncertain: i64,
}

/// Counts for one persisted operation, including one row per edge action.
#[derive(Debug, Serialize, Deserialize)]
pub struct ActionHealth {
    /// Fixed action name from the worker catalog.
    pub action: String,
    /// Work eligible for more than one minute without a claim.
    pub overdue: i64,
    /// Claims past their lease deadlines.
    pub stuck: i64,
    /// Terminal failures or exhausted retries.
    pub quarantined: i64,
    /// Attempts requiring investigation.
    pub uncertain: i64,
}

/// Health of this product's account database.
#[derive(Debug, Serialize, Deserialize)]
pub struct AccountHealth {
    /// Product component from the migration ledger.
    pub product: String,
    /// Installed identity version, absent if its ledger entry is missing.
    pub schema_version: Option<i32>,
    /// Version required by this binary.
    pub expected_schema_version: i32,
    /// The singleton account settings row is absent.
    pub missing_settings: bool,
    /// The singleton worker control row is absent. Claims fail closed.
    pub missing_worker_control: bool,
    /// Valid website sessions.
    pub web_sessions: i64,
    /// Valid device sessions.
    pub device_sessions: i64,
    /// Age of the oldest queued or running account message.
    pub oldest_mail_seconds: Option<i64>,
    /// Unpaused work is overdue or its lease has expired.
    pub stalled: bool,
    /// Outstanding problems by action. The catalog bounds the number of rows.
    pub actions: Vec<ActionHealth>,
}

/// Process-local totals since startup. These exclude the failure details.
#[derive(Debug, Serialize, Deserialize)]
pub struct FailureCounts {
    /// Best-effort product callbacks that failed.
    pub hooks: u64,
    /// Audit events the sink could not record.
    pub audit: u64,
}
