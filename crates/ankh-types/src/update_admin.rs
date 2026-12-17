//! Sysadmin API for email topics and releases.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::admin::UserTargetRequest;

/// Filters for update lists. Personal identifiers go in the request body.
#[derive(Default, Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    /// Maximum number of records.
    pub limit: Option<i64>,
    /// Opaque continuation for the same filters.
    pub cursor: Option<String>,
    /// Topic key.
    pub topic: Option<String>,
    /// Subscription, recipient, or release state.
    pub state: Option<String>,
    /// Current eligibility.
    pub eligible: Option<bool>,
    /// Release key.
    pub key: Option<String>,
    /// Select test recipients only.
    pub tests: Option<bool>,
    /// Include retired topics.
    pub all: Option<bool>,
    /// Include membership periods.
    pub history: Option<bool>,
}

/// Add a permanent topic key.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopicCreateRequest {
    /// Permanent key.
    pub key: String,
    /// Display label.
    pub label: String,
}

/// Correct a topic label without changing its purpose.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopicEditRequest {
    /// Replacement label.
    pub label: String,
}

/// Inspect a complete destination list without reserving a submission.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DryRunRequest {
    /// Either test or send.
    pub operation: String,
    /// Request ID for a marked copy.
    pub request: Option<Uuid>,
    /// Require this exact account as the sole destination.
    pub only_user: Option<Uuid>,
    /// Expected release key, if supplied.
    pub confirm: Option<String>,
}

/// Change the mode for the current product.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeRequest {
    /// Requested mode.
    pub mode: String,
    /// Current control revision.
    pub revision: i64,
    /// Expected host.
    pub confirm: String,
}

/// Record a direct request from a verified account.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribeRequest {
    /// Verified account identifier.
    pub user_id: Uuid,
    /// Topic key.
    pub topic: String,
}

/// End a specific subscription.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsubscribeRequest {
    /// Current account.
    pub user: UserTargetRequest,
    /// Topic key.
    pub topic: String,
    /// Active subscription ID.
    pub subscription: Uuid,
    /// Expected topic key.
    pub confirm: String,
}

/// Freeze content and audience.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewRequest {
    /// Topic key.
    pub topic: String,
    /// Release key.
    pub key: String,
    /// Subject line.
    pub subject: String,
    /// Markdown source.
    pub body: String,
    /// Existing draft to replace.
    pub replace: Option<Uuid>,
    /// Create a users draft without any live audience.
    #[serde(default)]
    pub test_only: bool,
}

/// Filter a release by account.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientsRequest {
    /// Account ID or email.
    pub user: Option<UserTargetRequest>,
}

/// Discard or cancel a release.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRequest {
    /// Expected release key.
    pub confirm: String,
}

/// Confirm a reviewed release.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    /// Expected release key.
    pub confirm: String,
    /// Checksum from the dry run.
    pub review: String,
    /// Require this exact account as the sole destination.
    pub only_user: Option<Uuid>,
}

/// Send one test copy.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestRequest {
    /// Idempotency key.
    pub request: Uuid,
    /// Checksum from the dry run.
    pub review: String,
    /// Require this exact account as the sole destination.
    pub only_user: Option<Uuid>,
}

/// Result of a send confirmation.
#[derive(Debug, Serialize, Deserialize)]
pub struct ConfirmResponse {
    /// Control revision for all subsequent steps.
    pub revision: i64,
    /// Recipients that no longer qualify.
    pub skipped: i64,
    /// No audience to send to.
    pub empty: bool,
}

/// Process at most one subscriber.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRequest {
    /// Expected release key.
    pub confirm: String,
    /// Control revision at confirmation.
    pub revision: i64,
    /// Checksum from the dry run.
    pub review: String,
    /// Require this exact account as the sole destination.
    pub only_user: Option<Uuid>,
}

/// Result of one delivery step.
#[derive(Debug, Serialize, Deserialize)]
pub struct StepResponse {
    /// Processed recipient, if any.
    pub recipient_id: Option<Uuid>,
    /// Disposition of that recipient.
    pub outcome: Option<String>,
    /// Whether the step made a provider submission.
    pub submitted: bool,
    /// Whether pending subscribers remain.
    pub pending: bool,
    /// Earliest next claim timestamp.
    pub next_claim_at: Option<String>,
    /// Delay until that time on the server clock.
    pub wait_ms: u64,
}

/// Record evidence for an attempt or request a retry.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveRequest {
    /// Provider outcome.
    pub outcome: Option<String>,
    /// Provider message identifier for acceptance.
    pub message_id: Option<String>,
    /// Evidence reference for a new decision.
    pub evidence: Option<String>,
    /// Request a retry for a temporary rejection.
    pub retry: bool,
    /// Expected release key for a retry.
    pub confirm: Option<String>,
}
