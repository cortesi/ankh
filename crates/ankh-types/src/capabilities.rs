//! Public product options, operator options and shared errors.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{AccountRefusal, SignupQuestion};

/// Features available on the public website.
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct PublicCapabilities {
    /// Members can manage organizations.
    pub organizations: bool,
    /// Recipients can redeem an existing organization invitation.
    pub org_invites: bool,
    /// Question for new waitlist registrations.
    pub signup_question: Option<SignupQuestion>,
    /// Signed-in devices can submit reports.
    pub reports: bool,
    /// Disclosure to show before account closure, if available.
    pub closure_retention: Option<String>,
}

/// Commands offered to an authenticated operator.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminCapabilities {
    /// Product identifier.
    pub product: String,
    /// The operator can issue organization invitations.
    pub organization_invites: bool,
    /// The operator can inspect bug reports.
    pub reports: bool,
    /// The operator can use the shared waitlist release route.
    pub release: bool,
}

/// Failure returned by an Ankh endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    /// Correlates the failure with server logs.
    pub request_id: String,
    /// Stable reason and a message safe to display.
    pub error: ErrorDetail,
    /// Why an authenticated account cannot perform this action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<AccountRefusal>,
}

/// Client-facing error details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable error message.
    pub message: String,
}
