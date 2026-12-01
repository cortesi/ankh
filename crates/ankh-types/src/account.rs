//! Account state names and the device password login payloads.
//!
//! The admin user payloads report account state names, so the TypeScript
//! declaration set includes [`AccountStateKind`]. The other payloads serve
//! native device clients and the admin command line, so the set does not
//! include them.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::DevicePlatform;

/// Stable name of an account state.
///
/// The database stores these names, and the admin API reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AccountStateKind {
    /// The email address is not verified, and the account is not on the
    /// waitlist.
    Unverified,
    /// The email address is not verified, and the account is on the waitlist.
    UnverifiedWaitlisted,
    /// The email address is verified, and the account is on the waitlist.
    VerifiedWaitlisted,
    /// The email address is verified, and the account is released.
    Active,
    /// The owner suspended the account.
    Suspended,
}

impl AccountStateKind {
    /// Every account state name, in lifecycle order.
    pub const ALL: [Self; 5] = [
        Self::Unverified,
        Self::UnverifiedWaitlisted,
        Self::VerifiedWaitlisted,
        Self::Active,
        Self::Suspended,
    ];

    /// Return the stable storage name of this state.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::UnverifiedWaitlisted => "unverified_waitlisted",
            Self::VerifiedWaitlisted => "verified_waitlisted",
            Self::Active => "active",
            Self::Suspended => "suspended",
        }
    }

    /// Parse a stable storage name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }
}

/// Reason that an account cannot sign in to a device, as a client sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InactiveState {
    /// The email address is not verified.
    Unverified,
    /// The account waits on the waitlist.
    Waitlisted,
    /// The owner suspended the account.
    Suspended,
}

impl InactiveState {
    /// Return the stable wire name of this state.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Waitlisted => "waitlisted",
            Self::Suspended => "suspended",
        }
    }
}

/// Body of a 403 response that refuses a device sign-in for an inactive
/// account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRefusal {
    /// Why the account is not active.
    pub state: InactiveState,
    /// Human-readable explanation.
    pub message: String,
}

/// Request body for the device password login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLoginRequest {
    /// Account email address.
    pub email: String,
    /// Account password.
    pub password: String,
    /// Human-readable device name.
    pub device_name: String,
    /// Platform of the device.
    pub platform: DevicePlatform,
}

/// Account summary in a device login response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLoginAccount {
    /// Account email address.
    pub email: String,
}

/// Response body for a successful device password login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLoginResponse {
    /// Raw device session bearer token, returned once.
    pub token: String,
    /// Device session ID.
    pub session_id: String,
    /// Signed-in account.
    pub account: DeviceLoginAccount,
}

#[cfg(test)]
mod tests {
    //! Tests for account state names and device login payloads.

    use serde_json::json;

    use super::{AccountRefusal, AccountStateKind, InactiveState};

    /// Proves each state name round-trips through its storage form and serde.
    #[test]
    fn account_state_names_round_trip() {
        for kind in AccountStateKind::ALL {
            assert_eq!(AccountStateKind::parse(kind.as_str()), Some(kind));
            assert_eq!(
                serde_json::to_value(kind).expect("serialize kind"),
                json!(kind.as_str())
            );
        }
        assert_eq!(AccountStateKind::parse("waitlisted"), None);
    }

    /// Proves the refusal body has the documented wire shape.
    #[test]
    fn refusal_serializes_state_and_message() {
        let refusal = AccountRefusal {
            state: InactiveState::Waitlisted,
            message: "wait".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&refusal).expect("serialize refusal"),
            json!({ "state": "waitlisted", "message": "wait" })
        );
        assert_eq!(InactiveState::Suspended.as_str(), "suspended");
    }
}
