//! Payloads for signed-in account controls.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::SessionId;

/// A live browser session. The ID identifies the session for revocation.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, TS)]
pub struct WebSessionInfo {
    /// Public session ID, independent of the cookie.
    pub id: SessionId,
    /// When the session started.
    pub created_at: DateTime<Utc>,
    /// When the server last recorded use of the session.
    pub last_used_at: DateTime<Utc>,
    /// When the session expires.
    pub expires_at: DateTime<Utc>,
    /// Whether this session made the request.
    pub current: bool,
}

/// One page of live sessions for the signed-in account.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, TS)]
pub struct WebSessionsResponse {
    /// Most recently created sessions first.
    pub sessions: Vec<WebSessionInfo>,
    /// Cursor for the next page, if any.
    pub next_cursor: Option<String>,
}

/// Password proof for the signed-in account.
#[derive(Deserialize, Serialize, TS)]
pub struct ReauthenticateRequest {
    /// Current password.
    pub password: String,
}

/// Replacement password for the signed-in account.
#[derive(Deserialize, Serialize, TS)]
pub struct ChangePasswordRequest {
    /// New password.
    pub new_password: String,
}

/// Request to verify a new contact address.
#[derive(Deserialize, Serialize, TS)]
pub struct ChangeEmailRequest {
    /// Address that must receive the confirmation link.
    pub email: String,
}

/// Dependencies and retention terms to show before account closure.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, TS)]
pub struct ClosurePreview {
    /// Names of organizations that block closure.
    pub owned_organizations: Vec<String>,
    /// Number of organization memberships.
    pub memberships: usize,
    /// Number of browser sessions.
    pub web_sessions: usize,
    /// Number of device sessions.
    pub device_sessions: usize,
    /// Product-specific record counts.
    #[ts(type = "Record<string, number>")]
    pub product: BTreeMap<String, i64>,
    /// Product policy for records kept after closure.
    pub retention: String,
}
