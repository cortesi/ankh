//! Public auth, org, and device-session payloads.

use std::{fmt, result};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use ts_rs::TS;

use crate::AccountStateKind;

/// Platform identifier for generic device sessions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, TS)]
#[ts(type = "string")]
pub enum DevicePlatform {
    /// macOS native device.
    Macos,
    /// Windows native device.
    Windows,
    /// Linux native device.
    Linux,
    /// Browser or web runtime.
    Web,
    /// A platform not known to this version of Ankh.
    Other(String),
}

impl DevicePlatform {
    /// Return the stable database value for this platform.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Web => "web",
            Self::Other(value) => value.as_str(),
        }
    }

    /// Parse a platform from a database string, preserving unknown values.
    #[must_use]
    pub fn parse_db(value: &str) -> Self {
        match value {
            "macos" => Self::Macos,
            "windows" => Self::Windows,
            "linux" => Self::Linux,
            "web" => Self::Web,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl fmt::Display for DevicePlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for DevicePlatform {
    fn serialize<S>(&self, serializer: S) -> result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DevicePlatform {
    fn deserialize<D>(deserializer: D) -> result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        if value.is_empty() {
            return Err(de::Error::custom("device platform cannot be empty"));
        }
        Ok(Self::parse_db(value.as_str()))
    }
}

/// Lightweight user info returned from auth endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct UserInfo {
    /// Stable ID of the displayed account.
    pub id: String,
    /// User's unique username.
    pub username: String,
    /// User email address.
    pub email: String,
    /// Current verification, waitlist and suspension state.
    pub state: AccountStateKind,
}

/// Response body for the current auth identity endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct AuthMeResponse {
    /// Current user if a web session is authenticated.
    pub user: Option<UserInfo>,
}

/// Request body for account signup.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct SignupRequest {
    /// Requested username.
    pub username: String,
    /// User email address.
    pub email: String,
    /// User password.
    pub password: String,
    /// Optional account invite token.
    pub invite_token: Option<String>,
    /// Optional organization invite token.
    pub org_invite_token: Option<String>,
    /// Key of the waitlist question shown on the form.
    pub question_key: Option<String>,
    /// Answer to the waitlist question.
    pub answer: Option<String>,
}

/// Request body for user login.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct LoginRequest {
    /// Email address or username.
    pub email: String,
    /// User password.
    pub password: String,
}

/// Response body for waitlist status.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct WaitlistStatusResponse {
    /// Whether waitlist mode is currently enabled.
    pub waitlist_enabled: bool,
    /// Current question when waitlisting applies.
    pub question: Option<SignupQuestion>,
}

/// Delivery progress and server-enforced wait before requesting another link.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct VerificationStatus {
    /// Latest delivery state, or verified once the link has been redeemed.
    pub state: String,
    /// Whole seconds until a new request is allowed.
    pub resend_after_seconds: u32,
}

/// Waitlist question shown at signup.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct SignupQuestion {
    /// Stable identifier.
    pub key: String,
    /// Question text.
    pub prompt: String,
    /// Optional explanation.
    pub help: Option<String>,
    /// Maximum number of Unicode code points.
    pub limit: u32,
    /// Whether the form requires a nonempty answer.
    pub required: bool,
}

/// Current answer or a replacement for the same question.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct SignupAnswer {
    /// Key of the displayed question.
    pub question_key: String,
    /// Empty to clear an optional answer.
    pub answer: String,
}

/// Verify the email address and optionally resume the initiating browser tab.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct VerifyEmailRequest {
    /// Single-use verification token.
    pub token: String,
    /// Opaque action ID from the tab that requested verification.
    #[ts(optional = nullable)]
    pub request: Option<String>,
}

/// Result of verifying an address. The browser must still obtain confirmation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct VerifyEmailResponse {
    /// True when the current browser session belongs to the verified account.
    pub matched_session: bool,
    /// Local confirmation page in the initiating browser, if still available.
    pub next_step: Option<String>,
}

/// Token for an invitation or address change.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct VerificationRequest {
    /// Raw verification token.
    pub token: String,
}

/// Request body for password reset email creation.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct ForgotPasswordRequest {
    /// Email address to send a reset link to.
    pub email: String,
}

/// Request body for password reset token validation.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct ValidateResetTokenRequest {
    /// Raw password reset token.
    pub token: String,
}

/// Response body for password reset token validation.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct ValidateResetTokenResponse {
    /// Whether the supplied password reset token is currently valid.
    pub valid: bool,
}

/// Request body for completing a password reset.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct ResetPasswordRequest {
    /// One-time password reset token.
    pub token: String,
    /// Replacement plaintext password.
    pub new_password: String,
}

/// Organization summary for UI display.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct OrgInfo {
    /// Organization ID, or namespace ID for personal organizations.
    pub id: String,
    /// Organization name.
    pub name: String,
    /// Optional display name.
    pub display_name: Option<String>,
    /// User's role in this organization.
    pub role: String,
    /// Whether this is a personal organization.
    pub is_personal: bool,
}

/// Request to create a new organization.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct CreateOrgInput {
    /// Organization name.
    pub name: String,
    /// Optional display name.
    pub display_name: Option<String>,
}

/// Current user's membership info in an organization.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct OrgMemberInfo {
    /// User ID.
    pub user_id: String,
    /// Username.
    pub username: String,
    /// Role in the organization.
    pub role: String,
}

/// Organization member info for UI display.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct MemberInfo {
    /// User ID.
    pub user_id: String,
    /// Username.
    pub username: String,
    /// Email address.
    pub email: String,
    /// Role in the organization.
    pub role: String,
}

/// Pending organization invite for UI display.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct InviteInfo {
    /// Invite ID.
    pub id: String,
    /// Email address invited.
    pub email: String,
    /// When the invite was created.
    pub created_at: String,
    /// When the invite expires.
    pub expires_at: String,
}

/// Organization invite details for acceptance flows.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct OrgInviteDetails {
    /// Organization name.
    pub org_name: String,
    /// Organization display name.
    pub org_display_name: Option<String>,
    /// Email the invite was sent to.
    pub invite_email: String,
}

/// Device session info for UI display.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct DeviceSessionInfo {
    /// Session ID.
    pub id: String,
    /// Device name.
    pub device_name: String,
    /// Platform identifier.
    pub platform: DevicePlatform,
    /// Status: active, revoked, or expired.
    pub status: String,
    /// When the session was created.
    pub created_at: String,
    /// When the session was last used.
    pub last_used_at: String,
    /// When the session expires.
    pub expires_at: String,
}

/// Query parameters for the browser device authorization flow.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct DeviceAuthorizationRequest {
    /// PKCE S256 code challenge.
    pub code_challenge: String,
    /// Loopback redirect port.
    pub redirect_port: u16,
    /// Caller-provided state echoed back to the loopback callback.
    pub state: String,
    /// Human-readable device name.
    pub device_name: String,
    /// Platform identifier supplied by the device client.
    pub platform: DevicePlatform,
}

/// Browser-bound request to accept an organization invitation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct PendingInvitation {
    /// Opaque reference to the pending action.
    pub request: String,
}

/// Current display and confirmation data for a pending device request.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct DeviceAuthorizationDetails {
    /// Display name supplied by the application.
    pub device_name: String,
    /// Platform supplied by the application.
    pub platform: DevicePlatform,
    /// Current browser account, if signed in.
    pub account: Option<UserInfo>,
    /// Whether the account has exhausted its device slots.
    pub at_limit: bool,
    /// Proof bound to this request and the current eligible web session.
    pub confirmation: Option<String>,
}

/// Explicit approval of the displayed account and device.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfirmationRequest {
    /// Opaque reference to the pending action.
    pub request: String,
    /// Proof from the most recent display of the request.
    pub confirmation: String,
}

/// Server-generated destination after device approval.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct DeviceAuthorizationResponse {
    /// Loopback callback URL.
    pub callback_url: String,
}

/// Request body for exchanging a device authorization code.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct DeviceTokenRequest {
    /// Raw one-time authorization code.
    pub code: String,
    /// PKCE verifier corresponding to the authorization challenge.
    pub code_verifier: String,
}

/// Response body for a device authorization token exchange.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, TS)]
pub struct DeviceTokenResponse {
    /// Identifier of the issued device session.
    pub session_id: String,
    /// Account authenticated by the exchange.
    pub account: UserInfo,
    /// Raw bearer token returned once.
    pub token: String,
    /// Human-readable device name.
    pub device_name: String,
    /// Platform identifier stored for the session.
    pub platform: DevicePlatform,
    /// When the device session expires.
    pub expires_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    //! Tests for public DTO serialization behavior.

    use serde_json::json;

    use super::{
        DevicePlatform, DeviceSessionInfo, ValidateResetTokenResponse, WaitlistStatusResponse,
    };

    /// Proves known device platforms serialize as stable strings.
    #[test]
    fn device_platform_serializes_as_string() {
        let serialized = serde_json::to_value(&DevicePlatform::Web).expect("serialize platform");

        assert_eq!(serialized, json!("web"));
    }

    /// Proves unknown device platforms are preserved instead of rejected.
    #[test]
    fn device_platform_preserves_unknown_database_values() {
        let parsed: DevicePlatform =
            serde_json::from_value(json!("plan9")).expect("deserialize platform");

        assert_eq!(parsed, DevicePlatform::Other("plan9".to_owned()));
        assert_eq!(parsed.as_str(), "plan9");
    }

    /// Proves DTOs use generic device-session naming.
    #[test]
    fn device_session_info_uses_generic_platform() {
        let session = DeviceSessionInfo {
            id: "session-id".to_owned(),
            device_name: "Browser Player".to_owned(),
            platform: DevicePlatform::Web,
            status: "active".to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            last_used_at: "2026-01-01T00:00:00Z".to_owned(),
            expires_at: "2026-01-02T00:00:00Z".to_owned(),
        };

        assert_eq!(session.platform, DevicePlatform::Web);
    }

    /// Proves waitlist status serializes as a typed JSON object envelope.
    #[test]
    fn waitlist_status_response_serializes_object_envelope() {
        let payload = WaitlistStatusResponse {
            waitlist_enabled: true,
            question: None,
        };
        let serialized = serde_json::to_value(&payload).expect("serialize waitlist status");

        assert_eq!(
            serialized,
            json!({ "waitlist_enabled": true, "question":null })
        );
        assert_eq!(
            serde_json::from_value::<WaitlistStatusResponse>(serialized)
                .expect("deserialize waitlist status"),
            payload
        );
    }

    /// Proves reset token validation serializes as a typed JSON object
    /// envelope.
    #[test]
    fn validate_reset_token_response_serializes_object_envelope() {
        let payload = ValidateResetTokenResponse { valid: true };
        let serialized = serde_json::to_value(&payload).expect("serialize reset token validity");

        assert_eq!(serialized, json!({ "valid": true }));
        assert_eq!(
            serde_json::from_value::<ValidateResetTokenResponse>(serialized)
                .expect("deserialize reset token validity"),
            payload
        );
    }
}
