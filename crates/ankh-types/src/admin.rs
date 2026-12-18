//! Shared admin API request and response payloads.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{AccountStateKind, DevicePlatform};

/// Request body for sysadmin login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct AdminLoginRequest {
    /// Sysadmin email address.
    pub email: String,
    /// Sysadmin password.
    pub password: String,
}

/// Sysadmin identity returned by authentication flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SysadminIdentity {
    /// Sysadmin ID.
    pub id: String,
    /// Sysadmin email address.
    pub email: String,
}

/// Response body for successful admin login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct LoginResponse {
    /// Bearer token to use for authenticated requests.
    pub token: String,
    /// Token expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// Authenticated sysadmin identity.
    pub sysadmin: SysadminIdentity,
}

/// Sysadmin summary in list responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SysadminSummary {
    /// Sysadmin ID.
    pub id: String,
    /// Sysadmin email address.
    pub email: String,
    /// When the sysadmin was created.
    pub created_at: DateTime<Utc>,
    /// When the sysadmin last logged in, if ever.
    pub last_login_at: Option<DateTime<Utc>>,
}

/// Response body for listing sysadmins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ListSysadminsResponse {
    /// List of sysadmins.
    pub sysadmins: Vec<SysadminSummary>,
    /// Cursor for fetching the next page, if more results exist.
    pub next_cursor: Option<String>,
}

/// Response body for the authenticated sysadmin identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WhoamiResponse {
    /// Authenticated sysadmin info.
    pub sysadmin: SysadminSummary,
}

/// User summary in list responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct UserSummary {
    /// User ID.
    pub id: String,
    /// User's unique username.
    pub username: String,
    /// User email address.
    pub email: String,
    /// When the user was created.
    pub created_at: DateTime<Utc>,
    /// When the email was verified, if ever.
    pub verified_at: Option<DateTime<Utc>>,
    /// Account state.
    pub state: AccountStateKind,
    /// When the owner suspended the account. The value is null unless
    /// `state` is `suspended`.
    pub suspended_at: Option<DateTime<Utc>>,
    /// Current answer to the configured signup question, for the operator only.
    pub signup_answer: Option<String>,
}

/// Only operator endpoints accept these private selectors.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListUsersParams {
    /// Page size.
    pub limit: Option<i64>,
    /// Continuation bound to these filters.
    pub cursor: Option<String>,
    /// Literal substring, case insensitive.
    pub email: Option<String>,
    /// Match one effective account state.
    pub state: Option<AccountStateKind>,
    /// Start with the earliest signup.
    #[serde(default)]
    pub oldest_first: bool,
}

/// An organization affected by deletion.
#[derive(Debug, Serialize, Deserialize)]
pub struct OwnedOrganization {
    /// Organization UUID.
    pub id: String,
    /// Namespace name.
    pub name: String,
}

/// Delivery status without provider data or a recipient address.
#[derive(Debug, Serialize, Deserialize)]
pub struct Notification {
    /// Job ID for operator diagnostics.
    pub id: String,
    /// Notification purpose.
    pub kind: String,
    /// Current worker result.
    pub state: String,
    /// When the operation queued the notice.
    pub created_at: DateTime<Utc>,
}

/// Account inspection as of a single database statement.
#[derive(Debug, Serialize, Deserialize)]
pub struct UserInspection {
    /// Identity, effective state, verification, suspension and signup answer.
    #[serde(flatten)]
    pub user: UserSummary,
    /// Person or operator test account.
    pub kind: String,
    /// Underlying waitlist hold, even during suspension.
    pub waitlisted: bool,
    /// Configured credentials. No provider subject or password material.
    pub sign_in_methods: Vec<String>,
    /// Number of unexpired, unrevoked web sessions.
    pub web_sessions: i64,
    /// Number of unexpired, unrevoked device sessions.
    pub device_sessions: i64,
    /// Owned organizations.
    pub owned_organizations: Vec<OwnedOrganization>,
    /// Most recent account notices.
    pub notifications: Vec<Notification>,
}

/// Response body for listing users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ListUsersResponse {
    /// List of users.
    pub users: Vec<UserSummary>,
    /// Cursor for fetching the next page, if more results exist.
    pub next_cursor: Option<String>,
}

/// User detail in get responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct UserDetail {
    /// User ID.
    pub id: String,
    /// User's unique username.
    pub username: String,
    /// ID of the personal namespace of the user, which the username names.
    pub namespace_id: String,
    /// User email address.
    pub email: String,
    /// When the user was created.
    pub created_at: DateTime<Utc>,
    /// When the email was verified, if ever.
    pub verified_at: Option<DateTime<Utc>>,
    /// Account state.
    pub state: AccountStateKind,
    /// When the owner suspended the account. The value is null unless
    /// `state` is `suspended`.
    pub suspended_at: Option<DateTime<Utc>>,
    /// Most recent session activity, if any sessions exist.
    pub last_session_at: Option<DateTime<Utc>>,
}

/// Request body for creating a user without a password.
///
/// The account is active at once and cannot sign in with a password. An
/// administrator issues its device sessions, so it serves as a test account.
/// The response is the [`UserDetail`] of the new user.
///
/// The admin command line uses it, so the TypeScript declaration set does not
/// include it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateUserRequest {
    /// User email address.
    pub email: String,
    /// Username, which also names the personal namespace of the user.
    pub username: String,
}

/// Request body for releasing a waitlisted user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ReleaseUserRequest {
    /// UUID resolved by the operator during preview.
    pub id: String,
    /// State observed before confirmation.
    pub expected_state: AccountStateKind,
}

/// Response body for releasing a waitlisted user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ReleaseUserResponse {
    /// User email address.
    pub email: String,
    /// Resolved account UUID.
    pub id: String,
    /// Resulting account state.
    pub state: AccountStateKind,
    /// Queued notice, if any.
    pub notice_id: Option<String>,
}

/// Request body that names one user by ID or by email.
///
/// The suspend and reinstate routes take it. The admin command line uses it,
/// so the TypeScript declaration set does not include it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserTargetRequest {
    /// User ID.
    pub id: Option<String>,
    /// User email.
    pub email: Option<String>,
}

/// Response body for an account state change by the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStateResponse {
    /// User email address.
    pub email: String,
    /// Account state after the change.
    pub state: AccountStateKind,
    /// Number of web sessions that the change revoked.
    pub revoked_web_sessions: u64,
    /// Number of device sessions that the change revoked.
    pub revoked_device_sessions: u64,
}

/// Request body for inviting a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct InviteUserRequest {
    /// User email to invite.
    pub email: String,
}

/// Action taken by the invite endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum InviteAction {
    /// Invite email sent.
    Invited,
    /// Existing waitlisted user released.
    Released,
    /// User already active.
    AlreadyActive,
}

/// Response body for inviting a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct InviteUserResponse {
    /// User email address.
    pub email: String,
    /// Action taken for the invite request.
    pub action: InviteAction,
}

/// Session summary in list responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SessionSummary {
    /// Session ID.
    pub id: String,
    /// User ID that owns this session.
    pub user_id: String,
    /// User email.
    pub user_email: String,
    /// Computed status based on revoked_at and expires_at.
    pub status: String,
    /// When the session was created.
    pub created_at: DateTime<Utc>,
    /// When the session was last used.
    pub last_seen_at: DateTime<Utc>,
    /// When the session expires.
    pub expires_at: DateTime<Utc>,
    /// When the session was revoked, if ever.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Response body for listing sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ListSessionsResponse {
    /// List of sessions.
    pub sessions: Vec<SessionSummary>,
    /// Cursor for fetching the next page, if more results exist.
    pub next_cursor: Option<String>,
}

/// Device session summary in admin list responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct DeviceSessionSummary {
    /// Session ID.
    pub id: String,
    /// User ID that owns this session.
    pub user_id: String,
    /// User email.
    pub user_email: String,
    /// Device name for the session.
    pub device_name: String,
    /// Platform identifier.
    pub platform: String,
    /// Computed status based on revoked_at and expires_at.
    pub status: String,
    /// When the session was created.
    pub created_at: DateTime<Utc>,
    /// When the session was last used.
    pub last_used_at: DateTime<Utc>,
    /// When the session expires.
    pub expires_at: DateTime<Utc>,
    /// When the session was revoked, if ever.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Request body for issuing a device session to a user without a password.
///
/// The admin command line uses it, so the TypeScript declaration set does not
/// include it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateDeviceSessionRequest {
    /// ID of the user that owns the new session.
    pub user_id: String,
    /// Device name for the session.
    pub device_name: String,
    /// Platform of the device, as a device sign-in reports it.
    pub platform: DevicePlatform,
}

/// Response body for an issued device session.
///
/// The admin command line uses it, so the TypeScript declaration set does not
/// include it. The public `CreateDeviceSessionResponse` owns that declaration
/// name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateDeviceSessionResponse {
    /// Session ID.
    pub id: String,
    /// Raw bearer token, returned only on creation.
    pub token: String,
    /// When the session expires unless it is used.
    pub expires_at: DateTime<Utc>,
}

/// Response body for listing device sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ListDeviceSessionsResponse {
    /// List of device sessions.
    pub sessions: Vec<DeviceSessionSummary>,
    /// Cursor for fetching the next page, if more results exist.
    pub next_cursor: Option<String>,
}

/// Organization summary in list responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct OrgSummary {
    /// Organization ID.
    pub id: String,
    /// Organization name.
    pub name: String,
    /// Display name.
    pub display_name: Option<String>,
    /// When the org was created.
    pub created_at: DateTime<Utc>,
}

/// Response body for listing orgs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ListOrgsResponse {
    /// List of organizations.
    pub orgs: Vec<OrgSummary>,
    /// Cursor for fetching the next page.
    pub next_cursor: Option<String>,
}

/// Organization detail in get responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct OrgDetail {
    /// Organization ID.
    pub id: String,
    /// Organization name.
    pub name: String,
    /// Display name.
    pub display_name: Option<String>,
    /// User who created the org, if the creator still exists.
    pub created_by: Option<String>,
    /// Namespace ID owned by the org.
    pub namespace_id: String,
    /// Namespace status.
    pub namespace_status: String,
    /// When the org was created.
    pub created_at: DateTime<Utc>,
    /// When the org was last updated.
    pub updated_at: DateTime<Utc>,
}

/// Request body for creating an org.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct CreateOrgRequest {
    /// Organization name.
    pub name: String,
    /// Optional display name.
    pub display_name: Option<String>,
    /// User ID who will be the owner.
    pub owner_id: String,
}

/// Request body for updating an org.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct UpdateOrgRequest {
    /// New display name.
    pub display_name: Option<String>,
}

/// Organization member in response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct OrgMember {
    /// User ID.
    pub user_id: String,
    /// Username.
    pub username: String,
    /// Email address.
    pub email: String,
    /// Role in the organization.
    pub role: String,
    /// When the member was added.
    pub created_at: DateTime<Utc>,
}

/// Response body for listing org members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ListMembersResponse {
    /// List of members.
    pub members: Vec<OrgMember>,
}

/// Request body for adding a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct AddMemberRequest {
    /// User ID to add.
    pub user_id: String,
    /// Role for the new member.
    #[serde(default = "default_member_role")]
    pub role: String,
}

/// Request body for setting a member's role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SetRoleRequest {
    /// New role.
    pub role: String,
}

/// Request body for transferring ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TransferOwnershipRequest {
    /// User ID of new owner.
    pub new_owner_id: String,
}

/// Organization invite in response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct OrgInvite {
    /// Invite ID.
    pub id: String,
    /// Invited email.
    pub email: String,
    /// When the invite was created.
    pub created_at: DateTime<Utc>,
    /// When the invite expires.
    pub expires_at: DateTime<Utc>,
    /// When the invite was accepted, if ever.
    pub accepted_at: Option<DateTime<Utc>>,
    /// When the invite was revoked, if ever.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Response body for listing org invites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ListOrgInvitesResponse {
    /// List of invites.
    pub invites: Vec<OrgInvite>,
}

/// Request body for creating an org invite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct CreateOrgInviteRequest {
    /// Email to invite.
    pub email: String,
}

/// Response body for creating an org invite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct CreateOrgInviteResponse {
    /// Invite ID.
    pub id: String,
    /// Invited email.
    pub email: String,
}

/// Response body for settings queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SettingsResponse {
    /// Whether waitlist mode is enabled.
    pub waitlist_enabled: bool,
}

/// Request body for updating waitlist settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WaitlistSettingsRequest {
    /// Desired waitlist enablement.
    pub enabled: bool,
}

/// Response body for namespace status changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct NamespaceStatusResponse {
    /// Namespace ID.
    pub id: String,
    /// Namespace status.
    pub status: String,
}

/// Default org member role for add-member requests.
fn default_member_role() -> String {
    "member".to_owned()
}

/// A complete change to one sign-in policy. Provider changes revoke private
/// invitations.
#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderChange {
    /// Replace the three public settings for one provider.
    Set {
        /// Google or GitHub.
        provider: String,
        /// Accept a previously linked account.
        sign_in: bool,
        /// Connect existing accounts.
        link: bool,
        /// Register new accounts.
        signup: bool,
    },
    /// Change the product-wide password removal policy.
    PasswordRemoval {
        /// Permit eligible users to remove their passwords.
        enabled: bool,
    },
    /// Issue a temporary private test invitation.
    Invite {
        /// Google or GitHub.
        provider: String,
        /// Exact Google sub or numeric GitHub ID.
        subject: String,
        /// Existing person, or absent for a new registration.
        user_id: Option<uuid::Uuid>,
    },
}

/// A one-time response. Never print the token or write it to logs.
#[derive(Serialize, Deserialize)]
pub struct ProviderChangeResult {
    /// Only set for a new invitation.
    pub token: Option<String>,
}

/// Public rollout settings and the number of people relying on a single
/// provider.
#[derive(Serialize, Deserialize)]
pub struct ProviderStatus {
    /// Provider name or password.
    pub provider: String,
    /// Returning sign-in.
    pub sign_in: bool,
    /// Linking.
    pub link: bool,
    /// New registrations.
    pub signup: bool,
    /// Product-wide password removal (password row only).
    pub removal: bool,
    /// Users with no password or other enabled login.
    pub dependent: i64,
}

#[cfg(test)]
mod tests {
    //! Tests for admin DTO behavior.

    use serde_json::json;

    use super::{AddMemberRequest, InviteAction};

    /// Proves invite actions serialize with the existing snake-case contract.
    #[test]
    fn invite_action_serializes_snake_case() {
        let serialized =
            serde_json::to_value(&InviteAction::AlreadyActive).expect("serialize invite action");

        assert_eq!(serialized, json!("already_active"));
    }

    /// Proves member add requests default to member role.
    #[test]
    fn add_member_defaults_to_member_role() {
        let request: AddMemberRequest =
            serde_json::from_value(json!({ "user_id": "user-1" })).expect("deserialize request");

        assert_eq!(request.role, "member");
    }
}
