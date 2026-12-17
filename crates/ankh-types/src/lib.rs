#![warn(missing_docs)]

//! Shared API payload and identifier types for Ankh services.

mod account;
pub mod admin;
mod email;
mod ids;
mod public;
pub mod ts;
pub mod update_admin;

pub use account::{
    AccountRefusal, AccountStateKind, DeviceLoginAccount, DeviceLoginRequest, DeviceLoginResponse,
    InactiveState,
};
pub use email::{
    EmailMembership, EmailTopicPreference, EmailTopicsResponse, UpdateEmailTopicRequest,
};
pub use ids::{
    DeviceAuthGrantId, DeviceSessionId, InviteId, NamespaceId, NamespaceKind, OrgId, OrgInviteId,
    OrgRole, SessionId, SysadminId, SysadminTokenId, TokenId, UserId,
};
pub use public::{
    AuthMeResponse, CreateDeviceSessionResponse, CreateOrgInput, DeviceAuthorizationRequest,
    DeviceAuthorizationResponse, DevicePlatform, DeviceSessionInfo, DeviceTokenRequest,
    DeviceTokenResponse, ForgotPasswordRequest, InviteInfo, LoginRequest, MemberInfo, OrgInfo,
    OrgInviteDetails, OrgMemberInfo, ResetPasswordRequest, SignupRequest, UserInfo,
    ValidateResetTokenRequest, ValidateResetTokenResponse, VerificationRequest,
    WaitlistStatusResponse,
};
