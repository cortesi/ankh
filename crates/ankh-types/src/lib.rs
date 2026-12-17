#![warn(missing_docs)]

//! Shared API payload and identifier types for Ankh services.

mod account;
pub mod admin;
mod capabilities;
mod controls;
mod email;
mod ids;
pub mod jobs;
mod public;
pub mod ts;
pub mod update_admin;

pub use account::{AccountRefusal, AccountStateKind, InactiveState};
pub use capabilities::{AdminCapabilities, ErrorDetail, ErrorEnvelope, PublicCapabilities};
pub use controls::{
    ChangeEmailRequest, ChangePasswordRequest, ClosurePreview, ReauthenticateRequest,
    WebSessionInfo, WebSessionsResponse,
};
pub use email::{
    EmailMembership, EmailTopicPreference, EmailTopicsResponse, UpdateEmailTopicRequest,
};
pub use ids::{
    DeviceAuthGrantId, DeviceSessionId, InviteId, NamespaceId, NamespaceKind, OrgId, OrgInviteId,
    OrgRole, SessionId, SysadminId, SysadminTokenId, TokenId, UserId,
};
pub use public::{
    AuthMeResponse, CreateOrgInput, DeviceAuthorizationDetails, DeviceAuthorizationRequest,
    DeviceAuthorizationResponse, DeviceConfirmationRequest, DevicePlatform, DeviceSessionInfo,
    DeviceTokenRequest, DeviceTokenResponse, ForgotPasswordRequest, InviteInfo, LoginRequest,
    MemberInfo, OrgInfo, OrgInviteDetails, OrgMemberInfo, PendingInvitation, ResetPasswordRequest,
    SignupAnswer, SignupQuestion, SignupRequest, UserInfo, ValidateResetTokenRequest,
    ValidateResetTokenResponse, VerificationRequest, VerificationStatus, VerifyEmailRequest,
    VerifyEmailResponse, WaitlistStatusResponse,
};
