//! HTTP client for the admin API.

use std::{
    io::{self, IsTerminal},
    net::IpAddr,
    time::Duration,
};

use ankh_types::{
    AdminCapabilities,
    admin::{
        AccountStateResponse, AddMemberRequest, AdminLoginRequest as LoginRequest,
        CreateDeviceSessionRequest, CreateDeviceSessionResponse, CreateOrgInviteRequest,
        CreateOrgInviteResponse, CreateOrgRequest, CreateUserRequest, InviteUserRequest,
        InviteUserResponse, ListDeviceSessionsResponse, ListMembersResponse,
        ListOrgInvitesResponse, ListOrgsResponse, ListSessionsResponse, ListSysadminsResponse,
        ListUsersParams, ListUsersResponse, LoginResponse, OrgDetail, ReleaseUserRequest,
        ReleaseUserResponse, SetRoleRequest, SettingsResponse, TransferOwnershipRequest,
        UpdateOrgRequest, UserDetail, UserInspection, UserTargetRequest, WaitlistSettingsRequest,
        WhoamiResponse,
    },
};
use reqwest::{Client, Method, RequestBuilder, StatusCode, Url, redirect, retry};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::from_str as parse_json;

use crate::{
    CommonRuntime,
    error::{Error, Result},
};

/// API error response structure matching the admin API.
#[derive(Debug, Deserialize)]
struct ApiErrorResponse {
    /// Error details.
    error: ApiErrorDetail,
}

/// API error detail structure.
#[derive(Debug, Deserialize)]
struct ApiErrorDetail {
    /// Error code.
    code: String,
}

/// Admin API client.
pub struct AdminClient {
    /// HTTP client.
    client: Client,
    /// Base URL for the admin API.
    base_url: String,
    /// Bearer token for authentication.
    token: Option<String>,
    /// Optional trace ID to send with requests.
    trace_id: Option<String>,
}

impl AdminClient {
    /// Validate the product origin and path before accepting credentials.
    pub fn new(base_url: impl AsRef<str>) -> Result<Self> {
        let invalid = Error::InvalidInput(
            "use an HTTPS base URL without credentials, query or fragment. HTTP is only for loopback",
        );
        let raw = base_url.as_ref();
        let Ok(url) = Url::parse(raw) else {
            return Err(invalid);
        };
        let host = url.host_str().unwrap_or("");
        let local = host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if host.is_empty()
            || !(url.scheme() == "https" || (url.scheme() == "http" && local))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || raw.contains(['\\', '@'])
            || raw.chars().any(char::is_whitespace)
        {
            return Err(invalid);
        }
        let client = Client::builder()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            client,
            base_url: url.as_str().trim_end_matches('/').to_owned(),
            token: None,
            trace_id: None,
        })
    }

    /// Return the validated destination for diagnostics.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Attach the command's trace ID to subsequent requests.
    pub(super) fn with_trace(mut self, runtime: &CommonRuntime) -> Self {
        self.trace_id.clone_from(&runtime.trace_id);
        self
    }

    /// Check a script's target before any request, including read-only checks.
    pub(super) fn check_host(&self, expected: &str) -> Result<()> {
        let url = Url::parse(&self.base_url).expect("validated destination");
        if expected != url.authority() {
            return Err(Error::InvalidInput(
                "--expect-host does not match the destination. Include only a non-default port",
            ));
        }
        Ok(())
    }

    /// Show the operation and destination even in quiet mode. For unattended
    /// commands, require an explicit destination check.
    pub fn confirm(&self, runtime: &CommonRuntime, effect: &str) -> Result<()> {
        eprintln!("{} — {}", self.base_url, effect.escape_debug());
        self.check_operation_host(runtime.expect_host.as_deref(), io::stdin().is_terminal())
    }

    /// An explicit host must match even when the operator uses a terminal.
    fn check_operation_host(&self, expected: Option<&str>, interactive: bool) -> Result<()> {
        match expected {
            Some(host) => self.check_host(host),
            None if interactive => Ok(()),
            None => Err(Error::InvalidInput(
                "supply --expect-host HOST[:PORT] for unattended commands",
            )),
        }
    }

    /// Set the bearer token for authentication.
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Set the trace ID for request correlation.
    pub fn with_trace_id(mut self, trace_id: impl Into<String>) -> Self {
        self.trace_id = Some(trace_id.into());
        self
    }

    /// Build a request with common headers.
    pub fn request(&self, method: Method, path: &str) -> RequestBuilder {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.client.request(method, &url);

        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }

        if let Some(trace_id) = &self.trace_id {
            req = req.header("x-request-id", trace_id);
        }

        req
    }

    /// Execute a request and parse the JSON response.
    pub async fn execute<T: DeserializeOwned>(&self, req: RequestBuilder) -> Result<T> {
        let response = req.send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(api_error(status, &body));
        }
        parse_json::<T>(&body).map_err(|_| Error::InvalidResponse("invalid JSON payload".into()))
    }

    /// Execute a request that returns no content (204).
    pub async fn execute_no_content(&self, req: RequestBuilder) -> Result<()> {
        let response = req.send().await?;
        let status = response.status();

        if status.is_success() {
            Ok(())
        } else {
            let body = response.text().await?;
            Err(api_error(status, &body))
        }
    }

    /// POST /admin/v1/auth/login
    pub async fn login(&self, email: &str, password: &str) -> Result<LoginResponse> {
        let req = self
            .request(Method::POST, "/admin/v1/auth/login")
            .json(&LoginRequest {
                email: email.to_string(),
                password: password.to_string(),
            });
        self.execute(req).await
    }

    /// GET /admin/v1/sysadmins/me
    pub async fn whoami(&self) -> Result<WhoamiResponse> {
        let req = self.request(Method::GET, "/admin/v1/sysadmins/me");
        self.execute(req).await
    }

    /// Query capabilities for the authenticated operator.
    pub async fn capabilities(&self) -> Result<AdminCapabilities> {
        self.execute(self.request(Method::GET, "/admin/v1/capabilities"))
            .await
    }

    /// POST private filters in the body.
    pub async fn list_users(&self, params: &ListUsersParams) -> Result<ListUsersResponse> {
        self.execute(
            self.request(Method::POST, "/admin/v1/users/list")
                .json(params),
        )
        .await
    }

    /// Inspect one exact address or UUID.
    pub async fn inspect_user(&self, target: &str) -> Result<UserInspection> {
        self.execute(
            self.request(Method::POST, "/admin/v1/users/inspect")
                .json(&crate::user_target(target)),
        )
        .await
    }

    /// GET /admin/v1/users/:id
    pub async fn get_user(&self, id: &str) -> Result<UserDetail> {
        let req = self.request(Method::GET, &format!("/admin/v1/users/{}", id));
        self.execute(req).await
    }

    /// DELETE /admin/v1/users/:id
    pub async fn delete_user(&self, id: &str) -> Result<()> {
        let req = self.request(Method::DELETE, &format!("/admin/v1/users/{}", id));
        self.execute_no_content(req).await
    }

    /// GET /admin/v1/sessions
    pub async fn list_sessions(&self, params: &ListSessionsParams) -> Result<ListSessionsResponse> {
        let mut req = self.request(Method::GET, "/admin/v1/sessions");
        if let Some(limit) = params.limit {
            req = req.query(&[("limit", limit.to_string())]);
        }
        if let Some(cursor) = &params.cursor {
            req = req.query(&[("cursor", cursor)]);
        }
        if let Some(user_id) = &params.user_id {
            req = req.query(&[("user_id", user_id)]);
        }
        if let Some(status) = &params.status {
            req = req.query(&[("status", status)]);
        }
        self.execute(req).await
    }

    /// GET /admin/v1/device-sessions
    pub async fn list_device_sessions(
        &self,
        params: &ListDeviceSessionsParams,
    ) -> Result<ListDeviceSessionsResponse> {
        let mut req = self.request(Method::GET, "/admin/v1/device-sessions");
        if let Some(limit) = params.limit {
            req = req.query(&[("limit", limit.to_string())]);
        }
        if let Some(cursor) = &params.cursor {
            req = req.query(&[("cursor", cursor)]);
        }
        if let Some(user_id) = &params.user_id {
            req = req.query(&[("user_id", user_id)]);
        }
        if let Some(status) = &params.status {
            req = req.query(&[("status", status)]);
        }
        self.execute(req).await
    }

    /// POST /admin/v1/sessions/:id/revoke
    pub async fn revoke_session(&self, id: &str) -> Result<()> {
        let req = self.request(Method::POST, &format!("/admin/v1/sessions/{}/revoke", id));
        self.execute_no_content(req).await
    }

    /// POST /admin/v1/device-sessions/:id/revoke
    pub async fn revoke_device_session(&self, id: &str) -> Result<()> {
        let req = self.request(
            Method::POST,
            &format!("/admin/v1/device-sessions/{}/revoke", id),
        );
        self.execute_no_content(req).await
    }

    /// GET /admin/v1/sysadmins
    pub async fn list_sysadmins(
        &self,
        params: &ListSysadminsParams,
    ) -> Result<ListSysadminsResponse> {
        let mut req = self.request(Method::GET, "/admin/v1/sysadmins");
        if let Some(limit) = params.limit {
            req = req.query(&[("limit", limit.to_string())]);
        }
        if let Some(cursor) = &params.cursor {
            req = req.query(&[("cursor", cursor)]);
        }
        self.execute(req).await
    }

    /// GET /admin/v1/settings
    pub async fn get_settings(&self) -> Result<SettingsResponse> {
        let req = self.request(Method::GET, "/admin/v1/settings");
        self.execute(req).await
    }

    /// POST /admin/v1/settings/waitlist
    pub async fn set_waitlist_enabled(&self, enabled: bool) -> Result<SettingsResponse> {
        let req = self
            .request(Method::POST, "/admin/v1/settings/waitlist")
            .json(&WaitlistSettingsRequest { enabled });
        self.execute(req).await
    }

    /// POST /admin/v1/users
    pub async fn create_user(&self, request: &CreateUserRequest) -> Result<UserDetail> {
        let req = self.request(Method::POST, "/admin/v1/users").json(request);
        self.execute(req).await
    }

    /// POST /admin/v1/device-sessions
    pub async fn create_device_session(
        &self,
        request: &CreateDeviceSessionRequest,
    ) -> Result<CreateDeviceSessionResponse> {
        let req = self
            .request(Method::POST, "/admin/v1/device-sessions")
            .json(request);
        self.execute(req).await
    }

    /// POST /admin/v1/users/release
    pub async fn release_user(&self, request: &ReleaseUserRequest) -> Result<ReleaseUserResponse> {
        let req = self
            .request(Method::POST, "/admin/v1/users/release")
            .json(request);
        self.execute(req).await
    }

    /// POST /admin/v1/users/suspend
    pub async fn suspend_user(&self, request: &UserTargetRequest) -> Result<AccountStateResponse> {
        let req = self
            .request(Method::POST, "/admin/v1/users/suspend")
            .json(request);
        self.execute(req).await
    }

    /// POST /admin/v1/users/reinstate
    pub async fn reinstate_user(
        &self,
        request: &UserTargetRequest,
    ) -> Result<AccountStateResponse> {
        let req = self
            .request(Method::POST, "/admin/v1/users/reinstate")
            .json(request);
        self.execute(req).await
    }

    /// POST /admin/v1/users/invite
    pub async fn invite_user(&self, email: &str) -> Result<InviteUserResponse> {
        let req = self
            .request(Method::POST, "/admin/v1/users/invite")
            .json(&InviteUserRequest {
                email: email.to_string(),
            });
        self.execute(req).await
    }

    // --- Organization endpoints ---

    /// GET /admin/v1/orgs
    pub async fn list_orgs(&self, params: &ListOrgsParams) -> Result<ListOrgsResponse> {
        let mut req = self.request(Method::GET, "/admin/v1/orgs");
        if let Some(limit) = params.limit {
            req = req.query(&[("limit", limit.to_string())]);
        }
        if let Some(cursor) = &params.cursor {
            req = req.query(&[("cursor", cursor)]);
        }
        self.execute(req).await
    }

    /// GET /admin/v1/orgs/:id
    pub async fn get_org(&self, id: &str) -> Result<OrgDetail> {
        let req = self.request(Method::GET, &format!("/admin/v1/orgs/{}", id));
        self.execute(req).await
    }

    /// POST /admin/v1/orgs
    pub async fn create_org(&self, request: &CreateOrgRequest) -> Result<OrgDetail> {
        let req = self.request(Method::POST, "/admin/v1/orgs").json(request);
        self.execute(req).await
    }

    /// PATCH /admin/v1/orgs/:id
    pub async fn update_org(&self, id: &str, request: &UpdateOrgRequest) -> Result<()> {
        let req = self
            .request(Method::PATCH, &format!("/admin/v1/orgs/{}", id))
            .json(request);
        self.execute_no_content(req).await
    }

    /// DELETE /admin/v1/orgs/:id
    pub async fn delete_org(&self, id: &str) -> Result<()> {
        let req = self.request(Method::DELETE, &format!("/admin/v1/orgs/{}", id));
        self.execute_no_content(req).await
    }

    /// GET /admin/v1/orgs/:id/members
    pub async fn list_org_members(&self, id: &str) -> Result<ListMembersResponse> {
        let req = self.request(Method::GET, &format!("/admin/v1/orgs/{}/members", id));
        self.execute(req).await
    }

    /// POST /admin/v1/orgs/:id/members
    pub async fn add_org_member(&self, id: &str, request: &AddMemberRequest) -> Result<()> {
        let req = self
            .request(Method::POST, &format!("/admin/v1/orgs/{}/members", id))
            .json(request);
        self.execute_no_content(req).await
    }

    /// DELETE /admin/v1/orgs/:org_id/members/:user_id
    pub async fn remove_org_member(&self, org_id: &str, user_id: &str) -> Result<()> {
        let req = self.request(
            Method::DELETE,
            &format!("/admin/v1/orgs/{}/members/{}", org_id, user_id),
        );
        self.execute_no_content(req).await
    }

    /// PATCH /admin/v1/orgs/:org_id/members/:user_id
    pub async fn set_member_role(
        &self,
        org_id: &str,
        user_id: &str,
        request: &SetRoleRequest,
    ) -> Result<()> {
        let req = self
            .request(
                Method::PATCH,
                &format!("/admin/v1/orgs/{}/members/{}", org_id, user_id),
            )
            .json(request);
        self.execute_no_content(req).await
    }

    /// POST /admin/v1/orgs/:id/transfer
    pub async fn transfer_org_ownership(
        &self,
        id: &str,
        request: &TransferOwnershipRequest,
    ) -> Result<()> {
        let req = self
            .request(Method::POST, &format!("/admin/v1/orgs/{}/transfer", id))
            .json(request);
        self.execute_no_content(req).await
    }

    /// GET /admin/v1/orgs/:id/invites
    pub async fn list_org_invites(&self, id: &str) -> Result<ListOrgInvitesResponse> {
        let req = self.request(Method::GET, &format!("/admin/v1/orgs/{}/invites", id));
        self.execute(req).await
    }

    /// POST /admin/v1/orgs/:id/invites
    pub async fn create_org_invite(
        &self,
        id: &str,
        request: &CreateOrgInviteRequest,
    ) -> Result<CreateOrgInviteResponse> {
        let req = self
            .request(Method::POST, &format!("/admin/v1/orgs/{}/invites", id))
            .json(request);
        self.execute(req).await
    }

    /// DELETE /admin/v1/orgs/:org_id/invites/:invite_id
    pub async fn cancel_org_invite(&self, org_id: &str, invite_id: &str) -> Result<()> {
        let req = self.request(
            Method::DELETE,
            &format!("/admin/v1/orgs/{}/invites/{}", org_id, invite_id),
        );
        self.execute_no_content(req).await
    }
}

// Request parameter types.

/// Parameters for listing sessions.
#[derive(Debug, Default)]
pub struct ListSessionsParams {
    /// Maximum number of sessions to return.
    pub limit: Option<i64>,
    /// Pagination cursor.
    pub cursor: Option<String>,
    /// Filter by user ID.
    pub user_id: Option<String>,
    /// Filter by status.
    pub status: Option<String>,
}

/// Parameters for listing device sessions.
#[derive(Debug, Default)]
pub struct ListDeviceSessionsParams {
    /// Maximum number of sessions to return.
    pub limit: Option<i64>,
    /// Pagination cursor.
    pub cursor: Option<String>,
    /// Filter by user ID.
    pub user_id: Option<String>,
    /// Filter by status.
    pub status: Option<String>,
}

/// Parameters for listing sysadmins.
#[derive(Debug, Default)]
pub struct ListSysadminsParams {
    /// Maximum number of sysadmins to return.
    pub limit: Option<i64>,
    /// Pagination cursor.
    pub cursor: Option<String>,
}

/// Never print server text, which can contain credentials or private selectors.
pub fn api_error(status: StatusCode, body: &str) -> Error {
    let code = parse_json::<ApiErrorResponse>(body)
        .ok()
        .map(|r| r.error.code)
        .filter(|code| {
            matches!(
                code.as_str(),
                "unauthorized"
                    | "forbidden"
                    | "not_found"
                    | "bad_request"
                    | "conflict"
                    | "invalid_input"
                    | "disabled"
                    | "rate_limited"
                    | "uncertain"
                    | "rejected"
                    | "revision_conflict"
                    | "not_new"
                    | "already_archived"
                    | "not_archived"
                    | "internal_error"
            )
        })
        .unwrap_or_else(|| "unknown".into());
    let message = match status {
        StatusCode::SERVICE_UNAVAILABLE => {
            "HTTP 503. Service unavailable or under maintenance. Check status before retrying."
                .into()
        }
        StatusCode::UNAUTHORIZED => "HTTP 401. Check authorization with auth login.".into(),
        StatusCode::CONFLICT => format!(
            "HTTP 409 ({code}). Inspect the current state and refresh the preview before trying again."
        ),
        StatusCode::TOO_MANY_REQUESTS => {
            "HTTP 429. Rate limited. Check the next attempt time.".into()
        }
        _ => format!("HTTP {status} ({code})"),
    };
    Error::Api {
        status: status.as_u16(),
        code,
        message,
    }
}

/// Parameters for listing organizations.
#[derive(Debug, Default)]
pub struct ListOrgsParams {
    /// Maximum number of orgs to return.
    pub limit: Option<i64>,
    /// Pagination cursor.
    pub cursor: Option<String>,
}

#[cfg(test)]
mod tests {
    //! Tests for client response helpers.

    use reqwest::Method;

    use super::AdminClient;

    #[test]
    fn only_unattended_operations_require_an_explicit_host() {
        let client = AdminClient::new("https://example.test:443/product").unwrap();
        client.check_operation_host(None, true).unwrap();
        assert!(client.check_operation_host(None, false).is_err());
        let local = AdminClient::new("http://localhost:8081").unwrap();
        for interactive in [true, false] {
            client
                .check_operation_host(Some("example.test"), interactive)
                .unwrap();
            assert!(
                client
                    .check_operation_host(Some("other.test"), interactive)
                    .is_err()
            );
            local
                .check_operation_host(Some("localhost:8081"), interactive)
                .unwrap();
            assert!(
                local
                    .check_operation_host(Some("localhost"), interactive)
                    .is_err()
            );
        }
    }

    #[test]
    fn rejects_insecure_and_ambiguous_destinations() {
        for url in [
            "http://192.0.2.1",
            "https://a:b@test",
            "https://test?a",
            "https://test/#a",
            "file:///test",
        ] {
            assert!(AdminClient::new(url).is_err());
        }
        for url in [
            "https://example.test/product",
            "http://[::1]:8080",
            "http://localhost",
            "http://127.0.0.1",
        ] {
            assert!(AdminClient::new(url).is_ok());
        }
    }

    /// Trailing slashes on `base_url` are stripped so request URLs never
    /// contain `//`.
    #[test]
    fn strips_trailing_slashes_from_base_url() {
        for base in [
            "https://api.example.com",
            "https://api.example.com/",
            "https://api.example.com///",
        ] {
            let client = AdminClient::new(base).unwrap();
            let req = client
                .request(Method::GET, "/admin/v1/users")
                .build()
                .expect("build request");
            assert_eq!(req.url().as_str(), "https://api.example.com/admin/v1/users");
        }
    }
}
