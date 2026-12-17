//! Output formatting for Ankh admin CLIs.
//!
//! Provides table and JSON output renderers.

use std::slice::from_ref;

use ankh_types::admin::{
    AccountStateResponse, CreateDeviceSessionResponse, CreateOrgInviteResponse,
    DeviceSessionSummary, InviteAction, InviteUserResponse, ListDeviceSessionsResponse,
    ListMembersResponse, ListOrgInvitesResponse, ListOrgsResponse, ListSessionsResponse,
    ListSysadminsResponse, ListUsersResponse, OrgDetail, OrgInvite, OrgMember, OrgSummary,
    ReleaseUserResponse, SessionSummary, SettingsResponse, SysadminSummary, UserDetail,
    UserInspection, UserSummary,
};
use chrono::{DateTime, Utc};
use comfy_table::{Cell, Table};
use serde::Serialize;

/// Output format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// Table output (default).
    #[default]
    Table,
    /// JSON output.
    Json,
}

/// Trait for types that can be rendered.
pub trait Render {
    /// Render the value in the specified format.
    fn render(&self, format: Format);
    /// Render the value to a string in the specified format.
    fn render_to_string(&self, format: Format) -> String;
}

impl<T: Serialize + RenderTable> Render for T {
    fn render(&self, format: Format) {
        println!("{}", self.render_to_string(format));
    }

    fn render_to_string(&self, format: Format) -> String {
        match format {
            Format::Table => self.render_table_to_string(),
            Format::Json => serde_json::to_string_pretty(self).expect("serialize output as JSON"),
        }
    }
}

/// Trait for types that can be rendered as a table.
pub trait RenderTable {
    /// Build the table representation.
    fn table(&self) -> Table;

    /// Render as a table.
    fn render_table(&self) {
        println!("{}", self.render_table_to_string());
    }

    /// Render the table representation to a string.
    fn render_table_to_string(&self) -> String {
        self.table().to_string()
    }
}

/// Format a timestamp as `YYYY-MM-DD HH:MM`.
fn fmt_ts_short(ts: DateTime<Utc>) -> String {
    ts.format("%Y-%m-%d %H:%M").to_string()
}

/// Format a timestamp as `YYYY-MM-DD HH:MM:SS`.
fn fmt_ts_long(ts: DateTime<Utc>) -> String {
    ts.format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Short-form timestamp, or `-` if absent.
fn fmt_ts_opt_short(ts: Option<DateTime<Utc>>) -> String {
    ts.map(fmt_ts_short).unwrap_or_else(|| "-".to_string())
}

/// Long-form timestamp, or `-` if absent.
fn fmt_ts_opt_long(ts: Option<DateTime<Utc>>) -> String {
    ts.map(fmt_ts_long).unwrap_or_else(|| "-".to_string())
}

/// Builder for two-column key/value tables.
struct KvTable(Table);

impl KvTable {
    /// Create an empty builder.
    fn new() -> Self {
        Self(Table::new())
    }

    /// Add a key/value row. `value` is any `ToString`, including `&String`,
    /// `&str`, or `bool`.
    fn row<V: ToString>(mut self, key: &str, value: V) -> Self {
        self.0.add_row(vec![Cell::new(key), Cell::new(value)]);
        self
    }

    /// Return the built table.
    fn into_table(self) -> Table {
        self.0
    }
}

impl RenderTable for Vec<UserSummary> {
    fn table(&self) -> Table {
        let mut table = Table::new();
        table.set_header(vec![
            "ID",
            "Username",
            "Email",
            "Created",
            "Verified",
            "State",
            "Suspended",
            "Signup answer",
        ]);
        for user in self {
            table.add_row(vec![
                Cell::new(&user.id),
                Cell::new(&user.username),
                Cell::new(&user.email),
                Cell::new(fmt_ts_short(user.created_at)),
                Cell::new(fmt_ts_opt_short(user.verified_at)),
                Cell::new(user.state.as_str()),
                Cell::new(fmt_ts_opt_short(user.suspended_at)),
                Cell::new(user.signup_answer.as_deref().unwrap_or("-").escape_debug()),
            ]);
        }
        table
    }
}

impl RenderTable for ListUsersResponse {
    fn table(&self) -> Table {
        self.users.table()
    }
}

impl RenderTable for UserInspection {
    fn table(&self) -> Table {
        let user = &self.user;
        let mut table = KvTable::new()
            .row("ID", &user.id)
            .row("Email", &user.email)
            .row("Username", &user.username)
            .row("Kind", &self.kind)
            .row("State", user.state.as_str())
            .row("Created", fmt_ts_long(user.created_at))
            .row("Verified", fmt_ts_opt_long(user.verified_at))
            .row("Waitlisted", self.waitlisted)
            .row("Suspended", fmt_ts_opt_long(user.suspended_at))
            .row("Sign-in methods", self.sign_in_methods.join(", "))
            .row("Web sessions", self.web_sessions)
            .row("Device sessions", self.device_sessions)
            .row("Owned organizations", self.owned_organizations.len())
            .row(
                "Signup answer",
                user.signup_answer.as_deref().unwrap_or("-").escape_debug(),
            );
        for org in &self.owned_organizations {
            table = table.row("Organization", format!("{} {}", org.id, org.name));
        }
        for notice in &self.notifications {
            table = table.row(
                "Notification",
                format!(
                    "{} {} {} {}",
                    fmt_ts_long(notice.created_at),
                    notice.kind,
                    notice.state,
                    notice.id
                ),
            );
        }
        table.into_table()
    }
}

impl RenderTable for UserDetail {
    fn table(&self) -> Table {
        KvTable::new()
            .row("ID", &self.id)
            .row("Username", &self.username)
            .row("Namespace ID", &self.namespace_id)
            .row("Email", &self.email)
            .row("Created", fmt_ts_long(self.created_at))
            .row("Verified", fmt_ts_opt_long(self.verified_at))
            .row("State", self.state.as_str())
            .row("Suspended", fmt_ts_opt_long(self.suspended_at))
            .row("Last Session", fmt_ts_opt_long(self.last_session_at))
            .into_table()
    }
}

impl RenderTable for Vec<SessionSummary> {
    fn table(&self) -> Table {
        let mut table = Table::new();
        table.set_header(vec![
            "ID",
            "User",
            "Status",
            "Created",
            "Last Seen",
            "Expires",
        ]);
        for session in self {
            table.add_row(vec![
                Cell::new(&session.id),
                Cell::new(&session.user_email),
                Cell::new(&session.status),
                Cell::new(fmt_ts_short(session.created_at)),
                Cell::new(fmt_ts_short(session.last_seen_at)),
                Cell::new(fmt_ts_short(session.expires_at)),
            ]);
        }
        table
    }
}

impl RenderTable for ListSessionsResponse {
    fn table(&self) -> Table {
        self.sessions.table()
    }
}

impl RenderTable for Vec<DeviceSessionSummary> {
    fn table(&self) -> Table {
        let mut table = Table::new();
        table.set_header(vec![
            "ID",
            "User",
            "Device",
            "Platform",
            "Status",
            "Created",
            "Last Used",
            "Expires",
        ]);
        for session in self {
            table.add_row(vec![
                Cell::new(&session.id),
                Cell::new(&session.user_email),
                Cell::new(&session.device_name),
                Cell::new(&session.platform),
                Cell::new(&session.status),
                Cell::new(fmt_ts_short(session.created_at)),
                Cell::new(fmt_ts_short(session.last_used_at)),
                Cell::new(fmt_ts_short(session.expires_at)),
            ]);
        }
        table
    }
}

impl RenderTable for ListDeviceSessionsResponse {
    fn table(&self) -> Table {
        self.sessions.table()
    }
}

impl Render for CreateDeviceSessionResponse {
    fn render(&self, format: Format) {
        println!("{}", self.render_to_string(format));
    }
    fn render_to_string(&self, format: Format) -> String {
        match format {
            Format::Table => KvTable::new()
                .row("ID", &self.id)
                .row("Expires", fmt_ts_long(self.expires_at))
                .into_table()
                .to_string(),
            Format::Json => {
                serde_json::json!({"id":self.id,"expires_at":self.expires_at}).to_string()
            }
        }
    }
}

/// Build the sysadmin listing table from a sequence of summaries.
fn sysadmin_table<'a>(admins: impl IntoIterator<Item = &'a SysadminSummary>) -> Table {
    let mut table = Table::new();
    table.set_header(vec!["ID", "Email", "Created", "Last Login"]);
    for admin in admins {
        table.add_row(vec![
            Cell::new(&admin.id),
            Cell::new(&admin.email),
            Cell::new(fmt_ts_short(admin.created_at)),
            Cell::new(fmt_ts_opt_short(admin.last_login_at)),
        ]);
    }
    table
}

impl RenderTable for Vec<SysadminSummary> {
    fn table(&self) -> Table {
        sysadmin_table(self)
    }
}

impl RenderTable for ListSysadminsResponse {
    fn table(&self) -> Table {
        self.sysadmins.table()
    }
}

impl RenderTable for SysadminSummary {
    fn table(&self) -> Table {
        sysadmin_table(from_ref(self))
    }
}

impl RenderTable for ReleaseUserResponse {
    fn table(&self) -> Table {
        KvTable::new()
            .row("ID", &self.id)
            .row("Email", &self.email)
            .row("State", self.state.as_str())
            .row("Notice job", self.notice_id.as_deref().unwrap_or("-"))
            .into_table()
    }
}

impl RenderTable for AccountStateResponse {
    fn table(&self) -> Table {
        KvTable::new()
            .row("Email", &self.email)
            .row("State", self.state.as_str())
            .row(
                "Revoked web sessions",
                self.revoked_web_sessions.to_string(),
            )
            .row(
                "Revoked device sessions",
                self.revoked_device_sessions.to_string(),
            )
            .into_table()
    }
}

impl RenderTable for InviteUserResponse {
    fn table(&self) -> Table {
        let action = match self.action {
            InviteAction::Invited => "invited",
            InviteAction::Released => "released",
            InviteAction::AlreadyActive => "already_active",
        };
        KvTable::new()
            .row("Email", &self.email)
            .row("Action", action)
            .into_table()
    }
}

impl RenderTable for SettingsResponse {
    fn table(&self) -> Table {
        KvTable::new()
            .row("Waitlist Enabled", self.waitlist_enabled)
            .into_table()
    }
}

/// Print a message if not in quiet mode.
pub fn info(quiet: bool, msg: &str) {
    if !quiet {
        println!("{msg}");
    }
}

/// Print a verbose message if verbose mode is enabled.
pub fn verbose(verbose: bool, msg: &str) {
    if verbose {
        eprintln!("{msg}");
    }
}

/// Format the human-readable pagination cursor footer for table output.
///
/// Returns `None` in JSON mode (where `next_cursor` is serialized inside the
/// response object), in quiet mode, or when no cursor is present.
fn format_cursor(cursor: Option<&str>, format: Format, quiet: bool) -> Option<String> {
    if matches!(format, Format::Table)
        && !quiet
        && let Some(cursor) = cursor
    {
        Some(format!("\nNext cursor: {cursor}"))
    } else {
        None
    }
}

/// Print pagination info in table mode when not quiet.
///
/// Does nothing in JSON mode (so stdout remains valid JSON with `next_cursor`
/// carried in the response object) or when `quiet` is set.
pub fn print_cursor(cursor: Option<&str>, format: Format, quiet: bool) {
    if let Some(line) = format_cursor(cursor, format, quiet) {
        println!("{line}");
    }
}

// --- Organization renderers ---

impl RenderTable for Vec<OrgSummary> {
    fn table(&self) -> Table {
        let mut table = Table::new();
        table.set_header(vec!["ID", "Name", "Display Name", "Created"]);
        for org in self {
            table.add_row(vec![
                Cell::new(&org.id),
                Cell::new(&org.name),
                Cell::new(org.display_name.as_deref().unwrap_or("-")),
                Cell::new(fmt_ts_short(org.created_at)),
            ]);
        }
        table
    }
}

impl RenderTable for ListOrgsResponse {
    fn table(&self) -> Table {
        self.orgs.table()
    }
}

impl RenderTable for OrgDetail {
    fn table(&self) -> Table {
        KvTable::new()
            .row("ID", &self.id)
            .row("Name", &self.name)
            .row("Display Name", self.display_name.as_deref().unwrap_or("-"))
            .row("Created By", self.created_by.as_deref().unwrap_or("-"))
            .row("Namespace ID", &self.namespace_id)
            .row("Namespace Status", &self.namespace_status)
            .row("Updated", fmt_ts_long(self.updated_at))
            .row("Created", fmt_ts_long(self.created_at))
            .into_table()
    }
}

impl RenderTable for Vec<OrgMember> {
    fn table(&self) -> Table {
        let mut table = Table::new();
        table.set_header(vec!["User ID", "Username", "Email", "Role", "Added"]);
        for member in self {
            table.add_row(vec![
                Cell::new(&member.user_id),
                Cell::new(&member.username),
                Cell::new(&member.email),
                Cell::new(&member.role),
                Cell::new(fmt_ts_short(member.created_at)),
            ]);
        }
        table
    }
}

impl RenderTable for ListMembersResponse {
    fn table(&self) -> Table {
        self.members.table()
    }
}

impl RenderTable for OrgMember {
    fn table(&self) -> Table {
        KvTable::new()
            .row("User ID", &self.user_id)
            .row("Username", &self.username)
            .row("Email", &self.email)
            .row("Role", &self.role)
            .row("Added", fmt_ts_long(self.created_at))
            .into_table()
    }
}

impl RenderTable for Vec<OrgInvite> {
    fn table(&self) -> Table {
        let mut table = Table::new();
        table.set_header(vec!["ID", "Email", "Created", "Expires"]);
        for invite in self {
            table.add_row(vec![
                Cell::new(&invite.id),
                Cell::new(&invite.email),
                Cell::new(fmt_ts_short(invite.created_at)),
                Cell::new(fmt_ts_short(invite.expires_at)),
            ]);
        }
        table
    }
}

impl RenderTable for ListOrgInvitesResponse {
    fn table(&self) -> Table {
        self.invites.table()
    }
}

impl Render for CreateOrgInviteResponse {
    fn render(&self, format: Format) {
        println!("{}", self.render_to_string(format));
    }
    fn render_to_string(&self, format: Format) -> String {
        match format {
            Format::Table => KvTable::new()
                .row("ID", &self.id)
                .row("Email", &self.email)
                .into_table()
                .to_string(),
            Format::Json => serde_json::json!({"id":self.id,"email":self.email}).to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    //! Tests for admin output renderers.

    use ankh_types::{
        AccountStateKind,
        admin::{
            CreateDeviceSessionResponse, ListOrgInvitesResponse, ListUsersResponse, OrgInvite,
            UserDetail, UserSummary,
        },
    };
    use chrono::{DateTime, TimeZone, Utc};

    use super::{Format, Render, format_cursor};

    /// Return a fixed timestamp `minute` minutes into the test day.
    fn at(minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, minute, 0)
            .single()
            .expect("valid test timestamp")
    }

    /// Build a user summary in `state`, suspended at `suspended_at`.
    fn summary(
        email: &str,
        state: AccountStateKind,
        suspended_at: Option<DateTime<Utc>>,
    ) -> UserSummary {
        UserSummary {
            signup_answer: None,
            id: "user-id".to_owned(),
            username: "user".to_owned(),
            email: email.to_owned(),
            created_at: at(0),
            verified_at: Some(at(1)),
            state,
            suspended_at,
        }
    }

    /// Proves the user list shows the state and the suspension time.
    #[test]
    fn user_list_shows_state_and_suspension() {
        let users = vec![
            summary("bob@example.com", AccountStateKind::Suspended, Some(at(2))),
            summary("carol@example.com", AccountStateKind::Active, None),
        ];

        let table = users.render_to_string(Format::Table);
        assert!(table.contains("State"));
        assert!(table.contains("Suspended"));
        assert!(table.contains("suspended"));
        assert!(table.contains("2026-01-02 03:02"));
        assert!(table.contains("active"));

        let json = users.render_to_string(Format::Json);
        assert!(json.contains(r#""state": "suspended""#));
        assert!(json.contains(r#""suspended_at": "2026-01-02T03:02:00Z""#));
        assert!(json.contains(r#""suspended_at": null"#));
    }

    /// Proves the user detail shows the state and the suspension time.
    #[test]
    fn user_detail_shows_state_and_suspension() {
        let detail = UserDetail {
            id: "user-id".to_owned(),
            username: "bob".to_owned(),
            namespace_id: "namespace-id".to_owned(),
            email: "bob@example.com".to_owned(),
            created_at: at(0),
            verified_at: Some(at(1)),
            state: AccountStateKind::Suspended,
            suspended_at: Some(at(2)),
            last_session_at: None,
        };

        let table = detail.render_to_string(Format::Table);
        assert!(table.contains("State"));
        assert!(table.contains("suspended"));
        assert!(table.contains("Namespace ID"));
        assert!(table.contains("namespace-id"));
        assert!(table.contains("2026-01-02 03:02:00"));

        let json = detail.render_to_string(Format::Json);
        assert!(json.contains(r#""state": "suspended""#));
        assert!(json.contains(r#""suspended_at": "2026-01-02T03:02:00Z""#));
    }

    /// Proves an issued device session omits its token in both formats.
    #[test]
    fn issued_device_session_omits_token() {
        let response = CreateDeviceSessionResponse {
            id: "session-id".to_owned(),
            token: "secret-token".to_owned(),
            expires_at: at(3),
        };

        let table = response.render_to_string(Format::Table);
        assert!(table.contains("session-id"));
        assert!(!table.contains("secret-token"));

        let json = response.render_to_string(Format::Json);
        assert!(!json.contains("secret-token"));
        assert!(json.contains("session-id"));
    }

    /// Proves paginated list responses render tables of items in table mode and
    /// full response objects containing `next_cursor` in JSON mode.
    #[test]
    fn list_response_preserves_next_cursor_in_json_mode() {
        let response = ListUsersResponse {
            users: vec![summary("bob@example.com", AccountStateKind::Active, None)],
            next_cursor: Some("cursor-abc".to_owned()),
        };

        let table = response.render_to_string(Format::Table);
        assert!(table.contains("bob@example.com"));
        assert!(!table.contains("cursor-abc"));

        let json = response.render_to_string(Format::Json);
        let parsed: ListUsersResponse =
            serde_json::from_str(&json).expect("paginated list JSON parses as ListUsersResponse");
        assert_eq!(parsed, response);
    }

    /// Proves non-paginated list responses serialize consistently as objects in
    /// JSON mode while rendering the item table in table mode.
    #[test]
    fn org_invites_response_renders_table_and_json_envelope() {
        let response = ListOrgInvitesResponse {
            invites: vec![OrgInvite {
                id: "inv-1".to_owned(),
                email: "carol@example.com".to_owned(),
                created_at: at(0),
                expires_at: at(5),
                accepted_at: None,
                revoked_at: None,
            }],
        };

        let table = response.render_to_string(Format::Table);
        assert!(table.contains("carol@example.com"));

        let json = response.render_to_string(Format::Json);
        let parsed: ListOrgInvitesResponse =
            serde_json::from_str(&json).expect("org invites JSON parses as ListOrgInvitesResponse");
        assert_eq!(parsed, response);
    }

    /// Cursor footers are formatted only in non-quiet table mode, never in JSON
    /// mode or when no cursor exists.
    #[test]
    fn cursor_footer_is_only_formatted_in_non_quiet_table_mode() {
        assert_eq!(
            format_cursor(Some("cur-1"), Format::Table, false).as_deref(),
            Some("\nNext cursor: cur-1")
        );
        assert_eq!(format_cursor(Some("cur-1"), Format::Table, true), None);
        assert_eq!(format_cursor(Some("cur-1"), Format::Json, false), None);
        assert_eq!(format_cursor(Some("cur-1"), Format::Json, true), None);
        assert_eq!(format_cursor(None, Format::Table, false), None);
    }
}
