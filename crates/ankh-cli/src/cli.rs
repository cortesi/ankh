//! Shared CLI command definitions and execution helpers for Ankh admin APIs.

use std::{
    env::consts::OS,
    ops::Deref,
    path::{Path, PathBuf},
    result,
};

use ankh_types::{
    AccountStateKind, DevicePlatform,
    admin::{
        AddMemberRequest, CreateDeviceSessionRequest, CreateOrgInviteRequest, CreateOrgRequest,
        CreateUserRequest, ListUsersParams, SetRoleRequest, TransferOwnershipRequest,
        UpdateOrgRequest, UserTargetRequest,
    },
};
use clap::{Args, Subcommand};

use crate::{
    JobsCommand, ReleaseArgs, auth, client,
    config::{Config, TokenFile},
    error::Result,
    get_client, jobs,
    output::{self, Format, Render},
    providers, release, updates,
};

/// Product-specific CLI configuration supplied by leaf CLIs.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ProductInfo {
    /// Binary name used in help and diagnostics.
    binary_name: &'static str,
    /// Default config filename in the user's home directory.
    config_filename: &'static str,
    /// Default base URL used by login when no URL is supplied.
    default_base_url: &'static str,
}

impl ProductInfo {
    /// Build product metadata using the common local development base URL.
    #[must_use]
    pub const fn new(binary_name: &'static str, config_filename: &'static str) -> Self {
        Self {
            binary_name,
            config_filename,
            default_base_url: "http://localhost:8080",
        }
    }

    /// Build product metadata with an explicit default base URL.
    #[must_use]
    pub const fn with_default_base_url(
        binary_name: &'static str,
        config_filename: &'static str,
        default_base_url: &'static str,
    ) -> Self {
        Self {
            binary_name,
            config_filename,
            default_base_url,
        }
    }

    /// Return the binary name.
    #[must_use]
    pub const fn binary_name(self) -> &'static str {
        self.binary_name
    }

    /// Return the default config filename.
    #[must_use]
    pub const fn config_filename(self) -> &'static str {
        self.config_filename
    }

    /// Return the default base URL.
    #[must_use]
    pub const fn default_base_url(self) -> &'static str {
        self.default_base_url
    }
}

/// Global options shared across Ankh-consuming admin CLIs.
#[derive(Debug, Clone, Args)]
pub struct GlobalArgs {
    /// Expected host including a non-default port for a privileged operation.
    #[arg(long, global = true)]
    pub expect_host: Option<String>,
    /// New private file for a device or API token.
    #[arg(long, global = true)]
    pub token_out: Option<PathBuf>,
    /// Product URL for login. On later requests it must match the saved URL.
    #[arg(long, global = true)]
    pub base_url: Option<String>,

    /// Output format.
    #[arg(long, global = true, default_value = "table")]
    pub format: Format,

    /// Path to the CLI config file.
    #[arg(long = "config", global = true)]
    pub config_path: Option<PathBuf>,

    /// Profile to use.
    #[arg(long, global = true)]
    pub profile: Option<String>,

    /// Suppress non-essential output.
    #[arg(long, short, global = true)]
    pub quiet: bool,

    /// Emit verbose connection details.
    #[arg(long, short, global = true)]
    pub verbose: bool,

    /// Request trace ID for correlation.
    #[arg(long, global = true)]
    pub trace_id: Option<String>,
}

/// Shared arguments for list commands.
#[derive(Debug, Clone, Args)]
pub struct ListArgs {
    /// Maximum number of items to return.
    #[arg(long, default_value = "50")]
    pub limit: i64,
    /// Pagination cursor.
    #[arg(long)]
    pub cursor: Option<String>,
}

impl GlobalArgs {
    /// Convert common flags into an executable shared runtime.
    #[must_use]
    pub fn into_runtime(self, product: ProductInfo) -> CommonRuntime {
        CommonRuntime {
            product,
            args: self,
        }
    }
}

/// Shared runtime used by common command handlers.
#[derive(Debug, Clone)]
pub struct CommonRuntime {
    /// Product metadata.
    product: ProductInfo,
    /// Common global arguments.
    args: GlobalArgs,
}

impl CommonRuntime {
    /// Build a shared runtime.
    #[must_use]
    pub fn new(product: ProductInfo, args: GlobalArgs) -> Self {
        Self { product, args }
    }

    /// Return the product metadata.
    #[must_use]
    pub const fn product(&self) -> ProductInfo {
        self.product
    }

    /// Resolve the config path for this invocation.
    pub fn config_path(&self) -> Result<PathBuf> {
        if let Some(path) = &self.config_path {
            Ok(path.clone())
        } else {
            Config::path(self.product.config_filename())
        }
    }

    /// Load config for this invocation and return the config path used.
    pub fn load_config(&self) -> Result<(Config, PathBuf)> {
        let path = self.config_path()?;
        let config = Config::load_from_path(&path)?;
        Ok((config, path))
    }
}

impl Deref for CommonRuntime {
    type Target = GlobalArgs;

    fn deref(&self) -> &Self::Target {
        &self.args
    }
}

/// Common top-level commands.
#[derive(Subcommand, Debug, Clone)]
pub enum CommonCommand {
    /// Inspect or change sign-in policy.
    Providers {
        /// Provider command.
        #[command(subcommand)]
        command: crate::ProvidersCommand,
    },
    /// Inspect background workers and request safe retries.
    Jobs {
        /// Job command.
        #[command(subcommand)]
        command: JobsCommand,
    },
    /// Manage email topics and releases.
    Updates {
        /// Operation to perform.
        #[command(subcommand)]
        command: updates::UpdatesCommand,
    },
    /// Authentication commands.
    Auth {
        /// Subcommand to run.
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// User management commands.
    Users {
        /// Subcommand to run.
        #[command(subcommand)]
        command: UsersCommand,
    },
    /// Session management commands.
    Sessions {
        /// Subcommand to run.
        #[command(subcommand)]
        command: SessionsCommand,
    },
    /// Device session management commands.
    DeviceSessions {
        /// Subcommand to run.
        #[command(subcommand)]
        command: DeviceSessionsCommand,
    },
    /// Sysadmin account commands.
    Sysadmins {
        /// Subcommand to run.
        #[command(subcommand)]
        command: SysadminsCommand,
    },
    /// Global settings commands.
    Settings {
        /// Subcommand to run.
        #[command(subcommand)]
        command: SettingsCommand,
    },
    /// Organization management commands.
    Orgs {
        /// Subcommand to run.
        #[command(subcommand)]
        command: OrgsCommand,
    },
}

/// Authentication commands.
#[derive(Subcommand, Debug, Clone)]
pub enum AuthCommand {
    /// Log in to the admin API.
    Login {
        /// Email address. Prompts when omitted.
        #[arg(long)]
        email: Option<String>,
        /// Read one password line from a protected stream.
        #[arg(long, requires = "email")]
        password_stdin: bool,
    },
    /// Revoke this session and clear its local credential.
    Logout,
    /// Revoke all other sessions of this operator.
    RevokeOthers,
    /// Display the authenticated sysadmin identity.
    Whoami,
}

/// User management commands.
#[derive(Subcommand, Debug, Clone)]
pub enum UsersCommand {
    /// List users.
    List {
        /// Pagination controls.
        #[command(flatten)]
        list: ListArgs,
        /// Filter by email.
        #[arg(long)]
        email: Option<String>,
        /// Effective state, such as verified_waitlisted.
        #[arg(long,value_parser=parse_state)]
        state: Option<AccountStateKind>,
        /// Start with the earliest account.
        #[arg(long)]
        oldest_first: bool,
    },
    /// Inspect one account by UUID or exact email address.
    Inspect {
        /// User email or ID.
        target: String,
    },
    /// Get user details.
    Get {
        /// User ID.
        id: String,
    },
    /// Create an active test user without a password, and send no mail.
    ///
    /// The user cannot sign in with a password. Issue its device sessions
    /// with `device-sessions create`.
    Create {
        /// User email.
        #[arg(long)]
        email: String,
        /// Username, which also names the personal namespace.
        #[arg(long)]
        username: String,
    },
    /// Delete a user.
    Remove {
        /// User ID.
        id: String,
        /// Skip confirmation prompt.
        #[arg(long, short)]
        yes: bool,
    },
    /// Release a waitlisted user whose email address is verified.
    Release(ReleaseArgs),
    /// Invite a user and bypass the waitlist.
    Invite {
        /// User email.
        email: String,
    },
    /// Suspend a user, and revoke each web and device session of the user.
    Suspend {
        /// User email or ID.
        target: String,
    },
    /// Reinstate a suspended user. Revoked sessions stay revoked.
    Reinstate {
        /// User email or ID.
        target: String,
    },
}

/// Session management commands.
#[derive(Subcommand, Debug, Clone)]
pub enum SessionsCommand {
    /// List sessions.
    List {
        /// Pagination controls.
        #[command(flatten)]
        list: ListArgs,
        /// Filter by user ID.
        #[arg(long)]
        user_id: Option<String>,
        /// Filter by status (active, revoked, expired).
        #[arg(long)]
        status: Option<String>,
    },
    /// Revoke a session.
    Revoke {
        /// Session ID.
        id: String,
    },
}

/// Device session management commands.
#[derive(Subcommand, Debug, Clone)]
pub enum DeviceSessionsCommand {
    /// List device sessions.
    List {
        /// Pagination controls.
        #[command(flatten)]
        list: ListArgs,
        /// Filter by user ID.
        #[arg(long)]
        user_id: Option<String>,
        /// Filter by status (active, revoked, expired).
        #[arg(long)]
        status: Option<String>,
    },
    /// Revoke a device session.
    Revoke {
        /// Device session ID.
        id: String,
    },
    /// Issue a device session to a test user, and save its token to
    /// --token-out.
    ///
    /// Only a user made with `users create`, which has no password, can get
    /// one.
    Create {
        /// User ID.
        user_id: String,
        /// Device name.
        #[arg(long)]
        name: String,
        /// Device platform (macos, windows, linux, web, or another name).
        /// Defaults to the platform of this host.
        #[arg(long)]
        platform: Option<String>,
    },
}

/// Sysadmin account commands.
#[derive(Subcommand, Debug, Clone)]
pub enum SysadminsCommand {
    /// List sysadmin accounts.
    List {
        /// Pagination controls.
        #[command(flatten)]
        list: ListArgs,
    },
}

/// Settings commands.
#[derive(Subcommand, Debug, Clone)]
pub enum SettingsCommand {
    /// Waitlist settings.
    Waitlist {
        /// Subcommand to run.
        #[command(subcommand)]
        command: WaitlistCommand,
    },
}

/// Waitlist settings commands.
#[derive(Subcommand, Debug, Clone)]
pub enum WaitlistCommand {
    /// Show current waitlist setting.
    Status,
    /// Enable waitlist mode.
    Enable,
    /// Disable waitlist mode.
    Disable,
}

/// Organization management commands.
#[derive(Subcommand, Debug, Clone)]
pub enum OrgsCommand {
    /// List organizations.
    List {
        /// Pagination controls.
        #[command(flatten)]
        list: ListArgs,
    },
    /// Get organization details.
    Get {
        /// Organization ID.
        id: String,
    },
    /// Create an organization.
    Create {
        /// Organization name (namespace).
        name: String,
        /// Display name.
        #[arg(long)]
        display_name: Option<String>,
        /// Owner user ID.
        #[arg(long)]
        owner_id: String,
    },
    /// Update an organization.
    Update {
        /// Organization ID.
        id: String,
        /// Display name.
        #[arg(long)]
        display_name: Option<String>,
    },
    /// Delete an organization.
    Remove {
        /// Organization ID.
        id: String,
        /// Skip confirmation prompt.
        #[arg(long, short)]
        yes: bool,
    },
    /// Member management commands.
    Members {
        /// Subcommand to run.
        #[command(subcommand)]
        command: OrgMembersCommand,
    },
    /// Invite management commands.
    Invites {
        /// Subcommand to run.
        #[command(subcommand)]
        command: OrgInvitesCommand,
    },
    /// Transfer organization ownership.
    Transfer {
        /// Organization ID.
        id: String,
        /// New owner's user ID.
        #[arg(long)]
        new_owner_id: String,
        /// Skip confirmation prompt.
        #[arg(long, short)]
        yes: bool,
    },
}

/// Organization member commands.
#[derive(Subcommand, Debug, Clone)]
pub enum OrgMembersCommand {
    /// List organization members.
    List {
        /// Organization ID.
        org_id: String,
    },
    /// Add a member to an organization.
    Add {
        /// Organization ID.
        org_id: String,
        /// User ID to add.
        #[arg(long)]
        user_id: String,
        /// Role for the new member (admin or member).
        #[arg(long, default_value = "member")]
        role: String,
    },
    /// Remove a member from an organization.
    Remove {
        /// Organization ID.
        org_id: String,
        /// User ID to remove.
        user_id: String,
        /// Skip confirmation prompt.
        #[arg(long, short)]
        yes: bool,
    },
    /// Set a member's role.
    SetRole {
        /// Organization ID.
        org_id: String,
        /// User ID.
        user_id: String,
        /// New role (admin or member).
        #[arg(long)]
        role: String,
    },
}

/// Organization invite commands.
#[derive(Subcommand, Debug, Clone)]
pub enum OrgInvitesCommand {
    /// List pending organization invites.
    List {
        /// Organization ID.
        org_id: String,
    },
    /// Create an organization invite.
    Create {
        /// Organization ID.
        org_id: String,
        /// Email to invite.
        #[arg(long)]
        email: String,
    },
    /// Cancel an organization invite.
    Cancel {
        /// Organization ID.
        org_id: String,
        /// Invite ID.
        invite_id: String,
        /// Skip confirmation prompt.
        #[arg(long, short)]
        yes: bool,
    },
}

/// Execute a common command with the provided runtime configuration.
pub async fn run_common(runtime: CommonRuntime, command: CommonCommand) -> Result<()> {
    match command {
        CommonCommand::Providers { command } => providers::run(&runtime, command).await,
        CommonCommand::Jobs { command } => jobs::run(&runtime, command).await,
        CommonCommand::Auth { command } => auth::run(&runtime, command).await,
        CommonCommand::Users { command } => run_users(&runtime, command).await,
        CommonCommand::Sessions { command } => run_sessions(&runtime, command).await,
        CommonCommand::DeviceSessions { command } => run_device_sessions(&runtime, command).await,
        CommonCommand::Sysadmins { command } => run_sysadmins(&runtime, command).await,
        CommonCommand::Settings { command } => run_settings(&runtime, command).await,
        CommonCommand::Updates { command } => updates::run(&runtime, command).await,
        CommonCommand::Orgs { command } => run_orgs(&runtime, command).await,
    }
}

/// Execute user management commands.
async fn run_users(runtime: &CommonRuntime, command: UsersCommand) -> Result<()> {
    match command {
        UsersCommand::List {
            list,
            email,
            state,
            oldest_first,
        } => {
            let params = ListUsersParams {
                limit: Some(list.limit),
                cursor: list.cursor,
                email,
                state,
                oldest_first,
            };
            let response = get_client(runtime)?.list_users(&params).await?;
            render_paginated(&response, runtime, response.next_cursor.as_deref());
            Ok(())
        }
        UsersCommand::Inspect { target } => {
            get_client(runtime)?
                .inspect_user(&target)
                .await?
                .render(runtime.format);
            Ok(())
        }
        UsersCommand::Get { id } => cmd_users_get(runtime, &id).await,
        UsersCommand::Create { email, username } => {
            let client = get_client(runtime)?;
            client.confirm(runtime, &format!("Create active test account for {email}"))?;
            let response = client
                .create_user(&CreateUserRequest { email, username })
                .await?;
            response.render(runtime.format);
            Ok(())
        }
        UsersCommand::Remove { id, yes } => cmd_users_remove(runtime, &id, yes).await,
        UsersCommand::Release(args) => release::run(runtime, args).await,
        UsersCommand::Invite { email } => cmd_users_invite(runtime, &email).await,
        UsersCommand::Suspend { target } => {
            let client = get_client(runtime)?;
            let account = client.inspect_user(&target).await?;
            client.confirm(
                runtime,
                &format!(
                    "Suspend and revoke web and device sessions for {}",
                    account.user.id
                ),
            )?;
            let response = client.suspend_user(&user_target(&account.user.id)).await?;
            response.render(runtime.format);
            Ok(())
        }
        UsersCommand::Reinstate { target } => {
            let client = get_client(runtime)?;
            let account = client.inspect_user(&target).await?;
            client.confirm(runtime, &format!("Reinstate {}", account.user.id))?;
            let response = client
                .reinstate_user(&user_target(&account.user.id))
                .await?;
            response.render(runtime.format);
            Ok(())
        }
    }
}

/// Execute session management commands.
async fn run_sessions(runtime: &CommonRuntime, command: SessionsCommand) -> Result<()> {
    match command {
        SessionsCommand::List {
            list,
            user_id,
            status,
        } => cmd_sessions_list(runtime, list.limit, list.cursor, user_id, status).await,
        SessionsCommand::Revoke { id } => cmd_sessions_revoke(runtime, &id).await,
    }
}

/// Execute device session management commands.
async fn run_device_sessions(
    runtime: &CommonRuntime,
    command: DeviceSessionsCommand,
) -> Result<()> {
    match command {
        DeviceSessionsCommand::List {
            list,
            user_id,
            status,
        } => cmd_device_sessions_list(runtime, list.limit, list.cursor, user_id, status).await,
        DeviceSessionsCommand::Revoke { id } => cmd_device_sessions_revoke(runtime, &id).await,
        DeviceSessionsCommand::Create {
            user_id,
            name,
            platform,
        } => {
            let client = get_client(runtime)?;
            client.confirm(
                runtime,
                &format!("Issue device session for test user {user_id}"),
            )?;
            let file = TokenFile::prepare(runtime)?;
            let platform = DevicePlatform::parse_db(platform.as_deref().unwrap_or(OS));
            let response = client
                .create_device_session(&CreateDeviceSessionRequest {
                    user_id,
                    device_name: name,
                    platform,
                })
                .await?;
            file.save(&response.token)?;
            response.render(runtime.format);
            Ok(())
        }
    }
}

/// Execute sysadmin account commands.
async fn run_sysadmins(runtime: &CommonRuntime, command: SysadminsCommand) -> Result<()> {
    match command {
        SysadminsCommand::List { list } => {
            cmd_sysadmins_list(runtime, list.limit, list.cursor).await
        }
    }
}

/// Execute global settings commands.
async fn run_settings(runtime: &CommonRuntime, command: SettingsCommand) -> Result<()> {
    match command {
        SettingsCommand::Waitlist { command } => run_waitlist(runtime, command).await,
    }
}

/// Execute waitlist-related commands.
async fn run_waitlist(runtime: &CommonRuntime, command: WaitlistCommand) -> Result<()> {
    match command {
        WaitlistCommand::Status => cmd_waitlist_status(runtime).await,
        WaitlistCommand::Enable => cmd_waitlist_update(runtime, true).await,
        WaitlistCommand::Disable => cmd_waitlist_update(runtime, false).await,
    }
}

/// Execute organization management commands.
async fn run_orgs(runtime: &CommonRuntime, command: OrgsCommand) -> Result<()> {
    match command {
        OrgsCommand::List { list } => cmd_orgs_list(runtime, list.limit, list.cursor).await,
        OrgsCommand::Get { id } => cmd_orgs_get(runtime, &id).await,
        OrgsCommand::Create {
            name,
            display_name,
            owner_id,
        } => cmd_orgs_create(runtime, &name, display_name.as_deref(), &owner_id).await,
        OrgsCommand::Update { id, display_name } => {
            cmd_orgs_update(runtime, &id, display_name.as_deref()).await
        }
        OrgsCommand::Remove { id, yes } => cmd_orgs_remove(runtime, &id, yes).await,
        OrgsCommand::Members { command } => run_org_members(runtime, command).await,
        OrgsCommand::Invites { command } => run_org_invites(runtime, command).await,
        OrgsCommand::Transfer {
            id,
            new_owner_id,
            yes,
        } => cmd_orgs_transfer(runtime, &id, &new_owner_id, yes).await,
    }
}

/// Execute organization membership commands.
async fn run_org_members(runtime: &CommonRuntime, command: OrgMembersCommand) -> Result<()> {
    match command {
        OrgMembersCommand::List { org_id } => cmd_orgs_members_list(runtime, &org_id).await,
        OrgMembersCommand::Add {
            org_id,
            user_id,
            role,
        } => cmd_orgs_members_add(runtime, &org_id, &user_id, &role).await,
        OrgMembersCommand::Remove {
            org_id,
            user_id,
            yes,
        } => cmd_orgs_members_remove(runtime, &org_id, &user_id, yes).await,
        OrgMembersCommand::SetRole {
            org_id,
            user_id,
            role,
        } => cmd_orgs_members_set_role(runtime, &org_id, &user_id, &role).await,
    }
}

/// Execute organization invite commands.
async fn run_org_invites(runtime: &CommonRuntime, command: OrgInvitesCommand) -> Result<()> {
    match command {
        OrgInvitesCommand::List { org_id } => cmd_orgs_invites_list(runtime, &org_id).await,
        OrgInvitesCommand::Create { org_id, email } => {
            cmd_orgs_invites_create(runtime, &org_id, &email).await
        }
        OrgInvitesCommand::Cancel {
            org_id,
            invite_id,
            yes,
        } => cmd_orgs_invites_cancel(runtime, &org_id, &invite_id, yes).await,
    }
}

/// Parse the account state filter and list the accepted names on error.
fn parse_state(raw: &str) -> result::Result<AccountStateKind, &'static str> {
    AccountStateKind::parse(raw).ok_or(
        "expected unverified, unverified_waitlisted, verified_waitlisted, active or suspended",
    )
}

/// Run the users get command.
async fn cmd_users_get(runtime: &CommonRuntime, id: &str) -> Result<()> {
    let client = get_client(runtime)?;
    let response = client.get_user(id).await?;

    response.render(runtime.format);

    Ok(())
}

/// Run the users remove command.
async fn cmd_users_remove(runtime: &CommonRuntime, id: &str, skip_confirm: bool) -> Result<()> {
    if !skip_confirm && runtime.expect_host.is_none() {
        let confirm = inquire::Confirm::new(&format!("Delete user {id}?"))
            .with_default(false)
            .prompt()?;
        if !confirm {
            output::info(runtime.quiet, "Cancelled");
            return Ok(());
        }
    }

    let client = get_client(runtime)?;
    client.confirm(
        runtime,
        &format!("Delete account {id} and revoke all access"),
    )?;

    client.delete_user(id).await?;

    output::info(runtime.quiet, &format!("User {id} deleted"));

    Ok(())
}

/// Build a user target from an email address or a user ID.
pub fn user_target(target: &str) -> UserTargetRequest {
    if target.contains('@') {
        UserTargetRequest {
            id: None,
            email: Some(target.to_owned()),
        }
    } else {
        UserTargetRequest {
            id: Some(target.to_owned()),
            email: None,
        }
    }
}

/// Run the users invite command.
async fn cmd_users_invite(runtime: &CommonRuntime, email: &str) -> Result<()> {
    let client = get_client(runtime)?;
    client.confirm(runtime, &format!("Invite {email} and bypass the waitlist"))?;

    let response = client.invite_user(email).await?;

    response.render(runtime.format);

    Ok(())
}

/// Run the sessions list command.
async fn cmd_sessions_list(
    runtime: &CommonRuntime,
    limit: i64,
    cursor: Option<String>,
    user_id: Option<String>,
    status: Option<String>,
) -> Result<()> {
    let client = get_client(runtime)?;
    let params = client::ListSessionsParams {
        limit: Some(limit),
        cursor,
        user_id,
        status,
    };
    let response = client.list_sessions(&params).await?;

    render_paginated(&response, runtime, response.next_cursor.as_deref());

    Ok(())
}

/// Run the sessions revoke command.
async fn cmd_sessions_revoke(runtime: &CommonRuntime, id: &str) -> Result<()> {
    let client = get_client(runtime)?;
    client.confirm(runtime, &format!("Revoke web session {id}"))?;

    client.revoke_session(id).await?;

    output::info(runtime.quiet, &format!("Session {id} revoked"));

    Ok(())
}

/// Run the device sessions list command.
async fn cmd_device_sessions_list(
    runtime: &CommonRuntime,
    limit: i64,
    cursor: Option<String>,
    user_id: Option<String>,
    status: Option<String>,
) -> Result<()> {
    let client = get_client(runtime)?;
    let params = client::ListDeviceSessionsParams {
        limit: Some(limit),
        cursor,
        user_id,
        status,
    };
    let response = client.list_device_sessions(&params).await?;

    render_paginated(&response, runtime, response.next_cursor.as_deref());

    Ok(())
}

/// Run the device sessions revoke command.
async fn cmd_device_sessions_revoke(runtime: &CommonRuntime, id: &str) -> Result<()> {
    let client = get_client(runtime)?;
    client.confirm(runtime, &format!("Revoke device session {id}"))?;

    client.revoke_device_session(id).await?;

    output::info(runtime.quiet, &format!("Device session {id} revoked"));

    Ok(())
}

/// Run the sysadmins list command.
async fn cmd_sysadmins_list(
    runtime: &CommonRuntime,
    limit: i64,
    cursor: Option<String>,
) -> Result<()> {
    let client = get_client(runtime)?;
    let params = client::ListSysadminsParams {
        limit: Some(limit),
        cursor,
    };
    let response = client.list_sysadmins(&params).await?;

    render_paginated(&response, runtime, response.next_cursor.as_deref());

    Ok(())
}

/// Run the waitlist status command.
async fn cmd_waitlist_status(runtime: &CommonRuntime) -> Result<()> {
    let client = get_client(runtime)?;
    let response = client.get_settings().await?;

    response.render(runtime.format);

    Ok(())
}

/// Run the waitlist update command.
async fn cmd_waitlist_update(runtime: &CommonRuntime, enabled: bool) -> Result<()> {
    let client = get_client(runtime)?;
    client.confirm(runtime, &format!("Set waitlist enabled to {enabled}"))?;

    let response = client.set_waitlist_enabled(enabled).await?;

    response.render(runtime.format);

    Ok(())
}

// --- Organization commands ---

/// Run the orgs list command.
async fn cmd_orgs_list(runtime: &CommonRuntime, limit: i64, cursor: Option<String>) -> Result<()> {
    let client = get_client(runtime)?;
    let params = client::ListOrgsParams {
        limit: Some(limit),
        cursor,
    };
    let response = client.list_orgs(&params).await?;

    render_paginated(&response, runtime, response.next_cursor.as_deref());

    Ok(())
}

/// Run the orgs get command.
async fn cmd_orgs_get(runtime: &CommonRuntime, id: &str) -> Result<()> {
    let client = get_client(runtime)?;
    let response = client.get_org(id).await?;

    response.render(runtime.format);

    Ok(())
}

/// Run the orgs create command.
async fn cmd_orgs_create(
    runtime: &CommonRuntime,
    name: &str,
    display_name: Option<&str>,
    owner_id: &str,
) -> Result<()> {
    let client = get_client(runtime)?;
    let request = CreateOrgRequest {
        name: name.to_string(),
        display_name: display_name.map(|s| s.to_string()),
        owner_id: owner_id.to_string(),
    };
    let response = client.create_org(&request).await?;

    response.render(runtime.format);

    Ok(())
}

/// Run the orgs update command.
async fn cmd_orgs_update(
    runtime: &CommonRuntime,
    id: &str,
    display_name: Option<&str>,
) -> Result<()> {
    let client = get_client(runtime)?;
    let request = UpdateOrgRequest {
        display_name: display_name.map(|s| s.to_string()),
    };
    client.update_org(id, &request).await?;

    output::info(runtime.quiet, &format!("Organization {id} updated"));

    Ok(())
}

/// Run the orgs remove command.
async fn cmd_orgs_remove(runtime: &CommonRuntime, id: &str, skip_confirm: bool) -> Result<()> {
    if !skip_confirm && runtime.expect_host.is_none() {
        let confirm = inquire::Confirm::new(&format!("Delete organization {id}?"))
            .with_default(false)
            .prompt()?;
        if !confirm {
            output::info(runtime.quiet, "Cancelled");
            return Ok(());
        }
    }

    let client = get_client(runtime)?;
    client.confirm(runtime, &format!("Delete organization {id}"))?;

    client.delete_org(id).await?;

    output::info(runtime.quiet, &format!("Organization {id} deleted"));

    Ok(())
}

/// Run the orgs members list command.
async fn cmd_orgs_members_list(runtime: &CommonRuntime, org_id: &str) -> Result<()> {
    let client = get_client(runtime)?;
    let response = client.list_org_members(org_id).await?;

    response.render(runtime.format);

    Ok(())
}

/// Run the orgs members add command.
async fn cmd_orgs_members_add(
    runtime: &CommonRuntime,
    org_id: &str,
    user_id: &str,
    role: &str,
) -> Result<()> {
    let client = get_client(runtime)?;
    client.confirm(runtime, &format!("Add {user_id} to {org_id} as {role}"))?;

    let request = AddMemberRequest {
        user_id: user_id.to_string(),
        role: role.to_string(),
    };
    client.add_org_member(org_id, &request).await?;

    output::info(
        runtime.quiet,
        &format!("User {user_id} added to organization {org_id} as {role}"),
    );

    Ok(())
}

/// Run the orgs members remove command.
async fn cmd_orgs_members_remove(
    runtime: &CommonRuntime,
    org_id: &str,
    user_id: &str,
    skip_confirm: bool,
) -> Result<()> {
    if !skip_confirm && runtime.expect_host.is_none() {
        let confirm = inquire::Confirm::new(&format!(
            "Remove user {user_id} from organization {org_id}?"
        ))
        .with_default(false)
        .prompt()?;
        if !confirm {
            output::info(runtime.quiet, "Cancelled");
            return Ok(());
        }
    }

    let client = get_client(runtime)?;
    client.confirm(runtime, &format!("Remove {user_id} from {org_id}"))?;

    client.remove_org_member(org_id, user_id).await?;

    output::info(
        runtime.quiet,
        &format!("User {user_id} removed from organization {org_id}"),
    );

    Ok(())
}

/// Run the orgs members set role command.
async fn cmd_orgs_members_set_role(
    runtime: &CommonRuntime,
    org_id: &str,
    user_id: &str,
    role: &str,
) -> Result<()> {
    let client = get_client(runtime)?;
    client.confirm(
        runtime,
        &format!("Set {user_id} role in {org_id} to {role}"),
    )?;

    let request = SetRoleRequest {
        role: role.to_string(),
    };
    client.set_member_role(org_id, user_id, &request).await?;

    output::info(
        runtime.quiet,
        &format!("User {user_id} role set to {role} in organization {org_id}"),
    );

    Ok(())
}

/// Run the orgs invites list command.
async fn cmd_orgs_invites_list(runtime: &CommonRuntime, org_id: &str) -> Result<()> {
    let client = get_client(runtime)?;
    let response = client.list_org_invites(org_id).await?;

    response.render(runtime.format);

    Ok(())
}

/// Run the orgs invites create command.
async fn cmd_orgs_invites_create(runtime: &CommonRuntime, org_id: &str, email: &str) -> Result<()> {
    let client = get_client(runtime)?;
    if !client.capabilities().await?.organization_invites {
        return Err(crate::Error::InvalidInput(
            "organization invitations are unavailable for this product",
        ));
    }
    client.confirm(
        runtime,
        &format!("Create invitation for {email} in {org_id}"),
    )?;
    let request = CreateOrgInviteRequest {
        email: email.to_string(),
    };
    let response = client.create_org_invite(org_id, &request).await?;

    response.render(runtime.format);

    Ok(())
}

/// Run the orgs invites cancel command.
async fn cmd_orgs_invites_cancel(
    runtime: &CommonRuntime,
    org_id: &str,
    invite_id: &str,
    skip_confirm: bool,
) -> Result<()> {
    if !skip_confirm && runtime.expect_host.is_none() {
        let confirm = inquire::Confirm::new(&format!("Cancel invite {invite_id}?"))
            .with_default(false)
            .prompt()?;
        if !confirm {
            output::info(runtime.quiet, "Cancelled");
            return Ok(());
        }
    }

    let client = get_client(runtime)?;
    client.confirm(
        runtime,
        &format!("Cancel invitation {invite_id} in {org_id}"),
    )?;

    client.cancel_org_invite(org_id, invite_id).await?;

    output::info(runtime.quiet, &format!("Invite {invite_id} cancelled"));

    Ok(())
}

/// Run the orgs transfer command.
async fn cmd_orgs_transfer(
    runtime: &CommonRuntime,
    id: &str,
    new_owner_id: &str,
    skip_confirm: bool,
) -> Result<()> {
    if !skip_confirm && runtime.expect_host.is_none() {
        let confirm = inquire::Confirm::new(&format!(
            "Transfer ownership of organization {id} to user {new_owner_id}?"
        ))
        .with_default(false)
        .prompt()?;
        if !confirm {
            output::info(runtime.quiet, "Cancelled");
            return Ok(());
        }
    }

    let client = get_client(runtime)?;
    client.confirm(runtime, &format!("Transfer {id} to {new_owner_id}"))?;

    let request = TransferOwnershipRequest {
        new_owner_id: new_owner_id.to_string(),
    };
    client.transfer_org_ownership(id, &request).await?;

    output::info(
        runtime.quiet,
        &format!("Organization {id} ownership transferred to {new_owner_id}"),
    );

    Ok(())
}

/// Emit verbose connection details for the current invocation.
pub fn emit_connection_info(
    runtime: &CommonRuntime,
    base_url: &str,
    config_path: &Path,
    profile_name: &str,
) {
    output::verbose(
        runtime.verbose,
        &format!(
            "Connecting to {} (profile {}, config {})",
            base_url,
            profile_name,
            config_path.display()
        ),
    );
}

/// Render a paginated list response and print the cursor footer only in
/// non-quiet table mode so JSON output stays a single valid JSON object
/// containing `next_cursor`.
fn render_paginated<T: Render>(response: &T, runtime: &CommonRuntime, next_cursor: Option<&str>) {
    response.render(runtime.format);
    output::print_cursor(next_cursor, runtime.format, runtime.quiet);
}
