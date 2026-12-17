//! Local Postgres lifecycle helpers.

use std::{
    env,
    error::Error,
    fs,
    net::{TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

use crate::command::{XtaskResult, require_bins, run_status};

/// Remove the migration ledger, product tables, views and triggers together.
/// Only the disposable databases registered by the workspace may use this.
pub const RESET_DEV_SCHEMA: &str = "DROP SCHEMA public CASCADE; CREATE SCHEMA public";

/// Prefix applied to Postgres `cluster_name` values for workspace-managed
/// clusters.
const MANAGED_CLUSTER_PREFIX: &str = "ankh-xtask-";
/// Maximum byte length Postgres retains for `cluster_name` (`NAMEDATALEN - 1`).
const MAX_CLUSTER_NAME_BYTES: usize = 63;
/// Timeout for probing whether a TCP listener occupies the target port.
const PORT_PROBE_TIMEOUT: Duration = Duration::from_millis(200);
/// Timeout in seconds passed to `pg_isready`.
const PG_ISREADY_TIMEOUT_SECS: &str = "1";
/// Timeout in seconds passed to read-only `psql` compatibility probes.
const PSQL_PROBE_TIMEOUT_SECS: &str = "2";
/// Read-only query collecting server identity and database metadata.
const PROBE_SQL: &str = "\
SELECT 'cluster_name', current_setting('cluster_name')
UNION ALL
SELECT 'data_directory', current_setting('data_directory')
UNION ALL
SELECT 'can_create_db', (rolsuper OR rolcreatedb)::text
  FROM pg_roles
 WHERE rolname = current_user
UNION ALL
SELECT 'database', datname
  FROM pg_database
 WHERE NOT datistemplate;";

/// Binaries required for local Postgres orchestration.
pub const REQUIRED_BINS: &[&str] = &[
    "initdb",
    "postgres",
    "pg_isready",
    "createdb",
    "psql",
    "pg_ctl",
];

/// Hostname used for local Postgres connections.
pub const LOCALHOST: &str = "localhost";
/// Maintenance database used for readiness checks.
pub const POSTGRES_DATABASE: &str = "postgres";
/// Number of readiness polls performed before giving up on Postgres startup.
pub const DEFAULT_READY_ATTEMPTS: u32 = 80;
/// Delay between readiness polls.
pub const DEFAULT_READY_BACKOFF: Duration = Duration::from_millis(100);

/// Paths owned by a workspace-local Postgres instance.
#[derive(Debug, Clone)]
pub struct PostgresPaths {
    /// Data directory.
    pub data_dir: PathBuf,
    /// Unix socket directory.
    pub socket_dir: PathBuf,
    /// Log file.
    pub log_file: PathBuf,
}

impl PostgresPaths {
    /// Build paths from a workspace root and relative path strings.
    #[must_use]
    pub fn from_root(
        workspace_root: &Path,
        data_dir: &str,
        socket_dir: &str,
        log_file: &str,
    ) -> Self {
        Self {
            data_dir: workspace_root.join(data_dir),
            socket_dir: workspace_root.join(socket_dir),
            log_file: workspace_root.join(log_file),
        }
    }
}

/// Shared Postgres lifecycle configuration.
#[derive(Debug, Clone)]
pub struct PostgresConfig<'a> {
    /// Hostname used for local connections.
    pub host: &'a str,
    /// Port to bind and inspect.
    pub port: u16,
    /// Maintenance database used by `pg_isready`.
    pub maintenance_database: &'a str,
    /// Workspace-local Postgres paths.
    pub paths: PostgresPaths,
    /// Databases created on a fresh data directory.
    pub bootstrap_databases: &'a [&'a str],
    /// Database seeded by `run_db` when seeding is requested.
    pub dev_database: &'a str,
    /// SQL used by `run_reset_db` to clear a database before bootstrapping.
    pub drop_tables_sql: &'a str,
}

impl<'a> PostgresConfig<'a> {
    /// Create a configuration with conventional localhost readiness settings.
    #[must_use]
    pub fn local(
        port: u16,
        paths: PostgresPaths,
        bootstrap_databases: &'a [&'a str],
        dev_database: &'a str,
        drop_tables_sql: &'a str,
    ) -> Self {
        Self {
            host: LOCALHOST,
            port,
            maintenance_database: POSTGRES_DATABASE,
            paths,
            bootstrap_databases,
            dev_database,
            drop_tables_sql,
        }
    }
}

/// User request for a local Postgres command.
#[derive(Debug, Clone, Default)]
pub struct DbRequest {
    /// Recreate the data directory from scratch.
    pub recreate: bool,
    /// Restart the workspace Postgres instance if it is already running.
    pub restart: bool,
    /// Only report status without starting or stopping.
    pub status: bool,
    /// Stop the instance if it is running.
    pub stop: bool,
}

/// Live status for the workspace Postgres instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostgresStatus {
    /// Port checked for readiness.
    pub port: u16,
    /// True when the workspace data directory reports a running server.
    pub running: bool,
    /// True when `pg_isready` succeeds on the configured port.
    pub healthy: bool,
    /// True when a compatible Postgres from another workspace serves the
    /// configured port while this data dir is stopped.
    pub shared: bool,
    /// True when an incompatible server or process occupies the port while this
    /// data dir is stopped.
    pub conflict: bool,
}

impl PostgresStatus {
    /// Render the status label used by dev status commands.
    #[must_use]
    pub fn label(self) -> &'static str {
        if self.conflict {
            "conflict"
        } else if self.shared {
            "shared"
        } else if self.running && self.healthy {
            "running"
        } else if self.running {
            "unhealthy"
        } else {
            "stopped"
        }
    }
}

/// Controls whether startup reseeds databases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedMode {
    /// Always reseed after startup.
    Always,
    /// Only reseed when bootstrapping a fresh data directory.
    FreshOnly,
}

impl SeedMode {
    /// Return true when the selected mode should reseed after startup.
    #[must_use]
    pub fn should_seed(self, fresh: bool) -> bool {
        matches!(self, Self::Always) || fresh
    }
}

/// Metadata queried from a Postgres server already accepting connections on the
/// target port.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RunningPostgres {
    /// Value of the `cluster_name` GUC (empty when unset).
    cluster_name: String,
    /// Value of the `data_directory` GUC.
    data_dir: PathBuf,
    /// Whether the connected role can create databases (`rolsuper` or
    /// `rolcreatedb`).
    can_create_db: bool,
    /// Existing non-template database names on the server.
    databases: Vec<String>,
}

/// Observed state of the target host and port when this workspace's data
/// directory is not running.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PortState {
    /// No process is listening on the target port.
    Free,
    /// A compatible workspace-managed Postgres is accepting connections.
    CompatiblePostgres(RunningPostgres),
    /// A Postgres server is accepting connections, but it is not compatible
    /// with this workspace configuration.
    ForeignPostgres(String),
    /// A non-Postgres TCP listener is occupying the target port.
    ForeignProcess,
}

/// Resolve a Postgres port from an optional explicit value, an environment
/// variable override, or a fallback default.
pub fn resolve_port(explicit: Option<u16>, env_var: &str, default_port: u16) -> XtaskResult<u16> {
    let raw = env::var(env_var).ok();
    resolve_port_from_value(explicit, raw.as_deref(), env_var, default_port)
}

/// Pure port resolution helper shared by [`resolve_port`] and unit tests.
fn resolve_port_from_value(
    explicit: Option<u16>,
    env_value: Option<&str>,
    env_var: &str,
    default_port: u16,
) -> XtaskResult<u16> {
    if let Some(port) = explicit {
        if port == 0 {
            return Err("Postgres port must be between 1 and 65535".into());
        }
        return Ok(port);
    }

    let Some(trimmed) = env_value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(default_port);
    };

    match trimmed.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(format!(
            "invalid {env_var} value `{trimmed}`: expected a TCP port between 1 and 65535"
        )
        .into()),
    }
}

/// Start, stop, restart, recreate, or report a workspace-local Postgres
/// instance.
///
/// Starting is idempotent by default: if this workspace's instance or a
/// compatible sibling workspace's instance is already healthy on the target
/// port, it is left running without dropping connections. Pass
/// [`DbRequest::restart`] to restart the workspace instance or
/// [`DbRequest::recreate`] to wipe and reinitialize it.
pub fn run_db<Bootstrap, Seed>(
    config: &PostgresConfig<'_>,
    request: &DbRequest,
    seed_mode: SeedMode,
    bootstrap: &Bootstrap,
    seed: &Seed,
) -> XtaskResult
where
    Bootstrap: Fn(u16, &str) -> XtaskResult,
    Seed: Fn(u16, &str) -> XtaskResult,
{
    require_bins(REQUIRED_BINS)?;

    if request.status {
        return print_status(config);
    }

    if request.stop {
        print_stop_result(
            &config.paths.data_dir,
            stop_if_running_at_path(&config.paths.data_dir)?,
        );
        return Ok(());
    }

    if request.recreate && request.restart {
        return Err("--recreate and --restart cannot be used together".into());
    }

    if request.recreate {
        return recreate_db(config, seed_mode, bootstrap, seed);
    }

    if request.restart {
        return restart_db(config, seed_mode, bootstrap, seed);
    }

    ensure_or_start_db(config, seed_mode, bootstrap, seed)
}

/// Ensure the workspace Postgres instance is running without restarting or
/// reseeding existing data.
pub fn ensure_db<Bootstrap, Seed>(
    config: &PostgresConfig<'_>,
    bootstrap: &Bootstrap,
    seed: &Seed,
) -> XtaskResult
where
    Bootstrap: Fn(u16, &str) -> XtaskResult,
    Seed: Fn(u16, &str) -> XtaskResult,
{
    run_db(
        config,
        &DbRequest::default(),
        SeedMode::FreshOnly,
        bootstrap,
        seed,
    )
}

/// Report live status for the workspace Postgres instance.
pub fn postgres_status(config: &PostgresConfig<'_>) -> XtaskResult<PostgresStatus> {
    let running = config.paths.data_dir.exists() && postgres_running(&config.paths.data_dir)?;
    if running {
        return Ok(PostgresStatus {
            port: config.port,
            running: true,
            healthy: port_ready(config)?,
            shared: false,
            conflict: false,
        });
    }

    let status = match inspect_port(config)? {
        PortState::Free => PostgresStatus {
            port: config.port,
            running: false,
            healthy: false,
            shared: false,
            conflict: false,
        },
        PortState::CompatiblePostgres(_) => PostgresStatus {
            port: config.port,
            running: false,
            healthy: true,
            shared: true,
            conflict: false,
        },
        PortState::ForeignPostgres(_) => PostgresStatus {
            port: config.port,
            running: false,
            healthy: true,
            shared: false,
            conflict: true,
        },
        PortState::ForeignProcess => PostgresStatus {
            port: config.port,
            running: false,
            healthy: false,
            shared: false,
            conflict: true,
        },
    };
    Ok(status)
}

/// Stop the workspace Postgres instance if it is running.
pub fn stop_if_running(config: &PostgresConfig<'_>) -> XtaskResult<bool> {
    stop_if_running_at_path(&config.paths.data_dir)
}

/// Open an interactive psql shell to a database.
pub fn run_psql(config: &PostgresConfig<'_>, database: &str) -> XtaskResult {
    require_bins(&["psql"])?;
    run_status(
        Command::new("psql").args([
            "-h",
            config.host,
            "-p",
            &config.port.to_string(),
            "-d",
            database,
        ]),
        "psql",
    )
}

/// Reset a database by dropping tables, bootstrapping schemas, and seeding
/// fixtures.
pub fn run_reset_db<Bootstrap, Seed>(
    config: &PostgresConfig<'_>,
    database: &str,
    bootstrap: &Bootstrap,
    seed: &Seed,
) -> XtaskResult
where
    Bootstrap: Fn(u16, &str) -> XtaskResult,
    Seed: Fn(u16, &str) -> XtaskResult,
{
    if !config.bootstrap_databases.contains(&database) {
        return Err(
            format!("refusing to reset unregistered development database {database}").into(),
        );
    }
    require_bins(&["psql"])?;
    let port = config.port.to_string();
    run_status(
        Command::new("psql").args([
            "-h",
            config.host,
            "-p",
            &port,
            "-d",
            database,
            "-c",
            config.drop_tables_sql,
        ]),
        "drop tables",
    )?;

    bootstrap(config.port, database)?;
    seed(config.port, database)
}

/// Start Postgres idempotently, leaving a healthy workspace or compatible
/// sibling instance untouched.
fn ensure_or_start_db<Bootstrap, Seed>(
    config: &PostgresConfig<'_>,
    seed_mode: SeedMode,
    bootstrap: &Bootstrap,
    seed: &Seed,
) -> XtaskResult
where
    Bootstrap: Fn(u16, &str) -> XtaskResult,
    Seed: Fn(u16, &str) -> XtaskResult,
{
    if config.paths.data_dir.exists() && postgres_running(&config.paths.data_dir)? {
        if !port_ready(config)? {
            return Err(running_port_mismatch_error(config));
        }
        if seed_mode.should_seed(false) {
            seed(config.port, config.dev_database)?;
        }
        println!(
            "Postgres already running on port {} (data dir: {}).",
            config.port,
            config.paths.data_dir.display()
        );
        return Ok(());
    }

    match inspect_port(config)? {
        PortState::Free => start_workspace_db(config, seed_mode, bootstrap, seed, false),
        PortState::CompatiblePostgres(running) => {
            reuse_running_postgres(config, &running, seed_mode, bootstrap, seed)
        }
        PortState::ForeignPostgres(detail) => Err(foreign_port_error(config, Some(&detail))),
        PortState::ForeignProcess => Err(foreign_port_error(config, None)),
    }
}

/// Wipe the workspace data directory and initialize a fresh Postgres cluster.
fn recreate_db<Bootstrap, Seed>(
    config: &PostgresConfig<'_>,
    seed_mode: SeedMode,
    bootstrap: &Bootstrap,
    seed: &Seed,
) -> XtaskResult
where
    Bootstrap: Fn(u16, &str) -> XtaskResult,
    Seed: Fn(u16, &str) -> XtaskResult,
{
    if config.paths.data_dir.exists() {
        if postgres_running(&config.paths.data_dir)? {
            println!("Stopping running Postgres for --recreate...");
            stop_postgres(&config.paths.data_dir)?;
        }
        fs::remove_dir_all(&config.paths.data_dir)?;
    }

    ensure_port_free_for_action(config, "recreate")?;
    start_workspace_db(config, seed_mode, bootstrap, seed, false)
}

/// Restart the workspace Postgres instance, or start it if currently stopped.
fn restart_db<Bootstrap, Seed>(
    config: &PostgresConfig<'_>,
    seed_mode: SeedMode,
    bootstrap: &Bootstrap,
    seed: &Seed,
) -> XtaskResult
where
    Bootstrap: Fn(u16, &str) -> XtaskResult,
    Seed: Fn(u16, &str) -> XtaskResult,
{
    let mut restarted = false;
    if config.paths.data_dir.exists() && postgres_running(&config.paths.data_dir)? {
        println!(
            "Restarting running Postgres on port {} (data dir: {})...",
            config.port,
            config.paths.data_dir.display()
        );
        stop_postgres(&config.paths.data_dir)?;
        restarted = true;
    }

    ensure_port_free_for_action(config, "restart")?;
    start_workspace_db(config, seed_mode, bootstrap, seed, restarted)
}

/// Verify no other process occupies the target port before a destructive or
/// restart operation.
fn ensure_port_free_for_action(config: &PostgresConfig<'_>, action: &str) -> XtaskResult {
    match inspect_port(config)? {
        PortState::Free => Ok(()),
        PortState::CompatiblePostgres(running) => Err(format!(
            "Cannot {action} local Postgres on port {}: another workspace's Postgres is listening there (data dir: {}); stop that instance or choose another port",
            config.port,
            running.data_dir.display()
        )
        .into()),
        PortState::ForeignPostgres(detail) => Err(foreign_port_error(config, Some(&detail))),
        PortState::ForeignProcess => Err(foreign_port_error(config, None)),
    }
}

/// Reuse a compatible Postgres instance already running in another workspace.
fn reuse_running_postgres<Bootstrap, Seed>(
    config: &PostgresConfig<'_>,
    running: &RunningPostgres,
    seed_mode: SeedMode,
    bootstrap: &Bootstrap,
    seed: &Seed,
) -> XtaskResult
where
    Bootstrap: Fn(u16, &str) -> XtaskResult,
    Seed: Fn(u16, &str) -> XtaskResult,
{
    bootstrap_missing_databases(config, &running.databases, bootstrap)?;
    if seed_mode.should_seed(false) {
        seed(config.port, config.dev_database)?;
    }
    println!(
        "Reusing running Postgres on port {} (data dir: {}; `db stop` will not stop it).",
        config.port,
        running.data_dir.display()
    );
    Ok(())
}

/// Initialize (if needed), start, bootstrap, and optionally seed this
/// workspace's own Postgres data directory.
fn start_workspace_db<Bootstrap, Seed>(
    config: &PostgresConfig<'_>,
    seed_mode: SeedMode,
    bootstrap: &Bootstrap,
    seed: &Seed,
    restarted: bool,
) -> XtaskResult
where
    Bootstrap: Fn(u16, &str) -> XtaskResult,
    Seed: Fn(u16, &str) -> XtaskResult,
{
    ensure_dirs(&config.paths)?;

    let fresh = !config.paths.data_dir.exists();
    if fresh {
        init_db(&config.paths.data_dir)?;
    }

    start_postgres(config)?;
    if let Err(err) = wait_ready(config) {
        stop_postgres(&config.paths.data_dir)?;
        return Err(err);
    }

    if fresh && let Err(err) = bootstrap_missing_databases(config, &[], bootstrap) {
        stop_postgres(&config.paths.data_dir)?;
        return Err(format!("failed to bootstrap databases: {err}").into());
    }

    if seed_mode.should_seed(fresh)
        && let Err(err) = seed(config.port, config.dev_database)
    {
        stop_postgres(&config.paths.data_dir)?;
        return Err(err);
    }

    let status_label = if fresh {
        "initialized"
    } else if restarted {
        "restarted"
    } else {
        "started"
    };
    println!(
        "Postgres {status_label} on port {}. Logs: {}",
        config.port,
        config.paths.log_file.display()
    );
    Ok(())
}

/// Error returned when a non-workspace process or incompatible Postgres
/// occupies the target port.
fn foreign_port_error(config: &PostgresConfig<'_>, detail: Option<&str>) -> Box<dyn Error> {
    match detail {
        Some(reason) => format!(
            "Port {} on {} is already occupied by a foreign Postgres server ({reason}), not the workspace instance at {}; stop the foreign server or choose another port",
            config.port,
            config.host,
            config.paths.data_dir.display()
        )
        .into(),
        None => format!(
            "Port {} on {} is already in use by a foreign process, not the workspace Postgres instance at {}; stop the foreign process or choose another port",
            config.port,
            config.host,
            config.paths.data_dir.display()
        )
        .into(),
    }
}

/// Error returned when the workspace data directory has a live Postgres process
/// that is not reachable on the configured port.
fn running_port_mismatch_error(config: &PostgresConfig<'_>) -> Box<dyn Error> {
    format!(
        "Postgres at {} is running, but not accepting connections on {}:{}; pass --restart to restart it on port {} or use its current port",
        config.paths.data_dir.display(),
        config.host,
        config.port,
        config.port
    )
    .into()
}

/// Derive the deterministic Postgres `cluster_name` for a workspace config.
fn expected_cluster_name(config: &PostgresConfig<'_>) -> String {
    let mut name = String::from(MANAGED_CLUSTER_PREFIX);
    let suffix_source = if !config.dev_database.is_empty() {
        config.dev_database
    } else if let Some(first) = config.bootstrap_databases.first() {
        first
    } else {
        "local"
    };
    for ch in suffix_source.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            name.push(ch.to_ascii_lowercase());
        } else {
            name.push('_');
        }
    }
    name.truncate(MAX_CLUSTER_NAME_BYTES);
    name
}

/// Classify whether the target host and port are free, occupied by a compatible
/// workspace Postgres, or occupied by a foreign server or process.
fn inspect_port(config: &PostgresConfig<'_>) -> XtaskResult<PortState> {
    if port_ready(config)? {
        return match probe_running_postgres(config) {
            Some(running) if is_compatible_postgres(config, &running) => {
                Ok(PortState::CompatiblePostgres(running))
            }
            Some(running) => Ok(PortState::ForeignPostgres(describe_incompatibility(
                config, &running,
            ))),
            None => Ok(PortState::ForeignPostgres(
                "could not authenticate without a password or query server metadata".to_owned(),
            )),
        };
    }

    if tcp_port_accepting(config.host, config.port) {
        return Ok(PortState::ForeignProcess);
    }

    Ok(PortState::Free)
}

/// Return true when any resolved address for `(host, port)` accepts a TCP
/// connection.
fn tcp_port_accepting(host: &str, port: u16) -> bool {
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    addrs
        .into_iter()
        .any(|addr| TcpStream::connect_timeout(&addr, PORT_PROBE_TIMEOUT).is_ok())
}

/// Query read-only server metadata from a Postgres instance accepting
/// passwordless local connections.
fn probe_running_postgres(config: &PostgresConfig<'_>) -> Option<RunningPostgres> {
    let output = Command::new("psql")
        .env("PGCONNECT_TIMEOUT", PSQL_PROBE_TIMEOUT_SECS)
        .env_remove("PGPASSWORD")
        .args([
            "-w",
            "-X",
            "-h",
            config.host,
            "-p",
            &config.port.to_string(),
            "-d",
            config.maintenance_database,
            "-At",
            "-F",
            "|",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            PROBE_SQL,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    parse_probe_output(&String::from_utf8_lossy(&output.stdout))
}

/// Parse the `key|value` output emitted by [`PROBE_SQL`].
fn parse_probe_output(stdout: &str) -> Option<RunningPostgres> {
    let mut cluster_name = None;
    let mut data_dir = None;
    let mut can_create_db = None;
    let mut databases = Vec::new();

    for line in stdout.lines() {
        let Some((key, value)) = line.split_once('|') else {
            continue;
        };
        match key {
            "cluster_name" => cluster_name = Some(value.to_owned()),
            "data_directory" => data_dir = Some(PathBuf::from(value)),
            "can_create_db" => can_create_db = Some(value == "true"),
            "database" => databases.push(value.to_owned()),
            _ => {}
        }
    }

    Some(RunningPostgres {
        cluster_name: cluster_name?,
        data_dir: data_dir?,
        can_create_db: can_create_db?,
        databases,
    })
}

/// Return true when a running Postgres instance belongs to a compatible sibling
/// workspace for this configuration.
fn is_compatible_postgres(config: &PostgresConfig<'_>, running: &RunningPostgres) -> bool {
    if !running.can_create_db {
        return false;
    }

    if !running.cluster_name.is_empty() {
        return running.cluster_name == expected_cluster_name(config);
    }

    // Legacy compatibility for workspace instances started before
    // `cluster_name` tagging: require local matching data-dir name and all
    // bootstrap databases already present.
    !config.bootstrap_databases.is_empty()
        && running.data_dir.is_dir()
        && running.data_dir.file_name() == config.paths.data_dir.file_name()
        && config.bootstrap_databases.iter().all(|expected| {
            running
                .databases
                .iter()
                .any(|existing| existing == expected)
        })
}

/// Explain why a reachable Postgres server was rejected as incompatible.
fn describe_incompatibility(config: &PostgresConfig<'_>, running: &RunningPostgres) -> String {
    if !running.can_create_db {
        return "connected role lacks CREATEDB/SUPERUSER privileges".to_owned();
    }
    if !running.cluster_name.is_empty() {
        return format!(
            "cluster_name `{}` does not match expected `{}`",
            running.cluster_name,
            expected_cluster_name(config)
        );
    }
    format!(
        "untagged cluster at {} does not match expected workspace databases",
        running.data_dir.display()
    )
}

/// Create parent directories needed for data, socket, and log paths.
fn ensure_dirs(paths: &PostgresPaths) -> XtaskResult {
    if let Some(parent) = paths.data_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(&paths.socket_dir)?;
    if let Some(parent) = paths.log_file.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Print current Postgres status for the workspace configuration.
fn print_status(config: &PostgresConfig<'_>) -> XtaskResult {
    let data_dir = &config.paths.data_dir;
    let output = Command::new("pg_ctl")
        .args(["status", "-D", path_text(data_dir).as_str()])
        .output()?;

    if output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stdout));
        return Ok(());
    }

    match inspect_port(config)? {
        PortState::CompatiblePostgres(running) => println!(
            "postgres running via another workspace on port {} (data dir: {}; local data dir: {})",
            config.port,
            running.data_dir.display(),
            data_dir.display()
        ),
        PortState::ForeignPostgres(_) | PortState::ForeignProcess => println!(
            "postgres not running locally, but port {} is occupied by a foreign process (local data dir: {})",
            config.port,
            data_dir.display()
        ),
        PortState::Free => println!("postgres not running (data dir: {})", data_dir.display()),
    }
    Ok(())
}

/// Print the result of a stop request.
fn print_stop_result(data_dir: &Path, stopped: bool) {
    if stopped {
        println!("postgres stopped (data dir: {})", data_dir.display());
    } else if data_dir.exists() {
        println!("postgres not running (data dir: {})", data_dir.display());
    } else {
        println!(
            "postgres not initialized (data dir: {})",
            data_dir.display()
        );
    }
}

/// Initialize a Postgres data directory.
fn init_db(data_dir: &Path) -> XtaskResult {
    run_status(
        Command::new("initdb").args([
            "-D",
            path_text(data_dir).as_str(),
            "-A",
            "trust",
            "--encoding",
            "UTF8",
        ]),
        "initdb",
    )
}

/// Return true if Postgres is already running for the provided data directory.
fn postgres_running(data_dir: &Path) -> XtaskResult<bool> {
    let status = Command::new("pg_ctl")
        .args(["-D", path_text(data_dir).as_str(), "status"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(status.success())
}

/// Start a daemonized Postgres server with workspace-local sockets and logging.
fn start_postgres(config: &PostgresConfig<'_>) -> XtaskResult {
    let socket = path_text(&config.paths.socket_dir);
    let cluster_name = expected_cluster_name(config);
    let options = format!(
        "-p {} -k {socket} -c listen_addresses={} -c unix_socket_directories={socket} -c cluster_name={cluster_name}",
        config.port, config.host
    );
    run_status(
        Command::new("pg_ctl").args([
            "start",
            "-w",
            "-D",
            path_text(&config.paths.data_dir).as_str(),
            "-l",
            path_text(&config.paths.log_file).as_str(),
            "-o",
            &options,
        ]),
        "pg_ctl start",
    )
}

/// Poll until Postgres reports readiness.
fn wait_ready(config: &PostgresConfig<'_>) -> XtaskResult {
    for _ in 0..DEFAULT_READY_ATTEMPTS {
        if port_ready(config)? {
            return Ok(());
        }
        thread::sleep(DEFAULT_READY_BACKOFF);
    }
    Err("postgres did not become ready in time".into())
}

/// Return true when `pg_isready` succeeds on the configured port.
fn port_ready(config: &PostgresConfig<'_>) -> XtaskResult<bool> {
    let status = Command::new("pg_isready")
        .args([
            "-h",
            config.host,
            "-p",
            &config.port.to_string(),
            "-d",
            config.maintenance_database,
            "-t",
            PG_ISREADY_TIMEOUT_SECS,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(status.success())
}

/// Create and bootstrap any configured databases not already present on the
/// server.
fn bootstrap_missing_databases<Bootstrap>(
    config: &PostgresConfig<'_>,
    existing_databases: &[String],
    bootstrap: &Bootstrap,
) -> XtaskResult
where
    Bootstrap: Fn(u16, &str) -> XtaskResult,
{
    let port = config.port.to_string();
    for database in config.bootstrap_databases {
        if existing_databases
            .iter()
            .any(|existing| existing == database)
        {
            continue;
        }
        run_status(
            Command::new("createdb").args(["-h", config.host, "-p", &port, database]),
            "createdb",
        )?;
        bootstrap(config.port, database)?;
    }
    Ok(())
}

/// Stop the running Postgres process if it is still alive.
fn stop_postgres(data_dir: &Path) -> XtaskResult {
    run_status(
        Command::new("pg_ctl").args([
            "stop",
            "-w",
            "-m",
            "fast",
            "-D",
            path_text(data_dir).as_str(),
        ]),
        "pg_ctl stop",
    )
}

/// Stop Postgres if it is running.
fn stop_if_running_at_path(data_dir: &Path) -> XtaskResult<bool> {
    if data_dir.exists() && postgres_running(data_dir)? {
        stop_postgres(data_dir)?;
        return Ok(true);
    }
    Ok(false)
}

/// Convert a path to an owned string suitable for command arguments.
fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    //! Unit and ephemeral-port integration tests for local Postgres helpers.

    use std::{
        fs,
        net::TcpListener,
        path::{Path, PathBuf},
        process::Command,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use tempfile::TempDir;

    use super::{
        DbRequest, PostgresConfig, PostgresPaths, PostgresStatus, RunningPostgres, SeedMode,
        XtaskResult, ensure_db, expected_cluster_name, is_compatible_postgres, parse_probe_output,
        postgres_status, resolve_port_from_value, run_db, run_reset_db, stop_if_running,
    };

    /// Guard that ensures a temporary Postgres instance is stopped on drop.
    struct EphemeralPostgresGuard {
        /// Paths for the managed temporary Postgres instance.
        paths: PostgresPaths,
        /// Bound port for the temporary Postgres instance.
        port: u16,
    }

    impl Drop for EphemeralPostgresGuard {
        fn drop(&mut self) {
            let databases: [&str; 0] = [];
            let config = PostgresConfig::local(
                self.port,
                self.paths.clone(),
                &databases,
                "ephemeral-test",
                "",
            );
            if let Err(err) = stop_if_running(&config) {
                eprintln!("cleanup stop_if_running failed: {err}");
            }
        }
    }

    /// Allocate an ephemeral free localhost TCP port for isolated tests.
    fn free_ephemeral_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .expect("bind ephemeral localhost port")
            .local_addr()
            .expect("read ephemeral socket address")
            .port()
    }

    /// Read the live postmaster PID from `postmaster.pid`.
    fn read_postmaster_pid(data_dir: &Path) -> u32 {
        let pid_file =
            fs::read_to_string(data_dir.join("postmaster.pid")).expect("read postmaster.pid");
        pid_file
            .lines()
            .next()
            .expect("first line of postmaster.pid")
            .trim()
            .parse()
            .expect("parse postmaster PID")
    }

    #[test]
    fn builds_workspace_local_paths() {
        let root = Path::new("/tmp/project");
        let paths = PostgresPaths::from_root(root, "tmp/pgdata", "tmp/run", "tmp/logs/pg.log");
        assert_eq!(paths.data_dir, root.join("tmp/pgdata"));
        assert_eq!(paths.socket_dir, root.join("tmp/run"));
        assert_eq!(paths.log_file, root.join("tmp/logs/pg.log"));
    }

    #[test]
    fn local_config_uses_standard_readiness_settings() {
        let paths = PostgresPaths::from_root(Path::new("/tmp/project"), "data", "run", "log");
        let databases = ["app-test", "app-dev"];
        let config = PostgresConfig::local(55432, paths, &databases, "app-dev", "DROP TABLE x");
        assert_eq!(config.host, "localhost");
        assert_eq!(config.maintenance_database, "postgres");
        let never = |_, _: &str| -> XtaskResult { panic!("unexpected reset") };
        assert!(run_reset_db(&config, "unrelated", &never, &never).is_err());
        assert_eq!(config.bootstrap_databases, &databases);
    }

    #[test]
    fn seed_mode_matches_freshness() {
        assert!(SeedMode::Always.should_seed(false));
        assert!(SeedMode::FreshOnly.should_seed(true));
        assert!(!SeedMode::FreshOnly.should_seed(false));
    }

    #[test]
    fn status_labels_cover_shared_and_conflict() {
        assert_eq!(
            PostgresStatus {
                port: 1,
                running: false,
                healthy: true,
                shared: false,
                conflict: true,
            }
            .label(),
            "conflict"
        );
        assert_eq!(
            PostgresStatus {
                port: 1,
                running: false,
                healthy: true,
                shared: true,
                conflict: false,
            }
            .label(),
            "shared"
        );
        assert_eq!(
            PostgresStatus {
                port: 1,
                running: true,
                healthy: true,
                shared: false,
                conflict: false,
            }
            .label(),
            "running"
        );
    }

    #[test]
    fn resolve_port_honors_explicit_env_and_default_precedence() {
        assert_eq!(
            resolve_port_from_value(Some(55499), Some("55498"), "ANKH_TEST_PG_PORT", 55435)
                .expect("explicit wins"),
            55499
        );
        assert_eq!(
            resolve_port_from_value(None, Some(" 55498 "), "ANKH_TEST_PG_PORT", 55435)
                .expect("env overrides default"),
            55498
        );
        assert_eq!(
            resolve_port_from_value(None, Some(""), "ANKH_TEST_PG_PORT", 55435)
                .expect("blank env falls back"),
            55435
        );
        assert_eq!(
            resolve_port_from_value(None, None, "ANKH_TEST_PG_PORT", 55435)
                .expect("missing env falls back"),
            55435
        );
        assert!(resolve_port_from_value(Some(0), None, "ANKH_TEST_PG_PORT", 55435).is_err());
        assert!(resolve_port_from_value(None, Some("0"), "ANKH_TEST_PG_PORT", 55435).is_err());
        assert!(
            resolve_port_from_value(None, Some("not-a-port"), "ANKH_TEST_PG_PORT", 55435).is_err()
        );
    }

    #[test]
    fn parses_probe_output_and_checks_compatibility() {
        let parsed = parse_probe_output(
            "cluster_name|ankh-xtask-ankh-test\n\
             data_directory|/tmp/wt-a/tmp/pgdata\n\
             can_create_db|true\n\
             database|postgres\n\
             database|ankh-test\n",
        )
        .expect("parse valid probe output");
        assert_eq!(parsed.cluster_name, "ankh-xtask-ankh-test");
        assert_eq!(parsed.data_dir, PathBuf::from("/tmp/wt-a/tmp/pgdata"));
        assert!(parsed.can_create_db);
        assert_eq!(parsed.databases, vec!["postgres", "ankh-test"]);

        let databases = ["ankh-test"];
        let paths =
            PostgresPaths::from_root(Path::new("/tmp/wt-b"), "tmp/pgdata", "tmp/run", "log");
        let config = PostgresConfig::local(55435, paths, &databases, "ankh-test", "");
        assert_eq!(expected_cluster_name(&config), "ankh-xtask-ankh-test");
        assert!(is_compatible_postgres(&config, &parsed));

        let other_product = RunningPostgres {
            cluster_name: "ankh-xtask-restless-db".to_owned(),
            ..parsed.clone()
        };
        assert!(!is_compatible_postgres(&config, &other_product));

        let no_createdb = RunningPostgres {
            can_create_db: false,
            ..parsed
        };
        assert!(!is_compatible_postgres(&config, &no_createdb));
    }

    #[test]
    fn idempotent_start_sibling_reuse_restart_and_stop_on_ephemeral_port() {
        let port = free_ephemeral_port();
        let wt_a = TempDir::new().expect("create worktree A temp dir");
        let wt_b = TempDir::new().expect("create worktree B temp dir");
        let databases = ["ankh-ephemeral-test"];

        let paths_a = PostgresPaths::from_root(
            wt_a.path(),
            "tmp/pgdata",
            "tmp/run",
            "tmp/logs/postgres.log",
        );
        let paths_b = PostgresPaths::from_root(
            wt_b.path(),
            "tmp/pgdata",
            "tmp/run",
            "tmp/logs/postgres.log",
        );
        let _guard = EphemeralPostgresGuard {
            paths: paths_a.clone(),
            port,
        };

        let config_a =
            PostgresConfig::local(port, paths_a.clone(), &databases, "ankh-ephemeral-test", "");
        let config_b =
            PostgresConfig::local(port, paths_b.clone(), &databases, "ankh-ephemeral-test", "");

        let bootstrap_calls = AtomicUsize::new(0);
        let seed_calls = AtomicUsize::new(0);
        let bootstrap = |_port: u16, _db: &str| {
            bootstrap_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let seed = |_port: u16, _db: &str| {
            seed_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };

        // Initial start initializes, bootstraps, and seeds.
        ensure_db(&config_a, &bootstrap, &seed).expect("initial ensure_db");
        let initial_pid = read_postmaster_pid(&paths_a.data_dir);
        assert_eq!(bootstrap_calls.load(Ordering::SeqCst), 1);
        assert_eq!(seed_calls.load(Ordering::SeqCst), 1);

        // Second start on same worktree is idempotent: preserves PID and skips
        // reseed.
        run_db(
            &config_a,
            &DbRequest::default(),
            SeedMode::FreshOnly,
            &bootstrap,
            &seed,
        )
        .expect("idempotent run_db");
        assert_eq!(read_postmaster_pid(&paths_a.data_dir), initial_pid);
        assert_eq!(bootstrap_calls.load(Ordering::SeqCst), 1);
        assert_eq!(seed_calls.load(Ordering::SeqCst), 1);

        // Second worktree pointing at the same port cleanly reuses worktree A's
        // Postgres.
        let status_b = postgres_status(&config_b).expect("status from worktree B");
        assert_eq!(status_b.label(), "shared");
        assert!(status_b.shared);
        assert!(!status_b.conflict);
        assert!(!status_b.running);

        ensure_db(&config_b, &bootstrap, &seed).expect("worktree B reuses sibling Postgres");
        assert_eq!(read_postmaster_pid(&paths_a.data_dir), initial_pid);
        assert!(!paths_b.data_dir.exists());
        assert_eq!(bootstrap_calls.load(Ordering::SeqCst), 1);
        assert_eq!(seed_calls.load(Ordering::SeqCst), 1);

        // Stopping from worktree B must NOT stop worktree A's Postgres.
        assert!(!stop_if_running(&config_b).expect("stop from worktree B"));
        assert_eq!(read_postmaster_pid(&paths_a.data_dir), initial_pid);

        // Destructive recreate/restart from worktree B must fail safely.
        assert!(
            run_db(
                &config_b,
                &DbRequest {
                    recreate: true,
                    ..DbRequest::default()
                },
                SeedMode::FreshOnly,
                &bootstrap,
                &seed,
            )
            .is_err()
        );
        assert!(
            run_db(
                &config_b,
                &DbRequest {
                    restart: true,
                    ..DbRequest::default()
                },
                SeedMode::FreshOnly,
                &bootstrap,
                &seed,
            )
            .is_err()
        );
        assert_eq!(read_postmaster_pid(&paths_a.data_dir), initial_pid);

        // Different product config targeting the same port is rejected as
        // foreign.
        let other_dbs = ["other-product-db"];
        let other_wt = TempDir::new().expect("create other product temp dir");
        let other_config = PostgresConfig::local(
            port,
            PostgresPaths::from_root(
                other_wt.path(),
                "tmp/pgdata",
                "tmp/run",
                "tmp/logs/postgres.log",
            ),
            &other_dbs,
            "other-product-db",
            "",
        );
        let other_status = postgres_status(&other_config).expect("status for foreign product");
        assert_eq!(other_status.label(), "conflict");
        assert!(other_status.conflict);
        let foreign_err = ensure_db(&other_config, &bootstrap, &seed)
            .expect_err("foreign product must be rejected");
        assert!(
            foreign_err.to_string().contains("foreign Postgres"),
            "unexpected error: {foreign_err}"
        );

        // Explicit --restart on owning worktree A restarts Postgres (new PID).
        run_db(
            &config_a,
            &DbRequest {
                restart: true,
                ..DbRequest::default()
            },
            SeedMode::FreshOnly,
            &bootstrap,
            &seed,
        )
        .expect("explicit restart on owning worktree");
        let restarted_pid = read_postmaster_pid(&paths_a.data_dir);
        assert_ne!(restarted_pid, initial_pid);

        // Stop on owning worktree A stops it cleanly.
        assert!(stop_if_running(&config_a).expect("stop owning worktree"));
    }

    #[test]
    fn dummy_tcp_listener_fails_with_foreign_port_error() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind dummy foreign listener");
        let port = listener
            .local_addr()
            .expect("read dummy listener addr")
            .port();
        let wt = TempDir::new().expect("create temp dir");
        let databases = ["ankh-foreign-test"];
        let paths =
            PostgresPaths::from_root(wt.path(), "tmp/pgdata", "tmp/run", "tmp/logs/postgres.log");
        let config =
            PostgresConfig::local(port, paths.clone(), &databases, "ankh-foreign-test", "");

        let status = postgres_status(&config).expect("status against dummy TCP listener");
        assert_eq!(status.label(), "conflict");
        assert!(status.conflict);
        assert!(!status.shared);

        let err = ensure_db(&config, &|_port, _db| Ok(()), &|_port, _db| Ok(()))
            .expect_err("dummy TCP listener must trigger foreign port error");
        let message = err.to_string();
        assert!(
            message.contains("foreign process"),
            "expected foreign process error, got: {message}"
        );
        assert!(
            !paths.data_dir.exists(),
            "failed start must not leave an initialized data_dir behind"
        );
        drop(listener);
    }

    #[test]
    fn legacy_untagged_postgres_with_matching_database_is_reused() {
        let port = free_ephemeral_port();
        let wt_a = TempDir::new().expect("create legacy worktree A");
        let wt_b = TempDir::new().expect("create worktree B");
        let databases = ["ankh-legacy-test"];

        let paths_a = PostgresPaths::from_root(
            wt_a.path(),
            "tmp/pgdata",
            "tmp/run",
            "tmp/logs/postgres.log",
        );
        let paths_b = PostgresPaths::from_root(
            wt_b.path(),
            "tmp/pgdata",
            "tmp/run",
            "tmp/logs/postgres.log",
        );
        let _guard = EphemeralPostgresGuard {
            paths: paths_a.clone(),
            port,
        };

        // Start a legacy Postgres WITHOUT cluster_name, mirroring pre-upgrade
        // clusters.
        fs::create_dir_all(paths_a.data_dir.parent().expect("parent")).expect("mkdir parent");
        fs::create_dir_all(&paths_a.socket_dir).expect("mkdir socket");
        fs::create_dir_all(paths_a.log_file.parent().expect("log parent")).expect("mkdir log");
        assert!(
            Command::new("initdb")
                .args([
                    "-D",
                    paths_a.data_dir.to_str().expect("utf8"),
                    "-A",
                    "trust",
                    "--encoding",
                    "UTF8",
                ])
                .status()
                .expect("run initdb")
                .success()
        );
        let socket = paths_a.socket_dir.to_str().expect("utf8");
        let opts = format!(
            "-p {port} -k {socket} -c listen_addresses=localhost -c unix_socket_directories={socket}"
        );
        assert!(
            Command::new("pg_ctl")
                .args([
                    "start",
                    "-w",
                    "-D",
                    paths_a.data_dir.to_str().expect("utf8"),
                    "-l",
                    paths_a.log_file.to_str().expect("utf8"),
                    "-o",
                    &opts,
                ])
                .status()
                .expect("start legacy postgres")
                .success()
        );

        let config_b = PostgresConfig::local(port, paths_b, &databases, "ankh-legacy-test", "");

        // Before the expected database exists, an untagged cluster is rejected
        // as foreign.
        assert!(
            ensure_db(&config_b, &|_p, _d| Ok(()), &|_p, _d| Ok(())).is_err(),
            "untagged cluster missing expected database must be rejected"
        );

        // Once the expected database exists, worktree B safely reuses it.
        assert!(
            Command::new("createdb")
                .args([
                    "-h",
                    "localhost",
                    "-p",
                    &port.to_string(),
                    "ankh-legacy-test"
                ])
                .status()
                .expect("run createdb")
                .success()
        );
        ensure_db(&config_b, &|_p, _d| Ok(()), &|_p, _d| Ok(()))
            .expect("legacy cluster with matching database should be reused");
    }
}
