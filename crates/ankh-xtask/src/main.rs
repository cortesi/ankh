#![warn(missing_docs)]

//! Developer task runner for the Ankh workspace.

mod cargo_env;
mod siblings;

use std::{error::Error, path::PathBuf, process};

use ankh_xtask::{
    command::{exec_cargo, workspace_root_from_manifest},
    frontend::{ensure_pnpm_dependencies, run_pnpm, run_pnpm_script_with_install},
    postgres::{self, DbRequest, PostgresConfig, PostgresPaths, SeedMode},
};
use clap::{Args, Parser, Subcommand};

/// Default port for the local Ankh Postgres instance (mirrors
/// `ankh_db::test_support::DEFAULT_POSTGRES_PORT`).
const DEFAULT_POSTGRES_PORT: u16 = 55_435;
/// Environment variable overriding [`DEFAULT_POSTGRES_PORT`] (mirrors
/// `ankh_db::test_support::POSTGRES_PORT_ENV_VAR`).
const POSTGRES_PORT_ENV_VAR: &str = "ANKH_TEST_PG_PORT";
/// Local Ankh test database name.
const TEST_DATABASE_NAME: &str = "ankh-test";
/// Relative path to local Postgres data.
const POSTGRES_DATA_RELATIVE_PATH: &str = "tmp/pgdata";
/// Relative path to local Postgres sockets.
const POSTGRES_SOCKET_RELATIVE_PATH: &str = "tmp/run";
/// Relative path to local Postgres logs.
const POSTGRES_LOG_RELATIVE_PATH: &str = "tmp/logs/postgres.log";

/// CLI entrypoint powered by `clap` derive parsing.
#[derive(Parser)]
#[command(
    name = "ankh-xtask",
    about = "Developer task runner for the Ankh workspace",
    disable_help_subcommand = true,
    arg_required_else_help = true
)]
struct Cli {
    /// Selected automation task.
    #[command(subcommand)]
    command: TaskCommand,
}

/// Supported automation tasks.
#[derive(Subcommand)]
enum TaskCommand {
    /// Manage the local Ankh Postgres instance used by DB integration tests.
    #[command(name = "db", subcommand)]
    Db(DbCommand),
    /// Run frontend tests.
    #[command(name = "frontend-test")]
    FrontendTest,
    /// Check that generated TypeScript declarations are current.
    #[command(name = "generated-types")]
    GeneratedTypes,
    /// Run frontend lint and format checks.
    #[command(name = "frontend-lint")]
    FrontendLint,
    /// Run the gates of the leaves and the modules against this Ankh working
    /// tree.
    #[command(name = "check-siblings")]
    CheckSiblings {
        /// Require all consumers, matching dependencies and the Verber CEF
        /// installation.
        #[arg(long)]
        strict: bool,
    },
    /// Run the local demo server (the full Ankh stack) against the dev
    /// Postgres.
    #[command(name = "demo")]
    Demo(DemoArgs),
}

/// Options for the local demo server.
#[derive(Args, Default)]
struct DemoArgs {
    /// HTTP port for the demo server.
    #[arg(long, default_value_t = 8080)]
    port: u16,
    /// Seed deterministic demo identities before serving.
    #[arg(long)]
    seed: bool,
    /// Drop and recreate the database before serving.
    #[arg(long)]
    reset: bool,
    /// Skip building the demo frontend (serve a previously built bundle, or run
    /// Vite separately).
    #[arg(long)]
    no_frontend: bool,
}

/// Local Postgres lifecycle commands.
#[derive(Subcommand)]
enum DbCommand {
    /// Start the local Postgres instance (idempotent; reuses a healthy running
    /// instance).
    #[command(name = "start")]
    Start(DbStartArgs),
    /// Stop this workspace's local Postgres instance.
    #[command(name = "stop")]
    Stop,
    /// Report whether the local Postgres instance is running.
    #[command(name = "status")]
    Status(DbStatusArgs),
}

/// Options for starting the local Postgres instance.
#[derive(Args, Default)]
struct DbStartArgs {
    /// Port to expose Postgres on (defaults to `ANKH_TEST_PG_PORT` or 55435).
    #[arg(long)]
    port: Option<u16>,
    /// Drop and recreate the data directory before starting Postgres.
    #[arg(long, conflicts_with = "restart")]
    recreate: bool,
    /// Restart this workspace's Postgres instance if it is already running.
    #[arg(long, conflicts_with = "recreate")]
    restart: bool,
}

/// Options for reporting local Postgres status.
#[derive(Args, Default)]
struct DbStatusArgs {
    /// Port to inspect (defaults to `ANKH_TEST_PG_PORT` or 55435).
    #[arg(long)]
    port: Option<u16>,
}

/// Program entrypoint.
fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        process::exit(1);
    }
}

/// Parse CLI arguments and dispatch the selected task.
fn run() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    match cli.command {
        TaskCommand::Db(command) => run_db(&command),
        TaskCommand::FrontendTest => run_pnpm_script_with_install(&frontend_root(), "test"),
        TaskCommand::GeneratedTypes => check_generated_typescript(),
        TaskCommand::FrontendLint => run_frontend_lint(),
        TaskCommand::CheckSiblings { strict } => siblings::run(&workspace_root(), strict),
        TaskCommand::Demo(args) => run_demo(&args),
    }
}

/// Ensure Postgres is ready (recreating it on `--reset`), then launch the demo
/// server.
fn run_demo(args: &DemoArgs) -> Result<(), Box<dyn Error>> {
    let db_port = resolve_postgres_port(None)?;
    if args.reset {
        let request = DbRequest {
            recreate: true,
            ..DbRequest::default()
        };
        postgres::run_db(
            &postgres_config(db_port),
            &request,
            SeedMode::FreshOnly,
            &bootstrap_database,
            &seed_database,
        )?;
    } else {
        ensure_test_postgres(db_port)?;
    }

    if !args.no_frontend {
        build_demo_frontend()?;
    }

    let mut demo_args = vec![
        "--port".to_owned(),
        args.port.to_string(),
        "--db-port".to_owned(),
        db_port.to_string(),
    ];
    if args.seed {
        demo_args.push("--seed".to_owned());
    }
    exec_cargo(
        &workspace_root(),
        &["run", "-p", "ankh-demo", "--"],
        &demo_args,
    )
}

/// Build the `@ankh/demo-web` SPA into the `ankh-demo` crate's `dist/` so the
/// server can serve it.
fn build_demo_frontend() -> Result<(), Box<dyn Error>> {
    let frontend = frontend_root();
    ensure_pnpm_dependencies(&frontend)?;
    run_pnpm(&frontend, &["--filter", "@ankh/demo-web", "run", "build"])
}

/// Ensure the workspace Postgres used by DB integration tests is running.
fn ensure_test_postgres(port: u16) -> Result<(), Box<dyn Error>> {
    postgres::ensure_db(&postgres_config(port), &bootstrap_database, &seed_database)
}

/// Resolve the Ankh Postgres port from `--port`, `ANKH_TEST_PG_PORT`, or the
/// default.
fn resolve_postgres_port(explicit: Option<u16>) -> Result<u16, Box<dyn Error>> {
    postgres::resolve_port(explicit, POSTGRES_PORT_ENV_VAR, DEFAULT_POSTGRES_PORT)
}

/// Run frontend lint and format checks.
fn run_frontend_lint() -> Result<(), Box<dyn Error>> {
    let frontend = frontend_root();
    ensure_pnpm_dependencies(&frontend)?;
    run_pnpm(&frontend, &["run", "lint"])?;
    run_pnpm(&frontend, &["run", "format"])
}

/// Check that generated TypeScript declarations are fresh.
fn check_generated_typescript() -> Result<(), Box<dyn Error>> {
    exec_cargo(
        &workspace_root(),
        &[
            "test",
            "-p",
            "ankh-types",
            "ts::tests::generated_typescript_declarations_are_current",
            "--",
            "--exact",
        ],
        &[],
    )
}

/// Manage the local Postgres instance for Ankh DB tests.
fn run_db(command: &DbCommand) -> Result<(), Box<dyn Error>> {
    let (port, request) = match command {
        DbCommand::Start(args) => (
            resolve_postgres_port(args.port)?,
            DbRequest {
                recreate: args.recreate,
                restart: args.restart,
                ..DbRequest::default()
            },
        ),
        DbCommand::Stop => (
            DEFAULT_POSTGRES_PORT,
            DbRequest {
                stop: true,
                ..DbRequest::default()
            },
        ),
        DbCommand::Status(args) => (
            resolve_postgres_port(args.port)?,
            DbRequest {
                status: true,
                ..DbRequest::default()
            },
        ),
    };
    postgres::run_db(
        &postgres_config(port),
        &request,
        SeedMode::FreshOnly,
        &bootstrap_database,
        &seed_database,
    )
}

/// Use the same migration transaction as both products.
fn bootstrap_database(port: u16, database: &str) -> Result<(), Box<dyn Error>> {
    exec_cargo(
        &workspace_root(),
        &[
            "run",
            "--quiet",
            "-p",
            "ankh-db",
            "--bin",
            "ankh-bootstrap",
            "--",
        ],
        &[port.to_string(), database.to_owned()],
    )
}

/// Seed hook for Ankh's local test database.
fn seed_database(_port: u16, database: &str) -> Result<(), Box<dyn Error>> {
    println!("Seeded {database} with Ankh schema metadata.");
    Ok(())
}

/// Build Postgres lifecycle configuration.
fn postgres_config(port: u16) -> PostgresConfig<'static> {
    static DATABASES: [&str; 1] = [TEST_DATABASE_NAME];
    PostgresConfig::local(
        port,
        PostgresPaths::from_root(
            &workspace_root(),
            POSTGRES_DATA_RELATIVE_PATH,
            POSTGRES_SOCKET_RELATIVE_PATH,
            POSTGRES_LOG_RELATIVE_PATH,
        ),
        &DATABASES,
        TEST_DATABASE_NAME,
        postgres::RESET_DEV_SCHEMA,
    )
}

/// Resolve the Ankh workspace root.
fn workspace_root() -> PathBuf {
    workspace_root_from_manifest(env!("CARGO_MANIFEST_DIR"))
}

/// Resolve the frontend workspace root.
fn frontend_root() -> PathBuf {
    workspace_root().join("frontend")
}

#[cfg(test)]
mod tests {
    //! Drift guards and CLI tests keeping leaf xtask constants aligned with
    //! `ankh-db`.

    use std::fs;

    use clap::Parser;

    use super::{
        Cli, DEFAULT_POSTGRES_PORT, DbCommand, POSTGRES_PORT_ENV_VAR, TaskCommand, workspace_root,
    };

    #[test]
    fn default_postgres_port_matches_ankh_db() {
        let test_support_rs =
            fs::read_to_string(workspace_root().join("crates/ankh-db/src/test_support.rs"))
                .expect("read ankh-db test_support.rs");
        let port_line = test_support_rs
            .lines()
            .find(|line| line.contains("pub const DEFAULT_POSTGRES_PORT: u16 ="))
            .expect("find DEFAULT_POSTGRES_PORT in ankh-db/src/test_support.rs");
        let raw_value = port_line
            .split('=')
            .nth(1)
            .expect("port initializer")
            .trim()
            .trim_end_matches(';')
            .replace('_', "");
        let parsed: u16 = raw_value.parse().expect("parse DEFAULT_POSTGRES_PORT");
        assert_eq!(parsed, DEFAULT_POSTGRES_PORT);
    }

    #[test]
    fn postgres_port_env_var_matches_ankh_db() {
        let test_support_rs =
            fs::read_to_string(workspace_root().join("crates/ankh-db/src/test_support.rs"))
                .expect("read ankh-db test_support.rs");
        let expected =
            format!("pub const POSTGRES_PORT_ENV_VAR: &str = \"{POSTGRES_PORT_ENV_VAR}\";");
        assert!(
            test_support_rs.contains(&expected),
            "ankh-xtask POSTGRES_PORT_ENV_VAR ({POSTGRES_PORT_ENV_VAR}) drifted from ankh-db/src/test_support.rs"
        );
    }

    #[test]
    fn db_start_cli_accepts_restart_and_rejects_recreate_with_restart() {
        let cli = Cli::try_parse_from(["ankh-xtask", "db", "start", "--restart"])
            .expect("parse --restart");
        match cli.command {
            TaskCommand::Db(DbCommand::Start(args)) => {
                assert!(args.restart);
                assert!(!args.recreate);
                assert_eq!(args.port, None);
            }
            _ => panic!("expected DbCommand::Start"),
        }

        assert!(
            Cli::try_parse_from(["ankh-xtask", "db", "start", "--recreate", "--restart"]).is_err()
        );
    }

    #[test]
    fn db_status_cli_accepts_optional_port() {
        let default_cli =
            Cli::try_parse_from(["ankh-xtask", "db", "status"]).expect("parse default db status");
        match default_cli.command {
            TaskCommand::Db(DbCommand::Status(args)) => assert_eq!(args.port, None),
            _ => panic!("expected DbCommand::Status"),
        }

        let port_cli = Cli::try_parse_from(["ankh-xtask", "db", "status", "--port", "55499"])
            .expect("parse db status --port");
        match port_cli.command {
            TaskCommand::Db(DbCommand::Status(args)) => assert_eq!(args.port, Some(55_499)),
            _ => panic!("expected DbCommand::Status"),
        }
    }
}
