//! Test database helpers for Ankh integration tests.

use std::{
    env,
    fmt::Display,
    future::Future,
    process, result,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use tokio_postgres::{Client, Config, NoTls, error::SqlState};

use crate::{
    AnkhDb, AnkhDbConfig, AnkhDbPool, Error, Migration, PasswordHashing, Result, TokenKind,
    TopicSeed, check_runtime, pool::create_raw_pg_pool_from_config_with_max_size, schema_sql,
};

/// Default local Postgres port reserved for Ankh tests.
pub const DEFAULT_POSTGRES_PORT: u16 = 55_435;

/// Environment variable overriding [`DEFAULT_POSTGRES_PORT`] for local Ankh
/// test runs.
pub const POSTGRES_PORT_ENV_VAR: &str = "ANKH_TEST_PG_PORT";

/// Default local database used for administrative test-database creation.
pub const DEFAULT_ADMIN_DATABASE: &str = "postgres";

/// Default prefix for generated Ankh test database names.
const DEFAULT_DATABASE_PREFIX: &str = "ankh_test";

/// Monotonic suffix for generated database names.
static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(1);

/// Resolve the default local Postgres port for Ankh tests, honoring
/// [`POSTGRES_PORT_ENV_VAR`] when set to a valid non-zero TCP port.
#[must_use]
pub fn default_postgres_port() -> u16 {
    parse_port_override(env::var(POSTGRES_PORT_ENV_VAR).ok().as_deref())
}

/// Parse an optional port override string, falling back to
/// [`DEFAULT_POSTGRES_PORT`] when absent, empty, or invalid.
fn parse_port_override(raw: Option<&str>) -> u16 {
    let Some(trimmed) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return DEFAULT_POSTGRES_PORT;
    };
    match trimmed.parse::<u16>() {
        Ok(port) if port != 0 => port,
        _ => {
            eprintln!(
                "warning: ignoring invalid {POSTGRES_PORT_ENV_VAR} value `{trimmed}`; \
                 falling back to {DEFAULT_POSTGRES_PORT}"
            );
            DEFAULT_POSTGRES_PORT
        }
    }
}

/// Configuration for creating fresh Ankh test databases.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreshDbConfig {
    /// Postgres host.
    pub host: String,
    /// Postgres port.
    pub port: u16,
    /// Optional Postgres user. When absent, libpq's default user is used.
    pub user: Option<String>,
    /// Administrative database used to create and drop per-test databases.
    pub admin_database: String,
    /// Prefix for generated test database names.
    pub database_prefix: String,
}

impl Default for FreshDbConfig {
    fn default() -> Self {
        Self {
            host: "localhost".to_owned(),
            port: default_postgres_port(),
            user: None,
            admin_database: DEFAULT_ADMIN_DATABASE.to_owned(),
            database_prefix: DEFAULT_DATABASE_PREFIX.to_owned(),
        }
    }
}

impl FreshDbConfig {
    /// Build the Postgres configuration for the administrative database.
    fn admin_config(&self) -> Config {
        self.database_config(self.admin_database.as_str())
    }

    /// Build the Postgres configuration for a named database.
    fn database_config(&self, database: &str) -> Config {
        let mut config = Config::new();
        config.host(self.host.as_str());
        config.port(self.port);
        config.dbname(database);
        if let Some(user) = &self.user {
            config.user(user);
        }
        config
    }
}

/// Fresh Ankh test database passed to a test callback.
#[derive(Clone)]
pub struct FreshDb {
    /// Generated database name.
    database_name: String,
    /// Pool connected to the generated database.
    pool: AnkhDbPool,
}

impl FreshDb {
    /// Return the generated database name.
    #[must_use]
    pub fn database_name(&self) -> &str {
        self.database_name.as_str()
    }

    /// Return the pool connected to the generated database.
    #[must_use]
    pub fn pool(&self) -> &AnkhDbPool {
        &self.pool
    }

    /// Fetch a pooled Ankh database connection.
    pub async fn get(&self) -> Result<AnkhDb> {
        self.pool.get().await
    }
}

/// Create a unique fresh database, seed it, run the callback, and drop it.
pub async fn with_fresh_db<T, Seed, SeedFuture, Run, RunFuture>(seed: Seed, run: Run) -> Result<T>
where
    Seed: FnOnce(AnkhDbPool) -> SeedFuture,
    SeedFuture: Future<Output = Result<()>>,
    Run: FnOnce(FreshDb) -> RunFuture,
    RunFuture: Future<Output = Result<T>>,
{
    with_fresh_db_with_config(FreshDbConfig::default(), seed, run).await
}

/// Create a configured fresh database, seed it, run the callback, and drop it.
pub async fn with_fresh_db_with_config<T, Seed, SeedFuture, Run, RunFuture>(
    config: FreshDbConfig,
    seed: Seed,
    run: Run,
) -> Result<T>
where
    Seed: FnOnce(AnkhDbPool) -> SeedFuture,
    SeedFuture: Future<Output = Result<()>>,
    Run: FnOnce(FreshDb) -> RunFuture,
    RunFuture: Future<Output = Result<T>>,
{
    with_empty_db(
        config,
        |pool| async move { setup_database(&pool, seed).await },
        run,
    )
    .await
}

/// Start with no installed components so a product can supply its complete
/// migration.
pub async fn with_empty_db<T, Seed, SeedFuture, Run, RunFuture>(
    config: FreshDbConfig,
    seed: Seed,
    run: Run,
) -> Result<T>
where
    Seed: FnOnce(AnkhDbPool) -> SeedFuture,
    SeedFuture: Future<Output = Result<()>>,
    Run: FnOnce(FreshDb) -> RunFuture,
    RunFuture: Future<Output = Result<T>>,
{
    let database_name = next_database_name(config.database_prefix.as_str());
    create_database(&config, database_name.as_str()).await?;

    let raw_pool = create_raw_pg_pool_from_config_with_max_size(
        config.database_config(database_name.as_str()),
        1,
    )?;
    // Fresh test databases hash with minimal Argon2 cost; production cost makes
    // credential-heavy tests slow in unoptimized builds.
    let pool = AnkhDbPool::from_raw_pool_with_config(
        raw_pool,
        AnkhDbConfig {
            password_hashing: PasswordHashing::testing(),
            ..AnkhDbConfig::default()
        },
    );
    let setup_result = seed(pool.clone()).await;
    if setup_result.is_err() {
        drop_database(&config, database_name.as_str()).await?;
        setup_result?;
    }

    let fresh = FreshDb {
        database_name: database_name.clone(),
        pool,
    };
    let run_result = run(fresh).await;
    let drop_result = drop_database(&config, database_name.as_str()).await;

    match (run_result, drop_result) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(err), _) => Err(err),
        (Ok(_), Err(err)) => Err(err),
    }
}

/// Apply Ankh schema, initialize it, then run the seed callback.
async fn setup_database<Seed, SeedFuture>(pool: &AnkhDbPool, seed: Seed) -> Result<()>
where
    Seed: FnOnce(AnkhDbPool) -> SeedFuture,
    SeedFuture: Future<Output = Result<()>>,
{
    let mut db = pool.get().await?;
    db.bootstrap().await?;
    drop(db);
    seed(pool.clone()).await
}

/// Generate a safe unique database name.
fn next_database_name(prefix: &str) -> String {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    format!("{}_{}_{}", sanitize_identifier(prefix), process::id(), id)
}

/// Restrict generated identifiers to characters that do not require escaping
/// internally.
fn sanitize_identifier(input: &str) -> String {
    let sanitized: String = input
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                ch.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        DEFAULT_DATABASE_PREFIX.to_owned()
    } else {
        sanitized
    }
}

/// Quote a Postgres identifier.
fn quote_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

/// Connect to the configured administrative database.
async fn admin_client(config: &FreshDbConfig) -> Result<Client> {
    let (client, connection) = config.admin_config().connect(NoTls).await?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            eprintln!("Postgres connection task ended with error: {error}");
        }
    });
    Ok(client)
}

/// Create a database for one test invocation.
async fn create_database(config: &FreshDbConfig, database_name: &str) -> Result<()> {
    let client = admin_client(config).await?;
    client
        .batch_execute(format!("CREATE DATABASE {}", quote_identifier(database_name)).as_str())
        .await?;
    Ok(())
}

/// Drop a database after one test invocation.
async fn drop_database(config: &FreshDbConfig, database_name: &str) -> Result<()> {
    let client = admin_client(config).await?;
    client
        .execute(
            "SELECT pg_terminate_backend(pid)
               FROM pg_stat_activity
              WHERE datname = $1
                AND pid <> pg_backend_pid()",
            &[&database_name],
        )
        .await?;
    client
        .batch_execute(
            format!(
                "DROP DATABASE IF EXISTS {}",
                quote_identifier(database_name)
            )
            .as_str(),
        )
        .await?;
    Ok(())
}

/// Return whether a database exists.
#[cfg(test)]
async fn database_exists(config: &FreshDbConfig, database_name: &str) -> Result<bool> {
    let client = admin_client(config).await?;
    let row = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)",
            &[&database_name],
        )
        .await?;
    Ok(row.get(0))
}

/// Run the production migrator on fresh and populated Ankh 2, 3 and 4
/// installations with each waitlist setting. Supply the frozen Pinpoint and
/// product schemas and a seed that populates both legacy version tables.
pub async fn rehearse_upgrade<E: Display>(
    port: u16,
    pinpoint_schema: &str,
    product_schema: &str,
    seed: &str,
    topics: &[TopicSeed],
    migrate: impl AsyncFn(&mut Client, &str) -> result::Result<(), E>,
) -> Result<()> {
    let config = FreshDbConfig {
        port,
        ..FreshDbConfig::default()
    };
    let admin = admin_client(&config).await?;
    let role = next_database_name("upgrade_role");
    admin.batch_execute(&format!("CREATE ROLE {role}")).await?;
    let cleanup = format!("DROP ROLE {role}");
    let result = with_fresh_db_with_config(
        config,
        |_| async { Ok(()) },
        |fresh| async move {
            let mut db = install_product(fresh, port, &role, &migrate).await?;
            run_upgrade(
                &mut db,
                &role,
                pinpoint_schema,
                product_schema,
                seed,
                topics,
                migrate,
            )
            .await
        },
    )
    .await;
    admin.batch_execute(&cleanup).await?;
    result
}

/// Two independent migration connections must serialize the initial install.
async fn install_product<E: Display>(
    fresh: FreshDb,
    port: u16,
    role: &str,
    migrate: impl AsyncFn(&mut Client, &str) -> result::Result<(), E>,
) -> Result<AnkhDb> {
    let mut db = fresh.get().await?;
    let client = db.client_mut();
    client
        .batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
        .await?;
    require(
        migrate(client, "missing_upgrade_role").await.is_err(),
        "accepted missing role",
    )?;
    require(
        client
            .query_one(
                "SELECT NOT EXISTS (SELECT FROM pg_tables WHERE schemaname='public')",
                &[],
            )
            .await?
            .get(0),
        "partial installation",
    )?;
    let mut peer = admin_client(&FreshDbConfig {
        port,
        admin_database: fresh.database_name().to_owned(),
        ..FreshDbConfig::default()
    })
    .await?;
    let (first, second) = tokio::join!(migrate(client, role), migrate(&mut peer, role));
    for result in [first, second] {
        result.map_err(|error| Error::Migration(error.to_string()))?;
    }
    verify_ledger(client).await?;
    reject_inherited_privileges(client, role, &migrate).await?;
    // Use the product's actual registry on both sides of the comparison.
    client
        .batch_execute(
            "DO $$ BEGIN
                IF to_regclass('ingress_reserved_names') IS NOT NULL THEN
                    CREATE TEMP TABLE reserved_names AS TABLE ingress_reserved_names;
                END IF;
            END $$",
        )
        .await?;
    require(
        db.get_app_settings().await?.waitlist_enabled,
        "signup open after retry",
    )?;
    Ok(db)
}

/// Grants through PUBLIC survive a direct REVOKE on the application role.
/// Check the startup policy and the final verification inside the transaction.
async fn reject_inherited_privileges<E>(
    client: &mut Client,
    role: &str,
    migrate: impl AsyncFn(&mut Client, &str) -> result::Result<(), E>,
) -> Result<()> {
    for permission in [
        "UPDATE(checksum) ON schema_migrations",
        "DELETE ON provider_controls",
        "UPDATE(paused) ON worker_control",
        "UPDATE(action) ON account_audit",
        "UPDATE(email) ON sysadmins",
        "UPDATE(subject) ON email_releases",
    ] {
        client
            .batch_execute(&format!("GRANT {permission} TO PUBLIC; SET ROLE {role}"))
            .await?;
        require(
            matches!(check_runtime(client).await, Err(Error::Migration(_))),
            "accepted inherited privilege at startup",
        )?;
        client
            .batch_execute(&format!("RESET ROLE; REVOKE {permission} FROM PUBLIC"))
            .await?;
    }
    let permission = if client
        .query_one("SELECT to_regclass('ingress_capacity') IS NOT NULL", &[])
        .await?
        .get(0)
    {
        "UPDATE(remaining_trials) ON ingress_capacity"
    } else {
        "UPDATE(note_digest) ON privacy_admissions"
    };
    client
        .batch_execute(&format!("GRANT {permission} TO PUBLIC"))
        .await?;
    require(
        migrate(client, role).await.is_err(),
        "accepted inherited product privilege",
    )?;
    client
        .batch_execute(&format!("REVOKE {permission} FROM PUBLIC"))
        .await?;
    Ok(())
}

/// Compare each supported upgrade with the fresh installation.
async fn run_upgrade<E: Display>(
    db: &mut AnkhDb,
    role: &str,
    pinpoint_schema: &str,
    product_schema: &str,
    seed: &str,
    topics: &[TopicSeed],
    migrate: impl AsyncFn(&mut Client, &str) -> result::Result<(), E>,
) -> Result<()> {
    let schema = schema_shape(db.client()).await?;
    for version in 2..=4 {
        for waitlist in [true, false] {
            let client = db.client_mut();
            seed_upgrade(
                client,
                role,
                pinpoint_schema,
                product_schema,
                seed,
                version,
                waitlist,
            )
            .await?;
            if version == 3 {
                reject_invalid_history(client, role, &migrate).await?;
            } else {
                exercise_failures(client, role, &migrate).await?;
            }
            client.batch_execute(&format!(
                "GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO {role};
                 ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT,INSERT,UPDATE,DELETE ON TABLES TO {role};
                 ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE,SELECT ON SEQUENCES TO {role}"
            )).await?;
            client
                .batch_execute(include_str!("../sql/upgrade_expected.sql"))
                .await?;
            migrate(client, role)
                .await
                .map_err(|e| Error::Migration(e.to_string()))?;
            verify_ledger(client).await?;
            require(
                schema_shape(client).await? == schema,
                "schema differs from fresh install",
            )?;
            if version < 4 {
                check_catalog(client, topics, version == 3).await?;
            }
            client
                .batch_execute(include_str!("../sql/upgrade_check.sql"))
                .await?;
            compare_rows(client, true).await?;
            write_as_runtime(client, role).await?;
            if version == 4 && waitlist {
                reject_bad_ledger(client, role, &migrate).await?;
            }
            migrate(client, role)
                .await
                .map_err(|e| Error::Migration(e.to_string()))?;
            compare_rows(client, false).await?;
            require(
                schema_shape(client).await? == schema,
                "schema changed on rerun",
            )?;
            client.batch_execute(&format!("SET ROLE {role}")).await?;
            check_sessions_and_deletion(db, version).await?;
        }
    }
    Ok(())
}

/// Inspect exact component histories. A fresh or upgraded production database
/// must start paused. A subsequent run must respect the operator's setting.
async fn verify_ledger(client: &Client) -> Result<()> {
    require(client.query_one(
        "SELECT to_regclass('ankh_schema_version') IS NULL
            AND to_regclass('schema_version') IS NULL AND to_regclass('pinpoint_schema_version') IS NULL
            AND (SELECT paused FROM worker_control WHERE id=1)
            AND (to_regclass('privacy_access') IS NOT NULL OR to_regclass('namespace_policy') IS NOT NULL)
            AND array_agg(component || ':' || version ORDER BY component,version) =
                ARRAY['ankh:4','ankh:5','ankh:6'] ||
                CASE
                    WHEN to_regclass('ankh_quiescence') IS NOT NULL AND to_regclass('ankh_writers') IS NOT NULL THEN ARRAY['ankh:7']
                    WHEN to_regclass('ankh_quiescence') IS NULL AND to_regclass('ankh_writers') IS NULL THEN ARRAY[]::text[]
                    ELSE ARRAY['incomplete controls']
                END ||
                ARRAY['pinpoint:1','pinpoint:2'] ||
                CASE
                    WHEN to_regclass('privacy_access') IS NOT NULL THEN ARRAY['verber:3','verber:4']
                    WHEN to_regclass('usage_channels') IS NOT NULL THEN ARRAY['restless:26','restless:27','restless:28']
                    ELSE ARRAY['restless:26','restless:27']
                END
         FROM schema_migrations",&[]).await?.get(0), "wrong component history or worker pause")
}

/// Preserve new reports, devices and pending work on an incompatible rerun.
async fn reject_bad_ledger<E>(
    client: &mut Client,
    role: &str,
    migrate: impl AsyncFn(&mut Client, &str) -> result::Result<(), E>,
) -> Result<()> {
    require(
        Migration::standalone(&[]).run(client).await.is_err(),
        "accepted missing modules",
    )?;
    compare_rows(client, false).await?;
    client
        .batch_execute("CREATE TEMP TABLE ledger AS TABLE schema_migrations")
        .await?;
    for damage in [
        "DELETE FROM schema_migrations WHERE component='pinpoint' AND version=1",
        "DELETE FROM schema_migrations WHERE component='ankh' AND version=5",
        "UPDATE schema_migrations SET checksum=repeat('0',64) WHERE component='ankh'",
        "UPDATE schema_migrations SET component='other' WHERE component IN ('verber','restless')",
        "UPDATE schema_migrations SET version=999 WHERE component='ankh' AND version=5",
    ] {
        client.batch_execute(damage).await?;
        require(
            migrate(client, role).await.is_err(),
            "accepted damaged ledger",
        )?;
        client
            .batch_execute("TRUNCATE schema_migrations; INSERT INTO schema_migrations TABLE ledger")
            .await?;
        compare_rows(client, false).await?;
    }
    client.batch_execute("DROP TABLE ledger").await?;
    Ok(())
}

/// A bad source sequence or unmapped key must roll back the entire conversion.
async fn reject_invalid_history<E>(
    client: &mut Client,
    role: &str,
    migrate: impl AsyncFn(&mut Client, &str) -> result::Result<(), E>,
) -> Result<()> {
    client
        .batch_execute("UPDATE email_decisions SET revision=6 WHERE revision=2")
        .await?;
    require(migrate(client, role).await.is_err(), "accepted history gap")?;
    client
        .batch_execute("UPDATE email_decisions SET revision=2 WHERE revision=6")
        .await?;
    for key in ["users", "unknown-history"] {
        client
            .execute(
                "INSERT INTO email_subscriptions(user_id,topic,address)
             SELECT id,$1,email FROM users WHERE email='released@example.test'",
                &[&key],
            )
            .await?;
        client.execute(
            "INSERT INTO email_decisions(user_id,topic,revision,subscription_id,subscribed,source,actor_id)
             SELECT user_id,topic,1,id,true,'direct-request',gen_random_uuid()
             FROM email_subscriptions WHERE topic=$1", &[&key]).await?;
        require(
            migrate(client, role).await.is_err(),
            "unmapped topic accepted",
        )?;
        client
            .execute("DELETE FROM email_subscriptions WHERE topic=$1", &[&key])
            .await?;
    }
    compare_rows(client, false).await
}

/// Verify the reviewed labels and each account's enrollment or prior opt-out.
async fn check_catalog(client: &Client, topics: &[TopicSeed], history: bool) -> Result<()> {
    for seed in topics {
        require(
            client
                .query_one(
                    "SELECT label=$2 AND (retired_at IS NOT NULL)=$3 AND changed_by IS NULL
             FROM email_topics WHERE key=$1",
                    &[&seed.key, &seed.label, &seed.retired],
                )
                .await?
                .get(0),
            "wrong product seed",
        )?;
        let valid: bool = client.query_one(
            "SELECT NOT EXISTS (
                SELECT FROM users u LEFT JOIN email_subscriptions s ON s.user_id=u.id AND s.topic=$1
                WHERE (CASE WHEN $2 AND u.email='active@example.test' AND $1='app-updates'
                          THEN s.started_via='user' AND s.ended_at IS NOT NULL AND s.ended_via='user'
                          WHEN $2 AND u.email='released@example.test' AND $1='app-updates'
                          THEN s.started_via='admin' AND s.started_by IS NOT NULL
                          WHEN $3 THEN s.started_via='default' AND s.address=u.email AND s.ended_at IS NULL
                          ELSE s.id IS NULL END) IS NOT TRUE
            )", &[&seed.key,&history,&seed.default]).await?.get(0);
        require(valid, "unexpected default membership")?;
    }
    if history {
        require(client.query_one(
            "SELECT array_agg(coalesce(ended_via,'open') ORDER BY started_at)=ARRAY['admin','link','open']
             FROM email_subscriptions WHERE address='released@example.test' AND topic='app-updates'",
            &[]).await?.get(0), "incorrect rejoin history")?;
    }
    require(client.query_one(
        "SELECT count(*)=CASE WHEN $1 THEN 2 ELSE 0 END AND count(unsubscribe_digest)=count(*)
            AND NOT EXISTS (SELECT FROM email_recipients WHERE test_id IS NOT NULL)
         FROM email_attempts", &[&history]).await?.get(0), "unexpected surviving attempts")
}

/// Install only the legacy schema and data for the requested release.
async fn seed_upgrade(
    client: &Client,
    role: &str,
    pinpoint_schema: &str,
    product_schema: &str,
    seed: &str,
    version: i32,
    waitlist: bool,
) -> Result<()> {
    client
        .batch_execute(&format!(
            "DROP OWNED BY {role}; DROP SCHEMA public CASCADE; CREATE SCHEMA public"
        ))
        .await?;
    let identity = if version == 4 {
        schema_sql()
    } else {
        schema_sql()
            .split_once("-- Catalog installation.")
            .expect("Ankh 2 precedes the catalog")
            .0
    };
    client.batch_execute(identity).await?;
    client.batch_execute(pinpoint_schema).await?;
    client.batch_execute(product_schema).await?;
    client
        .batch_execute(
            "DO $$ BEGIN
                IF to_regclass('ingress_reserved_names') IS NOT NULL THEN
                    INSERT INTO ingress_reserved_names TABLE reserved_names;
                END IF;
            END $$",
        )
        .await?;
    client
        .execute(
            "INSERT INTO ankh_schema_version SELECT generate_series(1,$1::integer)",
            &[&version],
        )
        .await?;
    client
        .execute(
            "INSERT INTO ankh_settings (id,waitlist_enabled) VALUES (1,$1)",
            &[&waitlist],
        )
        .await?;
    client
        .batch_execute(include_str!("../sql/upgrade_accounts.sql"))
        .await?;
    client.batch_execute(seed).await?;
    if version == 3 {
        client
            .batch_execute(include_str!("../sql/email_v3.sql"))
            .await?;
        client
            .batch_execute(include_str!("../sql/upgrade_history.sql"))
            .await?;
    } else if version == 4 {
        client
            .batch_execute(include_str!("../sql/upgrade_v4.sql"))
            .await?;
    }
    client
        .batch_execute(include_str!("../sql/upgrade_snapshot.sql"))
        .await?;
    Ok(())
}

/// Inject malformed input, a dependency that blocks removal of the old version
/// table and a runtime role that fails verification after grants.
async fn exercise_failures<E>(
    client: &mut Client,
    role: &str,
    migrate: impl AsyncFn(&mut Client, &str) -> result::Result<(), E>,
) -> Result<()> {
    for table in [
        "ankh_schema_version",
        "pinpoint_schema_version",
        "schema_version",
    ] {
        client
            .batch_execute(&format!("INSERT INTO {table} VALUES (999)"))
            .await?;
        require(
            migrate(client, role).await.is_err(),
            "accepted unexpected version",
        )?;
        client
            .batch_execute(&format!("DELETE FROM {table} WHERE version=999"))
            .await?;
        check_rollback(client, role).await?;
    }
    for (inject, restore, reason) in [
        (
            "CREATE TEMP TABLE versions AS TABLE ankh_schema_version; DELETE FROM ankh_schema_version WHERE version>1",
            "TRUNCATE ankh_schema_version; INSERT INTO ankh_schema_version TABLE versions; DROP TABLE versions",
            "accepted unsupported Ankh 1",
        ),
        (
            "UPDATE users SET suspended_from=NULL WHERE email='suspended@example.test'",
            "UPDATE users SET suspended_from='active' WHERE email='suspended@example.test'",
            "accepted missing suspended standing",
        ),
        (
            "CREATE TEMP TABLE settings AS TABLE ankh_settings; DELETE FROM ankh_settings",
            "INSERT INTO ankh_settings TABLE settings; DROP TABLE settings",
            "accepted missing settings",
        ),
        (
            "UPDATE users SET password_hash='locked-active' WHERE email='active@example.test'",
            "UPDATE users SET password_hash=(SELECT password_hash FROM sysadmins) WHERE email='active@example.test'",
            "accepted malformed password",
        ),
        (
            "ALTER TABLE bug_report_parts RENAME blob_key TO missing",
            "ALTER TABLE bug_report_parts RENAME missing TO blob_key",
            "accepted damaged report storage",
        ),
        (
            "CREATE VIEW keep_version AS TABLE ankh_schema_version",
            "DROP VIEW keep_version",
            "ignored version table dependency",
        ),
    ] {
        client.batch_execute(inject).await?;
        require(migrate(client, role).await.is_err(), reason)?;
        client.batch_execute(restore).await?;
        check_rollback(client, role).await?;
    }
    client
        .batch_execute(&format!("GRANT CREATE ON SCHEMA public TO {role}"))
        .await?;
    require(
        migrate(client, role).await.is_err(),
        "accepted unsafe runtime role",
    )?;
    client
        .batch_execute(&format!("REVOKE CREATE ON SCHEMA public FROM {role}"))
        .await?;
    check_rollback(client, role).await
}

/// Exercise the application role and capture a baseline for the second upgrade.
async fn write_as_runtime(client: &Client, role: &str) -> Result<()> {
    client.batch_execute(&format!("SET ROLE {role}")).await?;
    check_runtime(client).await?;
    require(
        client
            .query_one(
                "SELECT NOT EXISTS (SELECT FROM pg_default_acl d, aclexplode(d.defaclacl) a
         WHERE d.defaclnamespace='public'::regnamespace AND a.grantee=current_user::regrole)",
                &[],
            )
            .await?
            .get(0),
        "legacy default privileges remain",
    )?;
    for statement in [
        "DELETE FROM schema_migrations",
        "UPDATE schema_migrations SET version=999",
        "INSERT INTO sysadmins(email,password_hash) VALUES ('new@example.test','!')",
        "UPDATE sysadmins SET password_hash='!'",
        "DELETE FROM account_audit",
        "DELETE FROM email_subscriptions",
        "DELETE FROM email_topics",
        "UPDATE email_topics SET key=key",
        "UPDATE email_subscriptions SET started_via='user'",
        "UPDATE email_recipients SET account_id=NULL",
        "UPDATE email_attempts SET unsubscribe_digest=NULL",
        "UPDATE email_releases SET subject='edited'",
    ] {
        let denied = client.execute(statement, &[]).await;
        require(
            matches!(denied, Err(ref error) if error.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE)),
            "runtime role can edit protected data",
        )?;
    }
    client
        .batch_execute(include_str!("../sql/upgrade_email.sql"))
        .await?;
    client
        .batch_execute(
            "RESET ROLE; UPDATE worker_control SET paused=false;
             TRUNCATE baseline; INSERT INTO baseline SELECT * FROM pg_temp.snapshot()",
        )
        .await?;
    Ok(())
}

/// Use the migrated credentials under the actual runtime grants.
async fn check_sessions_and_deletion(db: &AnkhDb, version: i32) -> Result<()> {
    let active = db
        .verify_credentials("active@example.test", "rehearsal")
        .await?;
    let web = db.get_session("valid").await?;
    require(
        web.user_id == active.id && web.email == active.email,
        "wrong web session owner",
    )?;
    require(
        matches!(
            db.verify_credentials("operator@example.test", "rehearsal")
                .await,
            Err(Error::InvalidCredentials)
        ),
        "operator accepted password",
    )?;
    require(
        db.peek_token("verify", TokenKind::EmailVerification)
            .await?
            == "unverified@example.test"
            && db.peek_token("reset", TokenKind::PasswordReset).await? == active.email
            && matches!(
                db.peek_token("expired", TokenKind::PasswordReset).await,
                Err(Error::TokenExpired(_))
            ),
        "wrong action token owner or lifetime",
    )?;
    for token in ["revoked", "expired"] {
        require(
            matches!(db.get_session(token).await, Err(Error::SessionMissing(_))),
            "invalid web session accepted",
        )?;
    }
    for token in ["valid", "revoked"] {
        require(
            matches!(
                db.validate_device_session(token).await,
                Err(Error::DeviceSessionRevoked(_))
            ),
            "old personal device not revoked",
        )?;
    }
    db.validate_device_session("operator").await?;
    require(
        db.validate_device_session("new-device").await?.user_id == active.id,
        "new device lost on retry",
    )?;
    let old_admin = db.validate_sysadmin_token("admin-token").await?;
    let (token, admin) = db
        .sysadmin_login("admin@example.test", "rehearsal", Duration::from_secs(600))
        .await?;
    require(
        admin.id == old_admin.id
            && admin.last_login_at.is_some()
            && db.validate_sysadmin_token(&token).await?.id == admin.id,
        "sysadmin login lost",
    )?;
    let client = db.client();
    client
        .batch_execute("DELETE FROM users WHERE email='active@example.test'")
        .await?;
    require(
        client
            .query_one(
                "SELECT count(*)=CASE $1::int WHEN 3 THEN 4 WHEN 4 THEN 3 ELSE 2 END
            AND NOT EXISTS (SELECT FROM email_attempts)
            AND NOT EXISTS (SELECT FROM bug_reports) AND NOT EXISTS (SELECT FROM bug_report_parts)
         FROM email_deleted_counts WHERE total=1 AND state='accepted'",
                &[&version],
            )
            .await?
            .get(0),
        "broken mail or report cascade",
    )?;
    client
        .batch_execute("RESET ROLE; DROP TABLE baseline; DROP FUNCTION pg_temp.snapshot()")
        .await?;
    Ok(())
}

/// Report only the invariant that failed.
fn require(condition: bool, reason: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Migration(reason.to_owned()))
    }
}

/// Compare catalogs by definition instead of object ID.
async fn schema_shape(client: &Client) -> Result<Vec<String>> {
    Ok(client
        .query(include_str!("../sql/upgrade_catalog.sql"), &[])
        .await?
        .into_iter()
        .map(|row| row.get(0))
        .collect())
}

/// A failed migration must leave the previous schema, grants and rows intact.
async fn check_rollback(client: &Client, role: &str) -> Result<()> {
    require(client.query_one(
        "SELECT to_regclass('schema_migrations') IS NULL AND to_regclass('password_credentials') IS NULL
            AND NOT has_table_privilege($1::text,'users','INSERT')",
        &[&role]).await?.get(0),"partial migration")?;
    compare_rows(client, false).await
}

/// Compare every table and omit credentials from failures.
async fn compare_rows(client: &Client, allow_new_tables: bool) -> Result<()> {
    if let Some(row) = client
        .query_opt(
            "SELECT name FROM baseline FULL JOIN pg_temp.snapshot() s USING (name)
         WHERE (NOT $1 OR baseline.name IS NOT NULL) AND baseline.contents IS DISTINCT FROM s.contents LIMIT 1",
            &[&allow_new_tables],
        )
        .await?
    {
        return Err(Error::Migration(format!(
            "rows changed in {}",
            row.get::<_, String>(0)
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Tests for Ankh fresh database helpers.

    use tokio::runtime::Builder as TokioRuntimeBuilder;

    use super::{
        DEFAULT_POSTGRES_PORT, FreshDbConfig, database_exists, next_database_name,
        parse_port_override, sanitize_identifier, with_fresh_db,
    };
    use crate::{ANKH_SCHEMA_VERSION, Result};

    /// Run an async future to completion on a fresh current-thread runtime.
    fn run_async<T>(future: impl Future<Output = T>) -> T {
        TokioRuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .expect("create tokio runtime")
            .block_on(future)
    }

    /// Proves generated database names are safe Postgres identifiers.
    #[test]
    fn database_names_are_safe_and_unique() {
        let first = next_database_name("Ankh Test!");
        let second = next_database_name("Ankh Test!");

        assert_ne!(first, second);
        assert!(first.starts_with("ankh_test_"));
        assert!(
            first
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
        );
    }

    /// Proves empty or hostile prefixes are normalized.
    #[test]
    fn database_prefixes_are_sanitized() {
        assert_eq!(sanitize_identifier(""), "ankh_test");
        assert_eq!(sanitize_identifier("A-b.c"), "a_b_c");
    }

    /// Proves `ANKH_TEST_PG_PORT` parsing honors valid overrides and falls back
    /// safely on absent or invalid values.
    #[test]
    fn port_override_parses_valid_ports_and_falls_back() {
        assert_eq!(parse_port_override(None), DEFAULT_POSTGRES_PORT);
        assert_eq!(parse_port_override(Some("")), DEFAULT_POSTGRES_PORT);
        assert_eq!(parse_port_override(Some("   ")), DEFAULT_POSTGRES_PORT);
        assert_eq!(parse_port_override(Some("55499")), 55_499);
        assert_eq!(parse_port_override(Some(" 55499 ")), 55_499);
        assert_eq!(parse_port_override(Some("0")), DEFAULT_POSTGRES_PORT);
        assert_eq!(
            parse_port_override(Some("not-a-port")),
            DEFAULT_POSTGRES_PORT
        );
        assert_eq!(parse_port_override(Some("70000")), DEFAULT_POSTGRES_PORT);
    }

    /// Proves a live fresh database gets schema, seed callback, and cleanup.
    #[test]
    fn fresh_database_applies_schema_runs_seed_and_drops() {
        run_async(async {
            let database_name = with_fresh_db(
                |pool| async move {
                    let db = pool.get().await?;
                    assert_eq!(db.version().await?, Some(ANKH_SCHEMA_VERSION));
                    Ok(())
                },
                |fresh| async move {
                    let db = fresh.get().await?;
                    assert_eq!(db.version().await?, Some(ANKH_SCHEMA_VERSION));
                    Result::Ok(fresh.database_name().to_owned())
                },
            )
            .await
            .expect("run fresh database helper");

            let exists = database_exists(&FreshDbConfig::default(), database_name.as_str())
                .await
                .expect("check dropped database");
            assert!(!exists);
        });
    }
}
