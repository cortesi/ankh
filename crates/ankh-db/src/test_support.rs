//! Test database helpers for Ankh integration tests.

use std::{
    env,
    fmt::Display,
    future::Future,
    process, result,
    sync::atomic::{AtomicU64, Ordering},
};

use tokio_postgres::{Client, Config, NoTls};

use crate::{
    AnkhDb, AnkhDbConfig, AnkhDbPool, Error, PasswordHashing, Result, TopicSeed, hash_secret,
    pool::create_raw_pg_pool_from_config_with_max_size, schema_sql,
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
    let setup_result = setup_database(&pool, seed).await;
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
    let db = pool.get().await?;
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

/// Run the production migrator on a new database and on populated Ankh 2
/// and 3 installations with each waitlist setting. Use the product test server.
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
        |fresh| {
            run_upgrade(
                fresh,
                role,
                pinpoint_schema,
                product_schema,
                seed,
                topics,
                migrate,
            )
        },
    )
    .await;
    admin.batch_execute(&cleanup).await?;
    result
}

/// Add schema 3 membership and delivery fixtures.
async fn seed_history(client: &Client, waitlist: bool) -> Result<()> {
    client
        .batch_execute(include_str!("../sql/email_v3.sql"))
        .await?;
    client
        .batch_execute("INSERT INTO ankh_schema_version VALUES (3)")
        .await?;
    client
        .execute(
            "INSERT INTO ankh_settings (id,waitlist_enabled) VALUES (1,$1)",
            &[&waitlist],
        )
        .await?;
    client
        .batch_execute(include_str!("../sql/upgrade_history.sql"))
        .await?;
    client
        .batch_execute(include_str!("../sql/upgrade_snapshot.sql"))
        .await?;
    Ok(())
}

/// Compare a new install with two upgrades and check the old credentials.
async fn run_upgrade<E: Display>(
    fresh: FreshDb,
    role: String,
    pinpoint_schema: &str,
    product_schema: &str,
    seed: &str,
    topics: &[TopicSeed],
    migrate: impl AsyncFn(&mut Client, &str) -> result::Result<(), E>,
) -> Result<()> {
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
            .query_one("SELECT to_regclass('ankh_settings') IS NULL", &[])
            .await?
            .get(0),
        "partial installation",
    )?;
    migrate(client, &role)
        .await
        .map_err(|e| Error::Migration(e.to_string()))?;
    require(
        db.get_app_settings().await?.waitlist_enabled,
        "signup open after retry",
    )?;
    let schema = schema_shape(db.client()).await?;
    for (history, waitlist) in [(false, true), (false, false), (true, true), (true, false)] {
        let client = db.client_mut();
        seed_upgrade(client, &role, pinpoint_schema, product_schema, seed).await?;
        if history {
            seed_history(client, waitlist).await?;
            reject_invalid_history(client, &role, &migrate).await?;
        } else {
            exercise_failures(client, &role, waitlist, &migrate).await?;
        }
        migrate(client, &role)
            .await
            .map_err(|e| Error::Migration(e.to_string()))?;
        require(
            schema_shape(client).await? == schema,
            "schema differs from fresh install",
        )?;
        check_catalog(client, topics, history).await?;
        client.batch_execute(
            r#"UPDATE baseline SET contents = '[{"version":1},{"version":2},{"version":3},{"version":4}]'::jsonb
                WHERE name='ankh_schema_version';
             DELETE FROM baseline WHERE name LIKE 'email_%';
             INSERT INTO baseline SELECT * FROM pg_temp.snapshot() WHERE name LIKE 'email_%'"#).await?;
        compare_rows(client).await?;
        write_as_runtime(client, &role).await?;
        migrate(client, &role)
            .await
            .map_err(|e| Error::Migration(e.to_string()))?;
        compare_rows(client).await?;
        client.batch_execute(&format!("SET ROLE {role}")).await?;
        check_sessions_and_deletion(&db, history).await?;
    }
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
    compare_rows(client).await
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

/// Populate the unchanged Ankh 2, Pinpoint and product tables.
async fn seed_upgrade(
    client: &Client,
    role: &str,
    pinpoint_schema: &str,
    product_schema: &str,
    seed: &str,
) -> Result<()> {
    client
        .batch_execute(&format!(
            "DROP OWNED BY {role}; DROP SCHEMA public CASCADE; CREATE SCHEMA public"
        ))
        .await?;
    let (identity, _) = schema_sql()
        .split_once("-- Catalog installation.")
        .expect("email tables follow the Ankh 2 schema");
    client.batch_execute(identity).await?;
    client.batch_execute(pinpoint_schema).await?;
    client.batch_execute(product_schema).await?;
    client
        .batch_execute("INSERT INTO ankh_schema_version VALUES (1),(2)")
        .await?;
    client
        .batch_execute(include_str!("../sql/upgrade_accounts.sql"))
        .await?;
    client.batch_execute(seed).await?;
    for (token, revoked) in [("valid", false), ("revoked", true)] {
        client.execute(
                    "INSERT INTO sessions (token_hash,email,expires_at,revoked_at)
                     VALUES ($1,'active@example.test',now()+interval '1 day', CASE WHEN $2 THEN now() END)",
                    &[&hash_secret(token),&revoked]).await?;
        client.execute(
                    "INSERT INTO device_sessions (token_hash,user_id,device_name,platform,expires_at,revoked_at)
                     SELECT $1,id,'phone','ios',now()+interval '1 day', CASE WHEN $2 THEN now() END
                     FROM users WHERE email='active@example.test'",
                    &[&hash_secret(token),&revoked]).await?;
    }
    Ok(())
}

/// Inject failures before writes, before recording the version, and during
/// grants.
async fn exercise_failures<E: Display>(
    client: &mut Client,
    role: &str,
    waitlist: bool,
    migrate: impl AsyncFn(&mut Client, &str) -> result::Result<(), E>,
) -> Result<()> {
    require(
        migrate(client, role).await.is_err(),
        "accepted missing settings",
    )?;
    client
        .execute(
            "INSERT INTO ankh_settings (id, waitlist_enabled) VALUES (1,$1)",
            &[&waitlist],
        )
        .await?;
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
    }
    client
        .batch_execute(include_str!("../sql/upgrade_snapshot.sql"))
        .await?;
    client
        .batch_execute(
            "CREATE FUNCTION reject_version() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN RAISE EXCEPTION 'version failure'; END $$;
                 CREATE TRIGGER reject_version BEFORE INSERT ON ankh_schema_version
                 FOR EACH ROW EXECUTE FUNCTION reject_version()",
        )
        .await?;
    require(
        migrate(client, role).await.is_err(),
        "version failure ignored",
    )?;
    check_rollback(client, role).await?;
    client
        .batch_execute("DROP FUNCTION reject_version() CASCADE")
        .await?;
    // A missing column fails the final column grant, after broad writes have
    // succeeded.
    client
        .batch_execute("CREATE TABLE email_deleted_counts (release_id uuid)")
        .await?;
    require(
        migrate(client, role).await.is_err(),
        "grant failure ignored",
    )?;
    client
        .batch_execute("DROP TABLE email_deleted_counts")
        .await?;
    check_rollback(client, role).await?;
    Ok(())
}

/// Exercise the application role and capture a baseline for the second upgrade.
async fn write_as_runtime(client: &Client, role: &str) -> Result<()> {
    client.batch_execute(&format!("SET ROLE {role}")).await?;
    for table in [
        "schema_version",
        "pinpoint_schema_version",
        "ankh_schema_version",
        "email_subscriptions",
        "email_topics",
    ] {
        require(
            client
                .execute(&format!("DELETE FROM {table} WHERE false"), &[])
                .await
                .is_err(),
            "unprotected history",
        )?;
    }
    for statement in [
        "UPDATE email_topics SET key=key",
        "UPDATE email_subscriptions SET started_via='user'",
        "UPDATE email_recipients SET account_id=NULL",
        "UPDATE email_attempts SET unsubscribe_digest=NULL",
    ] {
        require(
            client.execute(statement, &[]).await.is_err(),
            "mutable frozen data",
        )?;
    }
    client
        .batch_execute(include_str!("../sql/upgrade_email.sql"))
        .await?;
    require(
        client
            .execute("UPDATE email_releases SET subject = 'edited'", &[])
            .await
            .is_err(),
        "editable draft",
    )?;
    client
        .batch_execute(
            "RESET ROLE; TRUNCATE baseline; INSERT INTO baseline SELECT * FROM pg_temp.snapshot()",
        )
        .await?;
    Ok(())
}

/// Verify authentication and account deletion with the application grants.
async fn check_sessions_and_deletion(db: &AnkhDb, history: bool) -> Result<()> {
    db.get_session("valid").await?;
    db.validate_device_session("valid").await?;
    require(
        db.get_session("revoked").await.is_err(),
        "revoked session accepted",
    )?;
    require(
        db.validate_device_session("revoked").await.is_err(),
        "revoked device accepted",
    )?;
    let client = db.client();
    client
        .batch_execute("DELETE FROM users WHERE email='active@example.test'")
        .await?;
    require(
        client
            .query_one(
                "SELECT count(*)=CASE WHEN $1 THEN 4 ELSE 2 END AND NOT EXISTS (SELECT FROM email_attempts)
                 FROM email_deleted_counts WHERE total=1 AND state='accepted'",
                &[&history],
            )
            .await?
            .get(0),
        "broken email cascade",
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

/// Compare constraints and indexes by definition instead of object ID.
async fn schema_shape(client: &Client) -> Result<Vec<String>> {
    Ok(client
        .query(
            "SELECT indexdef FROM pg_indexes WHERE schemaname='public'
         UNION ALL SELECT conrelid::regclass::text || pg_get_constraintdef(oid)
           FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY 1",
            &[],
        )
        .await?
        .into_iter()
        .map(|row| row.get(0))
        .collect())
}

/// A failed migration must leave the previous schema, grants and rows intact.
async fn check_rollback(client: &Client, role: &str) -> Result<()> {
    require(client.query_one(
        "SELECT to_regclass('email_releases') IS NULL AND NOT has_table_privilege($1,'users','INSERT')",
        &[&role]).await?.get(0),"partial migration")?;
    compare_rows(client).await
}

/// Compare every table and omit credentials from failures.
async fn compare_rows(client: &Client) -> Result<()> {
    if let Some(row) = client
        .query_opt(
            "SELECT name FROM baseline FULL JOIN pg_temp.snapshot() s USING (name)
         WHERE baseline.contents IS DISTINCT FROM s.contents LIMIT 1",
            &[],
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
