//! Transactional upgrades for Ankh and its products.

use tokio_postgres::{Client, Transaction};

use crate::{ANKH_SCHEMA_VERSION, AnkhDb, Error, Result, schema_sql};

/// A reviewed topic in the product migration. The running service reads the
/// catalog.
#[derive(Debug, Clone, Copy)]
pub struct TopicSeed {
    /// Permanent topic key.
    pub key: &'static str,
    /// Initial display label.
    pub label: &'static str,
    /// Preserve a historical key without offering new subscriptions.
    pub retired: bool,
    /// Enroll accounts with no prior membership during the upgrade only.
    pub default: bool,
}

/// Check all three versions before writing. On true install Pinpoint and the
/// product schema. Always call [finish_identity] after applying grants.
pub async fn migrate_identity(
    tx: &Transaction<'_>,
    pinpoint: i32,
    product: i32,
    topics: &[TopicSeed],
) -> Result<bool> {
    migrate(tx, Some((pinpoint, product)), topics).await
}

/// Upgrade an Ankh-only installation. Call [finish_identity] before commit.
pub async fn migrate_standalone(tx: &Transaction<'_>, topics: &[TopicSeed]) -> Result<()> {
    migrate(tx, None, topics).await?;
    Ok(())
}

/// Serialize the version check and all subsequent writes in this database.
async fn migrate(
    tx: &Transaction<'_>,
    products: Option<(i32, i32)>,
    topics: &[TopicSeed],
) -> Result<bool> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtext('ankh schema')::bigint)",
        &[],
    )
    .await?;
    let fresh: bool = tx
        .query_one(
            "SELECT NOT EXISTS (SELECT FROM pg_tables WHERE schemaname = 'public')",
            &[],
        )
        .await?
        .get(0);
    if fresh {
        AnkhDb::apply_schema_to_client(tx.client()).await?;
        if products.is_some() {
            tx.execute("INSERT INTO ankh_settings (id, waitlist_enabled) VALUES (1, TRUE) ON CONFLICT (id) DO NOTHING", &[]).await?;
        } else {
            AnkhDb::ensure_settings_row_on_client(tx.client()).await?;
        }
        seed_topics(tx.client(), topics).await?;
        return Ok(true);
    }
    if let Some((pinpoint, product)) = products {
        for (table, expected) in [
            ("pinpoint_schema_version", pinpoint),
            ("schema_version", product),
        ] {
            let installed: Option<i32> = tx
                .query_one(&format!("SELECT max(version) FROM {table}"), &[])
                .await?
                .get(0);
            if installed != Some(expected) {
                return Err(Error::Migration(format!(
                    "unexpected {table} version {installed:?}"
                )));
            }
        }
    }
    let version = installed_version(tx.client())
        .await?
        .ok_or(Error::SchemaVersionMissing)?;
    if tx
        .query_opt("SELECT id FROM ankh_settings WHERE id = 1 FOR UPDATE", &[])
        .await?
        .is_none()
    {
        return Err(Error::Migration("missing ankh_settings row".into()));
    }
    if version == ANKH_SCHEMA_VERSION {
        verify_structure(tx).await?;
        return Ok(false);
    }
    if version == 2 {
        tx.batch_execute(include_str!("../sql/email_v3.sql"))
            .await?;
        tx.execute("INSERT INTO ankh_schema_version (version) VALUES (3)", &[])
            .await?;
    } else if version != 3 {
        return Err(Error::Migration(format!(
            "unexpected Ankh version {version}"
        )));
    }
    convert_email(tx, topics).await?;
    verify_structure(tx).await?;
    Ok(false)
}

/// Record version 4 last. A retry leaves the existing version record intact.
pub async fn finish_identity(tx: &Transaction<'_>) -> Result<()> {
    if installed_version(tx.client()).await? != Some(ANKH_SCHEMA_VERSION) {
        tx.execute(
            "INSERT INTO ankh_schema_version (version) VALUES ($1)",
            &[&ANKH_SCHEMA_VERSION],
        )
        .await?;
    }
    Ok(())
}

/// Read the latest version without conflating an uninitialized schema with a
/// missing table.
async fn installed_version(client: &Client) -> Result<Option<i32>> {
    Ok(client
        .query_one("SELECT max(version) FROM ankh_schema_version", &[])
        .await?
        .get(0))
}

/// Development bootstrap can also attach a fresh product to an Ankh test
/// database.
pub async fn initialize(client: &Client, topics: &[TopicSeed]) -> Result<()> {
    let version = installed_version(client).await?;
    if version.is_some_and(|v| v != ANKH_SCHEMA_VERSION) {
        return Err(Error::Migration(
            "upgrade the existing database before bootstrap".into(),
        ));
    }
    let new_product = !topics.is_empty()
        && client
            .query_one(
                "SELECT to_regclass('public.schema_version') IS NOT NULL",
                &[],
            )
            .await?
            .get::<_, bool>(0)
        && client
            .query_opt("SELECT 1 FROM schema_version LIMIT 1", &[])
            .await?
            .is_none();
    if version.is_none() || new_product {
        seed_topics(client, topics).await?;
    }
    if version.is_none() {
        client
            .execute(
                "INSERT INTO ankh_schema_version (version) VALUES ($1) ON CONFLICT DO NOTHING",
                &[&ANKH_SCHEMA_VERSION],
            )
            .await?;
    }
    AnkhDb::ensure_settings_row_on_client(client).await
}

/// Product keys may never shadow the account notice topic.
async fn seed_topics(client: &Client, topics: &[TopicSeed]) -> Result<()> {
    for topic in topics {
        if topic.key == "users" || (topic.default && topic.retired) {
            return Err(Error::Migration(format!(
                "invalid product seed {}",
                topic.key
            )));
        }
        client.execute(
            "INSERT INTO email_topics (key,label,retired_at) VALUES ($1,$2,CASE WHEN $3 THEN now() END)",
            &[&topic.key,&topic.label,&topic.retired],
        ).await?;
    }
    Ok(())
}

/// Keep the shared DDL in the canonical schema so both paths install identical
/// objects.
async fn convert_email(tx: &Transaction<'_>, topics: &[TopicSeed]) -> Result<()> {
    tx.batch_execute("LOCK TABLE users, email_subscriptions, email_decisions, email_dispatch_control,
        email_releases, email_recipients, email_attempts, email_deleted_counts IN SHARE ROW EXCLUSIVE MODE").await?;
    for row in tx
        .query(
            "SELECT topic FROM email_subscriptions UNION SELECT topic FROM email_releases",
            &[],
        )
        .await?
    {
        let key: &str = row.get(0);
        if key == "users" || !topics.iter().any(|topic| topic.key == key) {
            return Err(Error::Migration(format!("unmapped historical topic {key}")));
        }
    }
    tx.batch_execute(include_str!("../sql/check_email_v3.sql"))
        .await?;
    let schema = schema_sql();
    let catalog = &schema[schema
        .find("-- Catalog installation.")
        .expect("catalog DDL")
        ..schema
            .find("CREATE TABLE IF NOT EXISTS email_subscriptions")
            .expect("subscription DDL")];
    tx.batch_execute(catalog).await?;
    seed_topics(tx.client(), topics).await?;
    tx.batch_execute(include_str!("../sql/convert_email.sql"))
        .await?;
    let trigger = &schema[schema
        .find("CREATE OR REPLACE FUNCTION email_check_attempt_target()")
        .expect("attempt trigger")..];
    tx.batch_execute(trigger).await?;
    if !tx
        .query_one(include_str!("../sql/verify_email_conversion.sql"), &[])
        .await?
        .get::<_, bool>(0)
    {
        return Err(Error::Migration(
            "email history changed during conversion".into(),
        ));
    }
    tx.batch_execute(
        "DROP TABLE email_decisions;
        ALTER TABLE email_subscriptions DROP CONSTRAINT email_subscriptions_id_user_id_topic_key",
    )
    .await?;
    for topic in topics.iter().filter(|t| t.default) {
        if !tx
            .query_one(include_str!("../sql/backfill_email.sql"), &[&topic.key])
            .await?
            .get::<_, bool>(0)
        {
            return Err(Error::Migration(
                "default subscription set differs from expected".into(),
            ));
        }
    }
    Ok(())
}

/// Reject a partial or damaged installation rather than repeating the seed on
/// retry.
async fn verify_structure(tx: &Transaction<'_>) -> Result<()> {
    let valid: bool = tx.query_one(
        "SELECT EXISTS (SELECT FROM email_topics WHERE key='users' AND label='All users' AND retired_at IS NULL)
            AND to_regclass('email_decisions') IS NULL
            AND to_regclass('email_release_account') IS NOT NULL
            AND to_regclass('email_recipient_account') IS NOT NULL
            AND (SELECT count(*)=3 FROM pg_constraint WHERE convalidated AND
                ((conrelid='email_subscriptions'::regclass AND conname='email_subscriptions_topic_fk')
                OR (conrelid='email_releases'::regclass AND conname='email_releases_topic_fk')
                OR (conrelid='email_recipients'::regclass AND conname='email_recipient_target')))
            AND EXISTS (SELECT FROM pg_trigger WHERE tgrelid='email_attempts'::regclass
                AND tgname='email_attempt_target' AND tgenabled IN ('O','A'))",
        &[],
    ).await?.get(0);
    if !valid {
        return Err(Error::Migration("incomplete email schema".into()));
    }
    Ok(())
}

/// Grant runtime access to the current and future tables of a product.
/// Apply the shared restrictions before the caller adds product restrictions.
pub async fn grant_app_privileges(tx: &Transaction<'_>, role: &str) -> Result<()> {
    let app = quote_ident(role);
    let database: String = tx.query_one("SELECT current_database()", &[]).await?.get(0);
    tx.batch_execute(&format!(
        "GRANT CONNECT ON DATABASE {db} TO {app};
         GRANT USAGE ON SCHEMA public TO {app};
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {app};
         GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {app};
         ALTER DEFAULT PRIVILEGES IN SCHEMA public
           GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {app};
         ALTER DEFAULT PRIVILEGES IN SCHEMA public
           GRANT USAGE, SELECT ON SEQUENCES TO {app};",
        db = quote_ident(&database),
    ))
    .await?;
    restrict_app_privileges(tx, role).await
}

/// Protect versions, subscription history and frozen messages. Account
/// deletion removes dependent records through foreign keys.
pub async fn restrict_app_privileges(tx: &Transaction<'_>, role: &str) -> Result<()> {
    let app = quote_ident(role);
    tx.batch_execute(&format!(
        "REVOKE INSERT, UPDATE, DELETE ON schema_version, ankh_schema_version,
            pinpoint_schema_version FROM {app};
         REVOKE UPDATE, DELETE ON email_subscriptions, email_topics, email_dispatch_control,
            email_releases, email_recipients, email_attempts, email_deleted_counts FROM {app};
         GRANT UPDATE (label, changed_at, changed_by, retired_at) ON email_topics TO {app};
         GRANT UPDATE (ended_at, ended_via, ended_by) ON email_subscriptions TO {app};
         GRANT UPDATE (mode, revision, actor_id, changed_at, next_claim_at)
            ON email_dispatch_control TO {app};
         GRANT UPDATE (state, confirmed_by, confirmed_at, cancelled_by, cancelled_at)
            ON email_releases TO {app};
         GRANT UPDATE (state, reason) ON email_recipients TO {app};
         GRANT UPDATE (outcome, provider_id, error_code, resolved_by, resolved_at, evidence_ref,
            retry_requested, finished_at) ON email_attempts TO {app};
         GRANT UPDATE (total) ON email_deleted_counts TO {app};"
    ))
    .await?;
    let restricted: bool = tx
        .query_one(include_str!("../sql/verify_email_privileges.sql"), &[&role])
        .await?
        .get(0);
    if !restricted {
        return Err(Error::Migration(
            "unexpected runtime email privileges".into(),
        ));
    }
    Ok(())
}

/// Quote one PostgreSQL identifier.
fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    //! Standalone installations share the conversion with both products.

    use tokio::runtime::Builder;

    use super::{TopicSeed, finish_identity, migrate_standalone};
    use crate::{Result, schema_sql, test_support::with_fresh_db};

    /// A product without any optional topics must not acquire one on retry.
    #[test]
    fn standalone_topics_are_seeded_only_at_installation() -> Result<()> {
        Builder::new_current_thread().enable_all().build().expect("runtime").block_on(
            with_fresh_db(|_| async { Ok(()) }, |fresh| async move {
                let mut db = fresh.get().await?;
                let client = db.client_mut();
                client.batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public").await?;
                let topics = [TopicSeed {
                    key: "demo-news",
                    label: "Demo news",
                    retired: false,
                    default: false,
                }];
                for seed in [&topics[..0], &topics[..]] {
                    let tx = client.transaction().await?;
                    migrate_standalone(&tx, seed).await?;
                    finish_identity(&tx).await?;
                    tx.commit().await?;
                }
                assert_eq!(client.query_one("SELECT key FROM email_topics", &[]).await?.get::<_,String>(0), "users");
                let (identity, _) = schema_sql().split_once("-- Catalog installation.").expect("identity DDL");
                client.batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public").await?;
                client.batch_execute(identity).await?;
                client.batch_execute(include_str!("../sql/email_v3.sql")).await?;
                client.batch_execute(
                    "INSERT INTO ankh_schema_version VALUES(3);
                     INSERT INTO ankh_settings(id) VALUES(1);
                     INSERT INTO email_dispatch_control(mode,revision,actor_id) VALUES('test',1,gen_random_uuid())"
                ).await?;
                let tx = client.transaction().await?;
                assert!(migrate_standalone(&tx, &topics).await.is_err());
                tx.rollback().await?;
                client.batch_execute("UPDATE email_dispatch_control SET mode='off'").await?;
                let tx = client.transaction().await?;
                migrate_standalone(&tx, &topics).await?;
                finish_identity(&tx).await?;
                tx.commit().await?;
                client.batch_execute(
                    "UPDATE email_topics SET label='Custom', retired_at=now() WHERE key='demo-news'"
                ).await?;
                assert!(client.batch_execute(
                    "UPDATE email_topics SET retired_at=NULL WHERE key='demo-news'"
                ).await.is_err());
                let tx = client.transaction().await?;
                migrate_standalone(&tx, &topics).await?;
                finish_identity(&tx).await?;
                tx.commit().await?;
                let row = client.query_one(
                    "SELECT label,retired_at IS NOT NULL FROM email_topics WHERE key='demo-news'", &[]
                ).await?;
                assert_eq!(row.get::<_,String>(0), "Custom");
                assert!(row.get::<_,bool>(1));
                Ok(())
            })
        )
    }
}
