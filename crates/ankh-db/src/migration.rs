//! Production upgrades for products that share the Ankh and Pinpoint schemas.

use tokio_postgres::Transaction;

use crate::{ANKH_SCHEMA_VERSION, AnkhDb, Error, Result};

/// Check all three versions before writing. Return true if the caller must
/// install Pinpoint and the product schema in this transaction.
pub async fn migrate_identity(tx: &Transaction<'_>, pinpoint: i32, product: i32) -> Result<bool> {
    let fresh: bool = tx
        .query_one(
            "SELECT NOT EXISTS (SELECT FROM pg_tables WHERE schemaname = 'public')",
            &[],
        )
        .await?
        .get(0);
    if !fresh {
        for (table, expected) in [
            ("ankh_schema_version", ANKH_SCHEMA_VERSION),
            ("pinpoint_schema_version", pinpoint),
            ("schema_version", product),
        ] {
            let installed: Option<i32> = tx
                .query_one(&format!("SELECT max(version) FROM {table}"), &[])
                .await?
                .get(0);
            if installed != Some(expected)
                && !(table == "ankh_schema_version" && installed == Some(2))
            {
                return Err(Error::Migration(format!(
                    "unexpected {table} version {installed:?}"
                )));
            }
        }
        if tx
            .query_opt("SELECT id FROM ankh_settings WHERE id = 1 FOR UPDATE", &[])
            .await?
            .is_none()
        {
            return Err(Error::Migration("missing ankh_settings row".into()));
        }
    }
    AnkhDb::apply_schema_to_client(tx.client()).await?;
    tx.execute(
        "INSERT INTO ankh_settings (id, waitlist_enabled) VALUES (1, TRUE) ON CONFLICT (id) DO NOTHING",
        &[],
    ).await?;
    tx.execute(
        "INSERT INTO ankh_schema_version (version) VALUES ($1) ON CONFLICT (version) DO NOTHING",
        &[&ANKH_SCHEMA_VERSION],
    )
    .await?;
    Ok(fresh)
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
         REVOKE UPDATE, DELETE ON email_subscriptions, email_decisions, email_dispatch_control,
            email_releases, email_recipients, email_attempts, email_deleted_counts FROM {app};
         GRANT UPDATE (ended_at) ON email_subscriptions TO {app};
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
    Ok(())
}

/// Quote one PostgreSQL identifier.
fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}
