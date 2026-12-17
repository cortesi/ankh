//! Read-only checks for an isolated deployment using the service's runtime
//! credentials.

use std::{env, time::Duration};

use ankh_db::Migration;
use tokio::time::timeout;
use tokio_postgres::{Client, Config, NoTls};
use uuid::Uuid;

/// Check the runtime grants, component versions, pause and designated operator.
/// Return only status, even when credentials or connection settings are
/// malformed.
pub async fn private_check(migration: Migration<'_>) -> bool {
    matches!(
        timeout(Duration::from_secs(10), probe(migration)).await,
        Ok(Some(true))
    )
}

/// The ECS Exec process gets the original task settings, not the entrypoint's
/// DATABASE_URL.
async fn probe(migration: Migration<'_>) -> Option<bool> {
    let operator = env::var("ANKH_OPERATOR_TEST_ID")
        .ok()?
        .parse::<Uuid>()
        .ok()?;
    let (mut client, connection) = Config::new()
        .host(&env::var("DB_HOST").ok()?)
        .port(
            env::var("DB_PORT")
                .unwrap_or_else(|_| "5432".to_owned())
                .parse()
                .ok()?,
        )
        .dbname(&env::var("DB_NAME").ok()?)
        .user(&env::var("DB_USER").ok()?)
        .password(env::var("DB_PASSWORD").ok()?)
        .connect(NoTls)
        .await
        .ok()?;
    let _connection = tokio::spawn(connection);
    let tx = client.transaction().await.ok()?;
    tx.batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .await
        .ok()?;
    migration.check_runtime(tx.client()).await.ok()?;
    let ready = deployment_ready(tx.client(), &migration, operator).await;
    tx.commit().await.ok()?;
    ready
}

/// Require the complete ledger, worker pause and designated operator.
async fn deployment_ready(
    client: &Client,
    migration: &Migration<'_>,
    operator: Uuid,
) -> Option<bool> {
    if !migration.is_current(client).await.ok()? {
        return Some(false);
    }
    client
        .query_one(
            "SELECT (SELECT paused FROM worker_control WHERE id = 1)
            AND EXISTS (SELECT FROM users WHERE id = $1 AND kind = 'operator_test'
                AND NOT waitlisted AND suspended_at IS NULL AND verified_at IS NOT NULL)",
            &[&operator],
        )
        .await
        .ok()?
        .try_get(0)
        .ok()
}

#[cfg(test)]
mod tests {
    use ankh_db::test_support::with_fresh_db;

    use super::{Migration, Uuid, deployment_ready};

    #[tokio::test]
    async fn require_exact_operator_pause_and_latest_versions() -> ankh_db::Result<()> {
        with_fresh_db(
            |_| async { Ok(()) },
            |fresh| async move {
                let db = fresh.get().await?;
                let client = db.client();
                client
                    .batch_execute(
                        "UPDATE worker_control SET paused=true;
                         WITH n AS (INSERT INTO namespaces(name,kind) VALUES('operator','user') RETURNING id)
                         INSERT INTO users(email,namespace_id,kind,verified_at)
                         SELECT 'operator@example.test',id,'operator_test',now() FROM n",
                    )
                    .await?;
                let migration=Migration::standalone(&[]);
                let id: Uuid = client.query_one("SELECT id FROM users", &[]).await?.get(0);
                let ready = || deployment_ready(client, &migration, id);
                assert_eq!(ready().await, Some(true));
                assert_ne!(
                    deployment_ready(client, &migration, Uuid::nil()).await,
                    Some(true)
                );
                for statement in [
                    "UPDATE users SET kind = 'person'",
                    "UPDATE users SET suspended_at = now()",
                    "UPDATE users SET waitlisted = true",
                    "UPDATE users SET verified_at = NULL",
                    "DELETE FROM worker_control",
                    "UPDATE worker_control SET paused = false",
                    "INSERT INTO schema_migrations(component,version,checksum) VALUES ('other',5,repeat('0',64))",
                    "DELETE FROM schema_migrations WHERE component='ankh' AND version=4",
                    "UPDATE schema_migrations SET checksum=repeat('0',64)",
                ] {
                    client.batch_execute("BEGIN").await?;
                    client.batch_execute(statement).await?;
                    assert_ne!(ready().await, Some(true), "{statement}");
                    client.batch_execute("ROLLBACK").await?;
                }
                Ok(())
            },
        )
        .await
    }
}
