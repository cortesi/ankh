//! A task-local Unix socket for ECS Exec. Restrict it to the service UID
//! and root. No HTTP route, proxy, second database pool or credentials in
//! the operator response.

use std::{
    env,
    fs::{self, Permissions},
    io,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::Duration,
};

use ankh_db::Migration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};
use tokio_postgres::{Client, IsolationLevel};
use uuid::Uuid;

use crate::{
    AnkhWebState,
    lifecycle::{Fault, LIMIT},
};

/// Allow a fresh check to follow a periodic probe already using the pool.
const DEADLINE: Duration = Duration::from_secs(18);

/// Fixed length and finite modes keep requests bounded.
#[derive(Serialize, Deserialize)]
struct Request {
    /// Expected worker mode or a local status request.
    mode: String,
    /// The operator selected by the authenticated execution environment.
    operator: Uuid,
}

/// Use a distinct path for each process in a local rehearsal.
fn path() -> PathBuf {
    env::var_os("ANKH_PRIVATE_SOCKET")
        .map_or_else(|| PathBuf::from("/tmp/ankh-private.sock"), PathBuf::from)
}

/// Ask this task for a fresh release check. Require `ok == true` and match
/// the descriptor and product fields to the release record. Use `live`,
/// `paused`, or `staged`. The `status` mode reports only local activity.
pub async fn private_report(mode: &str) -> Option<Value> {
    let request = Request {
        mode: mode.into(),
        operator: env::var("ANKH_OPERATOR_TEST_ID").ok()?.parse().ok()?,
    };
    exchange(path(), &request).await
}

/// The client closes its write half to mark the end of the request.
async fn exchange(path: PathBuf, request: &Request) -> Option<Value> {
    timeout(DEADLINE, async {
        let mut socket = UnixStream::connect(path).await.ok()?;
        socket
            .write_all(&serde_json::to_vec(request).ok()?)
            .await
            .ok()?;
        socket.shutdown().await.ok()?;
        let mut bytes = Vec::new();
        socket.take(1_048_576).read_to_end(&mut bytes).await.ok()?;
        serde_json::from_slice(&bytes).ok()
    })
    .await
    .ok()?
}

/// Bind before starting workers. Never unlink another process's socket.
pub fn serve(
    state: &AnkhWebState,
    migration: Migration<'static>,
    descriptor: Value,
    product: impl Fn() -> Value + Send + Sync + 'static,
) -> io::Result<()> {
    serve_at(state, migration, descriptor, product, path())
}

/// Use an isolated path per test or deployment.
fn serve_at(
    state: &AnkhWebState,
    migration: Migration<'static>,
    descriptor: Value,
    product: impl Fn() -> Value + Send + Sync + 'static,
    path: PathBuf,
) -> io::Result<()> {
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    state.lifecycle.manage();
    let server = state.clone();
    let service = async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let exchange = async {
                let mut bytes = Vec::new();
                if (&mut socket)
                    .take(256)
                    .read_to_end(&mut bytes)
                    .await
                    .is_err()
                {
                    return;
                }
                let Ok(request) = serde_json::from_slice::<Request>(&bytes) else {
                    return;
                };
                let mut response = report(&server, &migration, &request).await;
                response["descriptor"] = descriptor.clone();
                response["product"] = product();
                response["drain"] = json!(server.drain_status());
                if let Ok(bytes) = serde_json::to_vec(&response)
                    && let Err(error) = socket.write_all(&bytes).await
                {
                    tracing::debug!(%error, "private check client disconnected");
                }
            };
            if timeout(DEADLINE, exchange).await.is_err() {
                tracing::warn!("private check exceeded its deadline");
            }
        }
    };
    let closing = state.private_shutdown.clone();
    drop(state.private_tasks.spawn(async move {
        tokio::select! {
            () = closing.cancelled() => {},
            () = service => tracing::warn!("private listener stopped"),
        }
        if let Err(error) = fs::remove_file(path) {
            tracing::warn!(%error, "private socket cleanup failed");
        }
    }));
    Ok(())
}

/// Pin any configured operator. In a disposable smoke test the operator can
/// be created after startup and passed in by the task-local command.
pub fn configured() -> Result<Option<Uuid>, Fault> {
    env::var_os("ANKH_OPERATOR_TEST_ID")
        .map(|id| {
            id.to_str()
                .and_then(|s| s.parse().ok())
                .ok_or(Fault::Mismatch)
        })
        .transpose()
}

/// Reject an inactive configured operator before activation.
pub async fn check_operator(
    client: &Client,
    pin: Result<Option<Uuid>, Fault>,
) -> Result<(), Fault> {
    if let Some(id) = pin?
        && !operator_status(client, id).await?.1
    {
        return Err(Fault::Mismatch);
    }
    Ok(())
}

/// Check claims and identity in one statement. A missing control fails closed.
async fn operator_status(client: &Client, operator: Uuid) -> Result<(bool, bool), Fault> {
    let row = client
        .query_opt(
            "SELECT paused, EXISTS (SELECT FROM users WHERE id = $1 AND kind = 'operator_test'
        AND NOT waitlisted AND suspended_at IS NULL AND verified_at IS NOT NULL)
        FROM worker_control WHERE id = 1",
            &[&operator],
        )
        .await
        .map_err(ankh_db::Error::from)?
        .ok_or(Fault::Mismatch)?;
    Ok((row.get(0), row.get(1)))
}

/// A private approval always uses a fresh, consistent view on the application
/// pool.
async fn snapshot(
    state: &AnkhWebState,
    migration: &Migration<'_>,
    operator: Uuid,
) -> Result<(bool, bool, Value), Fault> {
    let mut db = state.db_pool().get().await?;
    let tx = db
        .client_mut()
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(ankh_db::Error::from)?;
    tx.batch_execute("SET LOCAL search_path=public,pg_temp")
        .await
        .map_err(ankh_db::Error::from)?;
    migration.verify_runtime_in(tx.client()).await?;
    let (paused, valid) = operator_status(tx.client(), operator).await?;
    let ledger = migration.ledger(tx.client()).await?;
    tx.commit().await.map_err(ankh_db::Error::from)?;
    Ok((paused, valid, ledger))
}

/// Never use cached health to authorize a release.
async fn report(state: &AnkhWebState, migration: &Migration<'_>, request: &Request) -> Value {
    let mode = request.mode.as_str();
    let mut response = json!({"ok":false,"mode":mode});
    let Ok(pin) = state.lifecycle.operator else {
        return response;
    };
    if pin.is_some_and(|id| id != request.operator) {
        return response;
    }
    if mode == "status" {
        response["ok"] = json!(true);
        return response;
    }
    if !matches!(mode, "paused" | "live" | "staged") {
        return response;
    }
    let _serial = state.lifecycle.serial.lock().await;
    let result = timeout(LIMIT, snapshot(state, migration, request.operator))
        .await
        .unwrap_or(Err(Fault::Unavailable));
    match result {
        Ok((paused, valid, ledger)) => {
            // The role and ledger passed. Operator eligibility is a separate
            // condition for approving this release.
            state.lifecycle.record(None);
            let status = state.drain_status();
            let expected = match mode {
                "live" => !paused && state.is_ready() && status.workers == state.handlers.len() + 1,
                "paused" => paused,
                _ => !state.is_ready() && status.idle() && status.workers == 0,
            };
            response["ok"] = json!(valid && !status.draining && expected);
            response["worker_paused"] = json!(paused);
            response["ledger"] = ledger;
        }
        Err(fault) => state.lifecycle.record(Some(fault)),
    }
    response
}
#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use ankh_db::test_support::with_fresh_db;
    use ankh_mail::{MailBranding, MailCatalog, PublicBaseUrl, RecordingMailer};
    use serde_json::json;

    use super::{Client, Migration, Request, Uuid, exchange, operator_status, serve_at};
    use crate::{AnkhWebState, MailState};

    async fn deployment_ready(
        client: &Client,
        migration: &Migration<'_>,
        operator: Uuid,
    ) -> Option<bool> {
        if !migration.schema_ready(client).await.ok()? {
            return Some(false);
        }
        let (paused, valid) = operator_status(client, operator).await.ok()?;
        Some(paused && valid)
    }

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

    #[tokio::test]
    async fn private_socket_uses_application_role_and_fresh_ledger() -> ankh_db::Result<()> {
        with_fresh_db(|_| async { Ok(()) }, |fresh| async move {
            let mut db = fresh.get().await?;
            let role = format!("probe_{}", Uuid::new_v4().simple());
            let client = db.client_mut();
            client.batch_execute(&format!("CREATE ROLE {role}")).await?;
            Migration::standalone(&[]).runtime(&role, false).run(client).await?;
            let operator = Uuid::new_v4();
            client.execute(
                "WITH n AS (INSERT INTO namespaces(name,kind) VALUES('operator','user') RETURNING id)
                INSERT INTO users(id,email,namespace_id,kind,verified_at)
                SELECT $1,'operator@example.test',id,'operator_test',now() FROM n", &[&operator]
            ).await?;
            client.batch_execute(&format!("UPDATE worker_control SET paused=true; SET ROLE {role}")).await?;
            // The fixture has one connection. Every socket request must reuse
            // this session and must honor its restricted role.
            drop(db);
            let brand = MailBranding::new("Test", PublicBaseUrl::new("https://example.test").unwrap(), "no-reply@example.test", "help@example.test");
            let mut state = AnkhWebState::new(fresh.pool().clone(), MailState::new(RecordingMailer::new(), MailCatalog::shared(), brand));
            state.lifecycle.operator = Ok(Some(operator));
            let path = PathBuf::from(format!("/tmp/{role}.sock"));
            let migration = Migration::standalone(&[]);
            serve_at(&state, migration.clone(), json!({"revision":"fixture"}), || json!({"ok":true}), path.clone()).unwrap();
            let probe = async |mode: &str| {
                exchange(path.clone(), &Request {mode: mode.into(), operator}).await.unwrap()
            };
            assert_eq!(probe("staged").await["ok"], true);
            assert!(!state.is_ready());
            let paused = probe("paused").await;
            assert_eq!(paused["ok"], true);
            assert_eq!(paused["descriptor"]["revision"], "fixture");
            assert_eq!(probe("live").await["ok"], false);
            let suspend = async |paused: bool| -> ankh_db::Result<()> {
                let db = fresh.get().await?;
                db.client().execute("UPDATE users SET waitlisted=$1 WHERE id=$2", &[&paused,&operator]).await?;
                Ok(())
            };
            suspend(true).await?;
            assert!(!state.activate(migration.clone(), false).await);
            suspend(false).await?;
            assert!(state.activate(migration.clone(), false).await);
            assert!(state.is_ready());
            suspend(true).await?;
            let refreshed = state.lifecycle.refresh(fresh.pool(), &migration, false).await;
            let rejected = probe("paused").await;
            let stays_ready = state.is_ready() && state.lifecycle.claim().is_some();
            suspend(false).await?;
            fresh.get().await?.client().batch_execute(&format!(
                "RESET ROLE; UPDATE schema_migrations SET checksum=repeat('0',64); SET ROLE {role}"
            )).await?;
            assert_eq!(probe("paused").await["ok"], false);
            assert!(!state.is_ready());
            state.begin_drain();
            assert_eq!(probe("status").await["drain"]["draining"], true);
            state.drain_updates().await;
            assert!(!path.exists());
            fresh.get().await?.client().batch_execute(&format!(
                "RESET ROLE; DROP OWNED BY {role}; DROP ROLE {role}"
            )).await?;
            assert_eq!(rejected["ok"], false);
            assert!(refreshed && stays_ready, "inactive test operator withdrew a serving instance");
            Ok(())
        }).await
    }
}
