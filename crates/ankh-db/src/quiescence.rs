//! Durable product quiescence. Each product has its own database.
//!
//! Enroll every writer before using the operator commands. Do not remove
//! missing writers on a timeout. Independently fence the process and reconcile
//! its leases and external effects before an operator retires it.

use tokio_postgres::{Client, IsolationLevel, Row, Transaction};
use uuid::Uuid;

use crate::{Error, Result};

/// Durable state read before a process starts work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Control {
    /// Changes on both pause and resume.
    pub generation: i64,
    /// Block all new work while true.
    pub paused: bool,
    /// Operator request identifier retained for retries after a lost response.
    pub operation: Option<Uuid>,
}

/// One snapshot for the operator. A paused product still needs independent
/// checks for unresolved deliveries, leases and product resources.
#[derive(Debug)]
pub struct Status {
    /// Requested product state.
    pub control: Control,
    /// All registered processes, including disconnected ones.
    pub writers: Vec<Uuid>,
    /// Processes that have yet to acknowledge the active pause.
    pub missing: Vec<Uuid>,
}

/// Decode the same fields for both reads and transitions.
fn control(row: &Row) -> Control {
    Control {
        generation: row.get("generation"),
        paused: row.get("paused"),
        operation: row.get("operation"),
    }
}

/// Make control conflicts distinct from transient PostgreSQL failures.
fn refused(reason: &str) -> Error {
    Error::PermissionDenied(format!("quiescence: {reason}"))
}

/// Read control and membership in the same statement.
pub async fn status(client: &Client) -> Result<Status> {
    let row = client
        .query_one(
            "SELECT q.generation,q.operation,q.paused,
           ARRAY(SELECT writer FROM ankh_writers ORDER BY writer) AS writers,
           ARRAY(SELECT writer FROM ankh_writers
                 WHERE q.paused AND acknowledged IS DISTINCT FROM q.generation ORDER BY writer) AS missing
         FROM ankh_quiescence q WHERE id=1",
            &[],
        )
        .await?;
    Ok(Status {
        control: control(&row),
        writers: row.get("writers"),
        missing: row.get("missing"),
    })
}

/// Serialize registration, retirement and acknowledgements against transitions.
/// The next statement takes a fresh snapshot after waiting for this lock.
async fn lock(tx: &Transaction<'_>) -> Result<Control> {
    Ok(control(
        &tx.query_one("SELECT * FROM ankh_quiescence WHERE id=1 FOR UPDATE", &[])
            .await?,
    ))
}

/// Register one fresh process identity before allowing any traffic or claims.
pub async fn register(client: &mut Client, writer: Uuid) -> Result<Control> {
    let tx = client.transaction().await?;
    let current = lock(&tx).await?;
    tx.execute("INSERT INTO ankh_writers(writer) VALUES ($1)", &[&writer])
        .await?;
    tx.commit().await?;
    Ok(current)
}

/// Read the current request for an enrolled writer.
pub async fn observe(client: &Client, writer: Uuid) -> Result<Control> {
    let row = client
        .query_opt(
            "SELECT q.* FROM ankh_quiescence q JOIN ankh_writers w ON w.writer=$1 WHERE q.id=1",
            &[&writer],
        )
        .await?
        .ok_or_else(|| refused("writer registration or control missing"))?;
    Ok(control(&row))
}

/// Record a drained writer. Keep admission closed until a later resume.
pub async fn acknowledge(client: &mut Client, writer: Uuid, generation: i64) -> Result<()> {
    let tx = client.transaction().await?;
    let current = lock(&tx).await?;
    if !current.paused || current.generation != generation {
        return Err(refused("stale acknowledgement"));
    }
    tx.query_one(
        "UPDATE ankh_writers SET acknowledged=$2 WHERE writer=$1 RETURNING writer",
        &[&writer, &generation],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Remove a permanently drained writer. A lost connection alone is
/// insufficient.
pub async fn retire(client: &mut Client, writer: Uuid) -> Result<()> {
    let tx = client.transaction().await?;
    lock(&tx).await?;
    tx.execute("DELETE FROM ankh_writers WHERE writer=$1", &[&writer])
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Request a pause as the database operator. Reuse the operation ID and
/// original expected generation when retrying the same request.
pub async fn pause(client: &mut Client, expected: i64, operation: Uuid) -> Result<Control> {
    change(client, expected, operation, None).await
}

/// Restore only this operation's worker pause after fresh external checks.
/// Supply the exact process IDs that passed those checks. An acknowledged
/// replacement still needs verification before it can serve traffic.
pub async fn resume(
    client: &mut Client,
    expected: i64,
    operation: Uuid,
    verified: &[Uuid],
) -> Result<Control> {
    if verified.is_empty() {
        return Err(refused("no verified writers"));
    }
    change(client, expected, operation, Some(verified)).await
}

/// Change both controls in one transaction and retain the last request ID.
async fn change(
    client: &mut Client,
    expected: i64,
    operation: Uuid,
    verified: Option<&[Uuid]>,
) -> Result<Control> {
    let paused = verified.is_none();
    // Include writers that committed while this transition waited for the lock.
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .await?;
    let current = lock(&tx).await?;
    if current.operation == Some(operation)
        && current.paused == paused
        && expected.checked_add(1) == Some(current.generation)
    {
        tx.commit().await?;
        return Ok(current);
    }
    let same_operation = current.operation == Some(operation);
    let valid_transition = if paused {
        !current.paused && !same_operation
    } else {
        current.paused && same_operation
    };
    if current.generation != expected || !valid_transition {
        return Err(refused("stale generation or wrong operation"));
    }
    let workers = tx
        .query_one(
            "SELECT paused FROM worker_control WHERE id=1 FOR UPDATE",
            &[],
        )
        .await?
        .get::<_, bool>(0);
    if let Some(verified) = verified {
        let cohort = status(tx.client()).await?;
        let mut checked = verified.to_vec();
        checked.sort_unstable();
        if !workers || !cohort.missing.is_empty() || cohort.writers != checked {
            return Err(refused(
                "worker pause, membership or acknowledgements changed",
            ));
        }
    }
    let prior = if paused {
        workers
    } else {
        tx.query_one(
            "SELECT prior_worker_pause FROM ankh_quiescence WHERE id=1",
            &[],
        )
        .await?
        .try_get(0)?
    };
    tx.execute(
        "UPDATE worker_control SET paused=$1 WHERE id=1",
        &[&(paused || prior)],
    )
    .await?;
    let row = tx
        .query_one(
            "UPDATE ankh_quiescence SET generation=generation+1,paused=$1,operation=$2,
         prior_worker_pause=$3 WHERE id=1 RETURNING *",
            &[&paused, &operation, &paused.then_some(prior)],
        )
        .await?;
    tx.commit().await?;
    Ok(control(&row))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;
    use tokio_postgres::{Config, NoTls};
    use uuid::Uuid;

    use super::{acknowledge, lock, observe, pause, register, resume, retire, status};
    use crate::{
        Migration, Result,
        test_support::{default_postgres_port, with_fresh_db},
    };

    /// A controller that starts before registration commits must see the
    /// writer after acquiring the transition lock, even on a server whose
    /// default isolation level keeps an older snapshot.
    #[tokio::test]
    async fn resume_waits_for_concurrent_registration() -> Result<()> {
        with_fresh_db(
            |_| async { Ok(()) },
            |fresh| async move {
                let mut db = fresh.get().await?;
                let client = db.client_mut();
                Migration::standalone(&[])
                    .with_quiescence()
                    .run(client)
                    .await?;
                let operation = Uuid::new_v4();
                let existing = Uuid::new_v4();
                register(client, existing).await?;
                pause(client, 0, operation).await?;
                acknowledge(client, existing, 1).await?;

                let (mut controller, connection) = Config::new()
                    .host("localhost")
                    .port(default_postgres_port())
                    .dbname(fresh.database_name())
                    .connect(NoTls)
                    .await?;
                tokio::spawn(connection);
                controller
                    .batch_execute("SET default_transaction_isolation='repeatable read'")
                    .await?;
                let pid: i32 = controller
                    .query_one("SELECT pg_backend_pid()", &[])
                    .await?
                    .get(0);
                let writer = Uuid::new_v4();
                let tx = client.transaction().await?;
                assert!(lock(&tx).await?.paused);
                tx.execute("INSERT INTO ankh_writers(writer) VALUES ($1)", &[&writer])
                    .await?;

                let release = async {
                    loop {
                        if tx
                            .query_one("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", &[&pid])
                            .await?
                            .get::<_, bool>(0)
                        {
                            break;
                        }
                    }
                    tx.commit().await
                };
                let checked = [existing];
                let (resumed, committed) = timeout(Duration::from_secs(5), async {
                    tokio::join!(resume(&mut controller, 1, operation, &checked), release)
                })
                .await
                .expect("controller waited on enrollment");
                committed?;
                assert!(resumed.is_err());
                assert_eq!(status(client).await?.missing, [writer]);
                acknowledge(client, writer, 1).await?;
                assert!(
                    !resume(&mut controller, 1, operation, &[existing, writer])
                        .await?
                        .paused
                );
                Ok(())
            },
        )
        .await
    }

    #[tokio::test]
    async fn disconnected_writer_and_new_instance_block_resume_across_restart() -> Result<()> {
        with_fresh_db(
            |_| async { Ok(()) },
            |fresh| async move {
                let mut db = fresh.get().await?;
                let client = db.client_mut();
                Migration::standalone(&[])
                    .with_quiescence()
                    .run(client)
                    .await?;
                let first = Uuid::new_v4();
                let lost = Uuid::new_v4();
                let operation = Uuid::new_v4();
                assert!(!register(client, first).await?.paused);
                register(client, lost).await?;
                let paused = pause(client, 0, operation).await?;
                assert_eq!(paused, observe(client, first).await?);
                acknowledge(client, first, 1).await?;
                drop(db);

                let mut restarted = fresh.get().await?;
                let client = restarted.client_mut();
                assert_eq!(paused, pause(client, 0, operation).await?);
                assert_eq!(status(client).await?.missing, [lost]);
                assert!(resume(client, 1, operation, &[first, lost]).await.is_err());
                let new = Uuid::new_v4();
                assert_eq!(register(client, new).await?, paused);
                retire(client, lost).await?;
                assert_eq!(status(client).await?.missing, [new]);
                assert!(resume(client, 1, operation, &[first, new]).await.is_err());
                acknowledge(client, new, 1).await?;
                acknowledge(client, new, 1).await?;
                assert!(
                    resume(client, 1, Uuid::new_v4(), &[first, new])
                        .await
                        .is_err()
                );
                assert!(resume(client, 1, operation, &[first]).await.is_err());
                assert!(resume(client, 1, operation, &[first, lost]).await.is_err());
                assert!(resume(client, 1, operation, &[]).await.is_err());
                let active = resume(client, 1, operation, &[first, new]).await?;
                assert_eq!(active, resume(client, 1, operation, &[first, new]).await?);
                assert!(!active.paused);
                assert!(
                    !client
                        .query_one("SELECT paused FROM worker_control", &[])
                        .await?
                        .get::<_, bool>(0)
                );

                client
                    .execute("UPDATE worker_control SET paused=true", &[])
                    .await?;
                let next = Uuid::new_v4();
                pause(client, 2, next).await?;
                assert!(pause(client, 0, operation).await.is_err());
                assert!(resume(client, 1, operation, &[first, new]).await.is_err());
                assert!(acknowledge(client, first, 1).await.is_err());
                assert!(acknowledge(client, lost, 3).await.is_err());
                assert_eq!(status(client).await?.missing.len(), 2);
                acknowledge(client, first, 3).await?;
                acknowledge(client, new, 3).await?;
                resume(client, 3, next, &[first, new]).await?;
                assert!(
                    client
                        .query_one("SELECT paused FROM worker_control", &[])
                        .await?
                        .get::<_, bool>(0)
                );
                Ok(())
            },
        )
        .await
    }
}
