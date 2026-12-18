//! Shared leased work. Claims commit before I/O. Completion requires the lease.
mod mail;
mod reports;

use std::{result, time::Duration};

pub use mail::{Mail, Purpose, claim_mail, enqueue, enqueue_address, enqueue_provider_contact};
pub use reports::{Progress, doctor, inspect, list, progress};
use tokio_postgres::{Client, Transaction};
use uuid::Uuid;

use crate::Result;

/// Product handlers own their payload and deduplication identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Restless edge update.
    Edge,
    /// Restless sample cleanup.
    Sample,
}

impl Kind {
    /// Persistent scheduler key.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::Sample => "sample",
        }
    }
}

/// Classification of a single committed attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Accepted by the provider or completed locally.
    Accepted,
    /// An explicit temporary failure permits another attempt.
    Retry,
    /// A permanent failure requires operator attention.
    Failed,
    /// The target no longer qualifies.
    Cancelled,
    /// Submission may have succeeded. Never automatically retry.
    Uncertain,
}

/// One attempt. Only its claimant may complete it.
pub struct Lease {
    /// Opaque job identifier.
    pub id: Uuid,
    /// Product outbox key or account reference.
    pub target: Uuid,
    /// Unique claim token.
    token: Uuid,
}

/// Add work atomically with the target revision.
pub async fn schedule(tx: &Transaction<'_>, kind: Kind, target: Uuid) -> Result<()> {
    schedule_at(tx, kind, target, Duration::ZERO).await
}

/// Schedule the first check after a staging or reconciliation delay.
pub async fn schedule_at(
    tx: &Transaction<'_>,
    kind: Kind,
    target: Uuid,
    delay: Duration,
) -> Result<()> {
    let millis = i64::try_from(delay.as_millis()).unwrap_or(i64::MAX);
    tx.execute(
        "INSERT INTO worker_jobs(kind,target,next_attempt)
      VALUES($1,$2,clock_timestamp()+$3::bigint*interval '1 millisecond')
      ON CONFLICT DO NOTHING",
        &[&kind.key(), &target, &millis],
    )
    .await?;
    Ok(())
}

/// This lock conflicts with the maintenance update, including across replicas.
pub(crate) async fn enabled(tx: &Transaction<'_>) -> result::Result<bool, tokio_postgres::Error> {
    Ok(tx
        .query_opt(
            "SELECT paused FROM worker_control WHERE id=1 FOR SHARE",
            &[],
        )
        .await?
        .is_some_and(|row| !row.get::<_, bool>(0)))
}

/// Reserve one unit in a durable hour window, rolling back with the claim.
pub(crate) async fn budget(
    tx: &Transaction<'_>,
    bucket: &str,
    limit: i32,
) -> result::Result<bool, tokio_postgres::Error> {
    Ok(tx
        .query_opt(
            "INSERT INTO mail_budget AS b(bucket,used) VALUES($1,1)
      ON CONFLICT(bucket) DO UPDATE SET
          started_at=CASE WHEN b.started_at<=statement_timestamp()-interval '1 hour'
                     THEN statement_timestamp() ELSE b.started_at END,
          used=CASE WHEN b.started_at<=statement_timestamp()-interval '1 hour'
                     THEN 1 ELSE b.used+1 END
      WHERE b.used<$2 OR b.started_at<=statement_timestamp()-interval '1 hour'
      RETURNING used",
            &[&bucket, &limit],
        )
        .await?
        .is_some())
}

/// Select and lease one product job. Recheck handler eligibility before commit.
/// The caller chooses whether an expired lease can safely run again.
pub async fn claim(tx: &Transaction<'_>, kind: Kind, replay: bool) -> Result<Option<Lease>> {
    if !enabled(tx).await? {
        return Ok(None);
    }
    tx.execute(
        "UPDATE worker_jobs SET lease=NULL,lease_until=NULL,
      state=CASE WHEN NOT $2 THEN 'uncertain' ELSE 'quarantined' END,reason='expired lease'
      WHERE kind=$1 AND state='running' AND lease_until<=clock_timestamp()
          AND (NOT $2 OR attempts>=6)",
        &[&kind.key(), &replay],
    )
    .await?;
    let Some(row) = tx
        .query_opt(
            "SELECT id FROM worker_jobs WHERE kind=$1 AND
      ((state='queued' AND next_attempt<=clock_timestamp() AND attempts<8)
       OR ($2 AND state='running' AND lease_until<=clock_timestamp() AND attempts<6))
      ORDER BY next_attempt,id LIMIT 1 FOR UPDATE SKIP LOCKED",
            &[&kind.key(), &replay],
        )
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(lease(tx, row.get(0)).await?))
}

/// Lock a quarantined product job before the handler rechecks its target.
/// Reserve two of the eight possible attempts for explicit operator retries.
pub async fn retry_target(tx: &Transaction<'_>, kind: Kind, id: Uuid) -> Result<Option<Uuid>> {
    if !enabled(tx).await? {
        return Ok(None);
    }
    Ok(tx
        .query_opt(
            "SELECT target FROM worker_jobs WHERE id=$1 AND kind=$2
      AND state='quarantined' AND attempts<8 AND next_attempt<=clock_timestamp()
      FOR UPDATE",
            &[&id, &kind.key()],
        )
        .await?
        .map(|row| row.get(0)))
}

/// Persist the retry authorization and its audit record together.
pub async fn retry(tx: &Transaction<'_>, id: Uuid, actor: Uuid, eligible: bool) -> Result<bool> {
    let queued = eligible
        && tx
            .execute(
                "UPDATE worker_jobs SET state='queued',reason=NULL
        WHERE id=$1 AND state='quarantined' AND attempts<8 AND expires_at IS NULL
        AND next_attempt<=clock_timestamp()",
                &[&id],
            )
            .await?
            == 1;
    let action = if queued {
        "jobs.retry"
    } else {
        "jobs.retry.denied"
    };
    tx.execute(
        "INSERT INTO account_audit(request_id,actor_id,action) VALUES($1,$2,$3)",
        &[&id, &actor, &action],
    )
    .await?;
    Ok(queued)
}

/// Install a new lease, invalidating any previous claimant.
async fn lease(tx: &Transaction<'_>, id: Uuid) -> Result<Lease> {
    let row = tx
        .query_one(
            "UPDATE worker_jobs SET attempts=attempts+1,
        lease=gen_random_uuid(),lease_until=clock_timestamp()+interval '120 seconds',
        state='running',reason=NULL WHERE id=$1 AND attempts<8 RETURNING lease,target",
            &[&id],
        )
        .await?;
    Ok(Lease {
        id,
        target: row.get(1),
        token: row.get(0),
    })
}

/// Ignore completion after expiration or reassignment.
pub async fn finish(db: &Client, lease: &Lease, outcome: Outcome) -> Result<bool> {
    let (state, reason) = match outcome {
        Outcome::Accepted => ("accepted", None),
        Outcome::Retry => ("queued", Some("temporary refusal")),
        Outcome::Cancelled => ("cancelled", Some("stale")),
        Outcome::Failed => ("quarantined", Some("failed")),
        Outcome::Uncertain => ("uncertain", Some("unknown result")),
    };
    Ok(db
        .execute(
            "UPDATE worker_jobs SET lease=NULL,lease_until=NULL,
        state=CASE WHEN $3='queued' AND superseded THEN 'cancelled'
                   WHEN $3='queued' AND attempts>=6 THEN 'quarantined' ELSE $3 END,
        reason=CASE WHEN $3='queued' AND superseded THEN 'superseded'
                    WHEN $3='queued' AND attempts>=6 THEN 'attempt limit' ELSE $4 END,
        destination=CASE WHEN $3='queued' AND attempts<6 AND NOT superseded THEN destination END,
        next_attempt=clock_timestamp() + (1 << attempts)*interval '1 second'
        WHERE id=$1 AND lease=$2 AND state='running' AND lease_until>clock_timestamp()",
            &[&lease.id, &lease.token, &state, &reason],
        )
        .await?
        == 1)
}

/// Reclaim a bounded number of expired credentials per table. The worker
/// pause lock covers all deletes. A busy login or grant never waits for a
/// sweep.
pub async fn expire(client: &mut Client) -> Result<u64> {
    let tx = client.transaction().await?;
    if !enabled(&tx).await? {
        return Ok(0);
    }
    let mut count = 0;
    for table in [
        "sessions",
        "device_sessions",
        "device_auth_grants",
        "pending_actions",
        "provider_flows",
        "provider_invitations",
        "pending_recovery_codes",
        "recovery_attempts",
        "recovery_tickets",
        "sysadmin_tokens",
        "tokens",
        "org_invites",
    ] {
        // Both uses of ctid are inside a single statement on a locked row.
        let sql = format!(
            "DELETE FROM {table} WHERE ctid IN (
              SELECT ctid FROM {table} WHERE expires_at <= statement_timestamp()
              ORDER BY expires_at LIMIT 128 FOR UPDATE SKIP LOCKED
          )"
        );
        count += tx.execute(&sql, &[]).await?;
    }
    tx.commit().await?;
    Ok(count)
}
