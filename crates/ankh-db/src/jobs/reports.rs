//! Operator diagnostics omit targets and payloads.
use ankh_types::jobs::{AccountHealth, ActionHealth, Doctor, Job};
use chrono::{DateTime, Utc};
use tokio_postgres::{Client, Row};
use uuid::Uuid;

use crate::{ANKH_SCHEMA_VERSION, Result};

/// Select only operator-visible fields.
const REPORT: &str = "SELECT id,kind,extract(epoch FROM clock_timestamp()-created_at)::bigint,
    state,attempts,CASE WHEN state='queued' THEN next_attempt END,reason FROM worker_jobs";

/// Decode one redacted report.
fn report(row: &Row) -> Job {
    Job {
        id: row.get(0),
        kind: row.get(1),
        age_seconds: row.get(2),
        state: row.get(3),
        attempts: row.get(4),
        next_attempt: row
            .get::<_, Option<DateTime<Utc>>>(5)
            .map(|time| time.to_rfc3339()),
        reason: row.get(6),
    }
}

/// Prioritize unresolved work and bound the response.
pub async fn list(db: &Client) -> Result<Vec<Job>> {
    Ok(db
        .query(
            &format!(
                "{REPORT} ORDER BY state IN ('accepted','cancelled'),created_at DESC LIMIT 200"
            ),
            &[],
        )
        .await?
        .iter()
        .map(report)
        .collect())
}

/// Inspect an opaque scheduling ID.
pub async fn inspect(db: &Client, id: Uuid) -> Result<Option<Job>> {
    Ok(db
        .query_opt(&format!("{REPORT} WHERE id=$1"), &[&id])
        .await?
        .as_ref()
        .map(report))
}

/// Result of a periodic scheduler check. No payload leaves Postgres.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// No outstanding scheduler problem.
    Healthy,
    /// Maintenance is blocking new claims.
    Paused,
    /// An account or worker control setting is missing.
    MissingSettings,
    /// One or more workers failed to finish a lease on time.
    ExpiredLease,
    /// A ready job has waited more than one minute.
    Overdue,
}

/// Probe the partial queue and lease indexes independently of operator traffic.
/// Leave expensive session counts and historical summaries to the operator.
pub async fn progress(db: &Client) -> Result<Progress> {
    let row = db.query_one(
        "SELECT (SELECT paused FROM worker_control WHERE id=1),
         EXISTS(SELECT FROM ankh_settings WHERE id=1),
         EXISTS(SELECT FROM worker_jobs WHERE state='running' AND lease_until<=now()),
         EXISTS(SELECT FROM worker_jobs WHERE state='queued' AND next_attempt<now()-interval '1 minute')",
        &[],
    ).await?;
    Ok(match row.get::<_, Option<bool>>(0) {
        None => Progress::MissingSettings,
        _ if !row.get::<_, bool>(1) => Progress::MissingSettings,
        Some(true) => Progress::Paused,
        Some(false) if row.get(2) => Progress::ExpiredLease,
        Some(false) if row.get(3) => Progress::Overdue,
        Some(false) => Progress::Healthy,
    })
}

/// Group by catalog keys only. Missing targets remain visible as edge work.
/// Other products have no edge table, so the join is optional.
async fn actions(db: &Client, edge: bool) -> Result<Vec<ActionHealth>> {
    let (name, join) = if edge {
        (
            "CASE WHEN e.operation IN ('status','channel','member','sessions')
                THEN 'edge/'||e.operation ELSE j.kind END",
            "LEFT JOIN edge_outbox e ON j.kind='edge' AND e.id=j.target",
        )
    } else {
        ("j.kind", "")
    };
    let sql = format!("SELECT {name} AS action,
        count(*) FILTER(WHERE j.state='queued' AND j.next_attempt<now()-interval '1 minute') AS overdue,
        count(*) FILTER(WHERE j.state='running' AND j.lease_until<=now()) AS stuck,
        count(*) FILTER(WHERE j.state='quarantined') AS quarantined,
        count(*) FILTER(WHERE j.state='uncertain' OR
            (j.state='running' AND j.expires_at IS NOT NULL AND j.lease_until<=now())) AS uncertain
        FROM worker_jobs j {join}
        WHERE j.state IN ('quarantined','uncertain')
           OR (j.state='queued' AND j.next_attempt<now()-interval '1 minute')
           OR (j.state='running' AND j.lease_until<=now())
        GROUP BY 1 ORDER BY 1");
    Ok(db
        .query(&sql, &[])
        .await?
        .iter()
        .map(|row| ActionHealth {
            action: row.get(0),
            overdue: row.get(1),
            stuck: row.get(2),
            quarantined: row.get(3),
            uncertain: row.get(4),
        })
        .collect())
}

/// Include topic claims in health without authorizing their replay.
pub async fn doctor(db: &Client) -> Result<Doctor> {
    let row = db
        .query_one(
            "SELECT (SELECT paused FROM worker_control WHERE id=1),
          (SELECT count(*) FROM email_attempts WHERE outcome='in-flight' AND deadline<=now()),
          (SELECT max(version) FROM schema_migrations WHERE component='ankh'),
          NOT EXISTS(SELECT FROM ankh_settings WHERE id=1),
          (SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND expires_at>now()),
          (SELECT count(*) FROM device_sessions WHERE revoked_at IS NULL AND expires_at>now()),
          (SELECT extract(epoch FROM now()-min(created_at))::bigint FROM worker_jobs
              WHERE state IN ('queued','running') AND expires_at IS NOT NULL),
          CASE WHEN EXISTS(SELECT FROM schema_migrations WHERE component='restless') THEN 'restless'
               WHEN EXISTS(SELECT FROM schema_migrations WHERE component='verber') THEN 'verber'
               ELSE 'ankh' END,
          to_regclass('edge_outbox') IS NOT NULL",
            &[],
        )
        .await?;
    let pause: Option<bool> = row.get(0);
    let paused = pause.unwrap_or(true);
    let stale_topics: i64 = row.get(1);
    let mut actions = actions(db, row.get(8)).await?;
    let stalled = !paused && actions.iter().any(|a| a.overdue > 0 || a.stuck > 0);
    if stale_topics > 0 {
        actions.push(ActionHealth {
            action: "topic".into(),
            stuck: stale_topics,
            overdue: 0,
            quarantined: 0,
            uncertain: stale_topics,
        });
    }
    Ok(Doctor {
        paused,
        stuck: actions.iter().map(|a| a.stuck).sum(),
        overdue: actions.iter().map(|a| a.overdue).sum(),
        quarantined: actions.iter().map(|a| a.quarantined).sum(),
        uncertain: actions.iter().map(|a| a.uncertain).sum(),
        account: Some(AccountHealth {
            product: row.get(7),
            schema_version: row.get(2),
            expected_schema_version: ANKH_SCHEMA_VERSION,
            missing_settings: row.get(3),
            missing_worker_control: pause.is_none(),
            web_sessions: row.get(4),
            device_sessions: row.get(5),
            oldest_mail_seconds: row.get(6),
            stalled,
            actions,
        }),
        failures: None,
    })
}
