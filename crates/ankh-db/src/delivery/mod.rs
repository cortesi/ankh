//! Transactional dispatch of frozen releases.
//!
//! Control serializes rate reservations and mode changes. Release locks
//! serialize transitions from draft to confirmed or discarded and from
//! confirmed to cancelled. Acquire these locks after topic locks and before
//! user, subscription, recipient and attempt locks. Keep release keys stable so
//! deletion can record anonymous counts under a key-share lock.
//!
//! A committed claim is the only authorization to submit. The caller owns
//! submission and completion through shutdown. A lost result leaves the
//! attempt open for late evidence, never for automatic resubmission.

mod claims;
mod results;
mod review;
pub use review::{Review, Selection, confirm, dry_run};
#[cfg(test)]
mod tests;

pub use claims::{Claim, Mail, Request, claim};
pub use results::{Decision, Outcome, finish, resolve};
use tokio_postgres::{Client, Row, Transaction};
use uuid::Uuid;

use crate::jobs;

/// Dispatch refusal or storage failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Database operation failed.
    #[error("database operation failed")]
    Database(#[from] tokio_postgres::Error),
    /// Invalid operation parameters.
    #[error("invalid input")]
    Invalid,
    /// No surviving record.
    #[error("missing record")]
    Missing,
    /// State or evidence does not permit this transition.
    #[error("conflicting operation")]
    Conflict,
    /// Catalog, transport settings or mode block sending.
    #[error("sending disabled")]
    Disabled,
    /// Control revision changed.
    #[error("stale control revision")]
    Revision,
    /// Maintenance stops both test and subscriber claims.
    #[error("workers paused")]
    Paused,
    /// Hard volume ceiling. Pacing limits use a waiting step instead.
    #[error("mail budget exhausted")]
    Budget,
    /// No further attempt is allowed.
    #[error("attempt limit reached")]
    Exhausted,
    /// A release already reserves this key.
    #[error("existing release {0}")]
    Existing(Uuid),
}

/// Application configuration for each new submission.
#[derive(Clone)]
pub struct Settings {
    /// Destination for direct tests only.
    pub test_user: Option<Uuid>,
    /// Configured sender.
    pub sender: String,
    /// Shared rate limit.
    pub min_interval_ms: i64,
    /// Includes the first submission.
    pub max_attempts: i32,
    /// Time until an open attempt appears as unknown.
    pub deadline_secs: i32,
}

/// Approved content and audience filter.
pub struct Draft<'a> {
    /// Catalog key.
    pub topic: &'a str,
    /// Product release key.
    pub key: &'a str,
    /// Validated subject.
    pub subject: &'a str,
    /// Original source.
    pub markdown: &'a str,
    /// Rendered plain text with placeholders.
    pub text_template: &'a str,
    /// Rendered HTML with placeholders.
    pub html_template: &'a str,
    /// Sender at preview.
    pub sender: &'a str,
    /// Current label used to render the templates.
    pub label: &'a str,
    /// Freeze no live recipients for a marked account notice check.
    pub test_only: bool,
    /// Only replace this exact draft.
    pub replace: Option<Uuid>,
}

/// Authorization for subsequent single-recipient steps.
pub struct Confirmation {
    /// Control revision required on each step.
    pub revision: i64,
    /// Recipients lost at confirmation, including deletions.
    pub skipped: i64,
    /// Confirmation discarded an empty draft.
    pub empty: bool,
}

/// Change mode only at the supplied revision. Preserve the rate clock.
pub async fn set_mode(
    db: &mut Client,
    actor: Uuid,
    mode: &str,
    revision: i64,
) -> Result<i64, Error> {
    if !matches!(mode, "off" | "test" | "live") || revision < 0 {
        return Err(Error::Invalid);
    }
    let row = if revision == 0 {
        db.query_opt(
            "INSERT INTO email_dispatch_control(mode, revision, actor_id)
             VALUES($1,1, $2)
             ON CONFLICT DO NOTHING RETURNING revision",
            &[&mode, &actor],
        )
        .await?
    } else {
        db.query_opt(
            "UPDATE email_dispatch_control SET mode=$1, actor_id=$2,
             changed_at=clock_timestamp(), revision=revision+1 WHERE singleton
             AND revision=$3
             RETURNING revision",
            &[&mode, &actor, &revision],
        )
        .await?
    };
    Ok(row.ok_or(Error::Revision)?.get(0))
}

/// Serialize mode changes with tests, confirmations and subscriber claims.
async fn control(tx: &Transaction<'_>, test: bool, expected: Option<i64>) -> Result<i64, Error> {
    if !jobs::enabled(tx).await? {
        return Err(Error::Paused);
    }
    let row = tx
        .query_opt(
            "SELECT mode, revision FROM email_dispatch_control WHERE singleton
             FOR NO KEY UPDATE",
            &[],
        )
        .await?
        .ok_or(Error::Disabled)?;
    let revision = row.get(1);
    if expected.is_some_and(|v| v != revision) {
        return Err(Error::Revision);
    }
    match row.get(0) {
        "live" => Ok(revision),
        "test" if test => Ok(revision),
        _ => Err(Error::Disabled),
    }
}

/// Serialize all changes to the release before inspecting its children.
async fn release(tx: &Transaction<'_>, id: Uuid, key: Option<&str>) -> Result<Row, Error> {
    let row = tx
        .query_opt(
            "SELECT * FROM email_releases WHERE id=$1 FOR NO KEY UPDATE",
            &[&id],
        )
        .await?
        .ok_or(Error::Missing)?;
    if key.is_some_and(|k| row.get::<_, &str>("release_key") != k) {
        return Err(Error::Conflict);
    }
    Ok(row)
}

/// Verify that the current service can submit this frozen message.
fn enabled(row: &Row, settings: &Settings) -> Result<(), Error> {
    if settings.sender != row.get::<_, &str>("sender")
        || settings.min_interval_ms <= 0
        || settings.max_attempts <= 0
        || settings.deadline_secs <= 0
    {
        return Err(Error::Disabled);
    }
    Ok(())
}

/// Only an explicit discard can leave an expired test unresolved.
async fn check_draft(tx: &Transaction<'_>, row: &Row, discard: bool) -> Result<(), Error> {
    if row.get::<_, &str>("state") != "draft"
        || tx
            .query_opt(
                "SELECT 1 FROM email_recipients r JOIN email_attempts a ON
                 a.recipient_id=r.id
                 WHERE r.release_id=$1 AND r.test_id IS NOT NULL AND
                 r.state='in-flight'
                 AND (NOT $2 OR a.deadline>clock_timestamp())",
                &[&row.get::<_, Uuid>("id"), &discard],
            )
            .await?
            .is_some()
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Share the catalog lock with enrollment unless checking sole membership.
async fn topic_lock(tx: &Transaction<'_>, topic: &str, sole: bool) -> Result<Row, Error> {
    let sql = if sole {
        "SELECT label, retired_at IS NULL AS active FROM email_topics WHERE key=$1 FOR NO KEY UPDATE"
    } else {
        "SELECT label, retired_at IS NULL AS active FROM email_topics WHERE key=$1 FOR SHARE"
    };
    tx.query_opt(sql, &[&topic]).await?.ok_or(Error::Missing)
}

/// Lock the topic before the release. The key itself cannot change.
async fn active_release(
    tx: &Transaction<'_>,
    id: Uuid,
    key: Option<&str>,
    sole: bool,
) -> Result<Row, Error> {
    let topic: String = tx
        .query_opt("SELECT topic FROM email_releases WHERE id=$1", &[&id])
        .await?
        .ok_or(Error::Missing)?
        .get(0);
    let catalog = topic_lock(tx, &topic, sole).await?;
    if !catalog.get::<_, bool>("active") {
        return Err(Error::Disabled);
    }
    let row = release(tx, id, key).await?;
    if row.get::<_, &str>("topic") != topic {
        return Err(Error::Conflict);
    }
    Ok(row)
}

/// Freeze a single statement snapshot, including exclusion counts.
pub async fn preview(db: &mut Client, actor: Uuid, draft: Draft<'_>) -> Result<Uuid, Error> {
    let tx = db.transaction().await?;
    if draft.test_only && draft.topic != "users" {
        return Err(Error::Invalid);
    }
    let catalog = topic_lock(&tx, draft.topic, false).await?;
    if !catalog.get::<_, bool>("active") {
        return Err(Error::Disabled);
    }
    if catalog.get::<_, &str>("label") != draft.label {
        return Err(Error::Conflict);
    }
    if let Some(id) = draft.replace {
        let row = release(&tx, id, Some(draft.key)).await?;
        if row.get::<_, &str>("topic") != draft.topic {
            return Err(Error::Conflict);
        }
        check_draft(&tx, &row, false).await?;
        drop_draft(&tx, id, actor).await?;
    }
    let audience = if draft.topic == "users" {
        "SELECT NULL::uuid AS subscription_id, u.id AS account_id, u.email AS account_address,
                CASE WHEN u.verified_at IS NULL THEN 'unverified' END AS reason
         FROM users u WHERE NOT $2::boolean ORDER BY u.id FOR KEY SHARE OF u"
    } else {
        "SELECT s.id AS subscription_id, NULL::uuid AS account_id, NULL::text AS account_address,
                CASE WHEN u.account_state<>'active' THEN u.account_state
                     WHEN lower(btrim(u.email))<>lower(btrim(s.address)) THEN 'address-mismatch' END AS reason
         FROM email_subscriptions s JOIN account_standing u ON u.id=s.user_id
         WHERE s.topic=$1 AND s.ended_at IS NULL AND NOT $2::boolean
         ORDER BY s.id FOR KEY SHARE OF s"
    };
    let sql = format!(
        "WITH audience AS MATERIALIZED (
            {audience}
         ), counts AS (
            SELECT reason, count(*) AS total FROM audience
            WHERE reason IS NOT NULL GROUP BY reason
         ), draft AS (
            INSERT INTO email_releases(
                topic, release_key, subject, markdown, text_template,
                html_template, sender, created_by, audience_size, exclusions)
            SELECT $1, $3, $4, $5, $6, $7, $8, $9, count(*),
                COALESCE((SELECT jsonb_object_agg(reason, total) FROM counts),'{{}}')
            FROM audience WHERE reason IS NULL
            ON CONFLICT DO NOTHING RETURNING id, topic
         ), members AS (
            INSERT INTO email_recipients(release_id, topic, subscription_id, account_id, account_address, state)
            SELECT draft.id, draft.topic, subscription_id, account_id, account_address, 'frozen'
            FROM draft CROSS JOIN audience WHERE reason IS NULL
         ) SELECT id FROM draft"
    );
    let row = tx
        .query_opt(
            &sql,
            &[
                &draft.topic,
                &draft.test_only,
                &draft.key,
                &draft.subject,
                &draft.markdown,
                &draft.text_template,
                &draft.html_template,
                &draft.sender,
                &actor,
            ],
        )
        .await?;
    let Some(row) = row else {
        let existing = tx
            .query_opt(
                "SELECT id FROM email_releases WHERE topic=$1 AND release_key=$2 AND
                 state<>'discarded'",
                &[&draft.topic, &draft.key],
            )
            .await?
            .ok_or(Error::Conflict)?;
        return Err(Error::Existing(existing.get(0)));
    };
    tx.commit().await?;
    Ok(row.get(0))
}

/// Free the key without deleting evidence.
async fn drop_draft(tx: &Transaction<'_>, id: Uuid, _actor: Uuid) -> Result<(), Error> {
    tx.execute(
        "UPDATE email_releases SET state='discarded' WHERE id=$1",
        &[&id],
    )
    .await?;
    Ok(())
}

/// Free the exact draft key, even if a test has expired.
pub async fn discard(db: &mut Client, actor: Uuid, id: Uuid, key: &str) -> Result<(), Error> {
    let tx = db.transaction().await?;
    let row = release(&tx, id, Some(key)).await?;
    check_draft(&tx, &row, true).await?;
    drop_draft(&tx, id, actor).await?;
    Ok(tx.commit().await?)
}

/// Permanently close a confirmed release. Leave open attempts intact.
pub async fn cancel(db: &mut Client, actor: Uuid, id: Uuid, key: &str) -> Result<(), Error> {
    let tx = db.transaction().await?;
    let row = release(&tx, id, Some(key)).await?;
    if row.get::<_, &str>("state") != "confirmed" {
        return Err(Error::Conflict);
    }
    tx.execute(
        "UPDATE email_releases SET state='cancelled',
         cancelled_at=clock_timestamp(), cancelled_by=$2 WHERE id=$1",
        &[&id, &actor],
    )
    .await?;
    tx.execute(
        "UPDATE email_recipients SET state='skipped', reason='cancelled'
         WHERE id IN (SELECT id FROM email_recipients WHERE release_id=$1 AND
         test_id IS NULL AND state='pending' ORDER BY id FOR NO KEY UPDATE)",
        &[&id],
    )
    .await?;
    Ok(tx.commit().await?)
}
