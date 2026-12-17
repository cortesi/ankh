//! Record a provider receipt or operator decision exactly once.
use tokio_postgres::{Client, Row, Transaction};
use uuid::Uuid;

use super::{Error, Settings, enabled, release, review::eligible, topic_lock};

/// Known provider response. Leave uncertain attempts open.
#[derive(Clone, Copy)]
pub enum Outcome<'a> {
    /// Provider receipt.
    Accepted(&'a str),
    /// Sanitized temporary error code.
    Temporary(&'a str),
    /// Sanitized permanent error code.
    Permanent(&'a str),
}

/// Explicit evidence, or a retry based on a recorded rejection.
#[derive(Clone, Copy)]
pub struct Decision<'a> {
    /// Verified outcome. Omit only for a recorded temporary rejection.
    pub outcome: Option<&'a str>,
    /// Required for acceptance.
    pub provider_id: Option<&'a str>,
    /// Opaque external evidence reference.
    pub evidence: Option<&'a str>,
    /// Request another subscriber attempt.
    pub retry: bool,
}

/// Find the release without locking a child first.
async fn locate(
    tx: &Transaction<'_>,
    attempt: Uuid,
    key: Option<&str>,
) -> Result<(Row, Uuid), Error> {
    let row = tx
        .query_opt(
            "SELECT r.release_id, r.id FROM email_attempts a JOIN email_recipients r ON
             r.id=a.recipient_id WHERE a.id=$1",
            &[&attempt],
        )
        .await?
        .ok_or(Error::Missing)?;
    Ok((release(tx, row.get(0), key).await?, row.get(1)))
}

/// Lock the recipient before its attempt. Either can disappear by cascade.
async fn lock(tx: &Transaction<'_>, recipient: Uuid, attempt: Uuid) -> Result<Row, Error> {
    tx.query_opt(
        "SELECT id FROM email_recipients WHERE id=$1 FOR NO KEY UPDATE",
        &[&recipient],
    )
    .await?
    .ok_or(Error::Missing)?;
    tx.query_opt(
        "SELECT *, deadline<=clock_timestamp() AS expired FROM email_attempts WHERE
         id=$1 FOR NO KEY UPDATE",
        &[&attempt],
    )
    .await?
    .ok_or(Error::Missing)
}

/// Store recipient state with its result.
async fn update(
    tx: &Transaction<'_>,
    recipient: Uuid,
    outcome: &str,
    retry: bool,
) -> Result<(), Error> {
    let state = match (retry, outcome) {
        (true, _) => "pending",
        (false, "accepted") => "accepted",
        _ => "failed",
    };
    let reason = (state == "failed").then_some(outcome);
    tx.execute(
        "UPDATE email_recipients SET state=$2,reason=$3 WHERE id=$1",
        &[&recipient, &state, &reason],
    )
    .await?;
    Ok(())
}

/// Match provider results by attempt, including after expiry and cancellation.
pub async fn finish(db: &mut Client, attempt: Uuid, outcome: Outcome<'_>) -> Result<(), Error> {
    let (kind, provider, code) = match outcome {
        Outcome::Accepted(id) => ("accepted", Some(id), None),
        Outcome::Temporary(code) => ("temporary", None, Some(code)),
        Outcome::Permanent(code) => ("permanent", None, Some(code)),
    };
    if provider.or(code).is_none_or(|s| s.trim().is_empty()) {
        return Err(Error::Invalid);
    }
    let tx = db.transaction().await?;
    let (_, recipient) = locate(&tx, attempt, None).await?;
    let row = lock(&tx, recipient, attempt).await?;
    if row.get::<_, &str>("outcome") != "in-flight" {
        if row.get::<_, &str>("outcome") == kind
            && row.get::<_, Option<&str>>("provider_id") == provider
            && row.get::<_, Option<&str>>("error_code") == code
        {
            return Ok(());
        }
        return Err(Error::Conflict);
    }
    tx.execute(
        "UPDATE email_attempts SET outcome=$2, provider_id=$3, error_code=$4,
         finished_at=clock_timestamp() WHERE id=$1",
        &[&attempt, &kind, &provider, &code],
    )
    .await?;
    update(&tx, recipient, kind, false).await?;
    Ok(tx.commit().await?)
}

/// Distinguish a verified rejection from the provider-only retry form.
fn validate(decision: Decision<'_>, key: Option<&str>) -> Result<(), Error> {
    if decision.retry != key.is_some()
        || decision.provider_id.is_some_and(|s| s.trim().is_empty())
        || decision.evidence.is_some_and(|s| s.trim().is_empty())
    {
        return Err(Error::Invalid);
    }
    match (
        decision.outcome,
        decision.provider_id,
        decision.evidence,
        decision.retry,
    ) {
        (Some("accepted"), Some(_), Some(_), false)
        | (Some("temporary"), None, Some(_), _)
        | (Some("permanent"), None, Some(_), false)
        | (None, None, None, true) => Ok(()),
        _ => Err(Error::Invalid),
    }
}

/// A release lock serializes writers, so replay checks precede user locks.
fn replay(row: &Row, decision: Decision<'_>) -> Result<bool, Error> {
    if row.get::<_, Option<Uuid>>("resolved_by").is_none() {
        return Ok(false);
    }
    if row.get::<_, &str>("outcome") == decision.outcome.unwrap_or("temporary")
        && row.get::<_, Option<&str>>("provider_id") == decision.provider_id
        && row.get::<_, Option<&str>>("evidence_ref") == decision.evidence
        && row.get::<_, bool>("retry_requested") == decision.retry
    {
        return Ok(true);
    }
    Err(Error::Conflict)
}

/// Only the last attempt of an eligible subscriber may return to pending.
async fn retry_allowed(
    tx: &Transaction<'_>,
    release: &Row,
    row: &Row,
    settings: Option<&Settings>,
) -> Result<(), Error> {
    if release.get::<_, &str>("state") != "confirmed"
        || row.get::<_, bool>("test")
        || !row.get::<_, bool>("latest")
    {
        return Err(Error::Conflict);
    }
    let settings = settings.ok_or(Error::Disabled)?;
    enabled(release, settings)?;
    if row.get::<_, i32>("attempt_no") >= settings.max_attempts {
        return Err(Error::Exhausted);
    }
    eligible(tx, release, row.get("recipient_id"), None)
        .await?
        .ok_or(Error::Conflict)?;
    Ok(())
}

/// Record one operator decision. Replays cannot add another retry.
pub async fn resolve(
    db: &mut Client,
    actor: Uuid,
    attempt: Uuid,
    key: Option<&str>,
    decision: Decision<'_>,
    settings: Option<&Settings>,
) -> Result<(), Error> {
    let tx = db.transaction().await?;
    let active = if decision.retry {
        let topic: String = tx
            .query_opt(
                "SELECT r.topic FROM email_recipients r
            JOIN email_attempts a ON a.recipient_id=r.id WHERE a.id=$1",
                &[&attempt],
            )
            .await?
            .ok_or(Error::Missing)?
            .get(0);
        topic_lock(&tx, &topic, false).await?.get("active")
    } else {
        true
    };
    let (release, recipient) = locate(&tx, attempt, key).await?;
    let row = tx
        .query_opt(
            "SELECT a.*, r.subscription_id, r.test_id IS NOT NULL AS test,
             NOT EXISTS(SELECT FROM email_attempts b WHERE b.recipient_id=r.id AND
             b.attempt_no>a.attempt_no) AS latest
             FROM email_attempts a JOIN email_recipients r ON r.id=a.recipient_id WHERE
             a.id=$1",
            &[&attempt],
        )
        .await?
        .ok_or(Error::Missing)?;
    if replay(&row, decision)? {
        validate(decision, key)?;
        return Ok(());
    }
    validate(decision, key)?;
    if decision.retry {
        if !active {
            return Err(Error::Disabled);
        }
        retry_allowed(&tx, &release, &row, settings).await?
    }
    let current = lock(&tx, recipient, attempt).await?;
    match (current.get::<_, &str>("outcome"), decision.outcome) {
        ("temporary", None) if current.get::<_, Option<&str>>("error_code").is_some() => (),
        ("in-flight", Some(_)) if current.get::<_, bool>("expired") => (),
        _ => return Err(Error::Conflict),
    }
    let kind = decision.outcome.unwrap_or("temporary");
    tx.execute(
        "UPDATE email_attempts SET outcome=$2, provider_id=$3, evidence_ref=$4,
         resolved_by=$5,
         resolved_at=clock_timestamp(), retry_requested=$6,
         finished_at=COALESCE(finished_at, clock_timestamp()) WHERE id=$1",
        &[
            &attempt,
            &kind,
            &decision.provider_id,
            &decision.evidence,
            &actor,
            &decision.retry,
        ],
    )
    .await?;
    update(&tx, recipient, kind, decision.retry).await?;
    Ok(tx.commit().await?)
}
