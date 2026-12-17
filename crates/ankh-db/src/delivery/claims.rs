//! Single-recipient reservations.

use tokio_postgres::{Client, Transaction};
use uuid::Uuid;

use super::{Error, Review, Settings, active_release, check_draft, control, enabled, review};
use crate::jobs;

/// One operator request or one step of an authorized send loop.
#[derive(Clone, Copy)]
pub enum Request<'a> {
    /// Unique test request ID.
    Test(Uuid),
    /// One confirmed subscriber.
    Subscriber {
        /// Confirmed key.
        key: &'a str,
        /// Control revision returned at confirmation.
        revision: i64,
    },
}

/// Frozen data for one submission. Keep the personal address out of logs.
pub struct Mail {
    /// Recipient ID.
    pub recipient: Uuid,
    /// Provider call ID.
    pub attempt: Uuid,
    /// Verified address.
    pub address: String,
    /// Catalog key.
    pub topic: String,
    /// Frozen subject.
    pub subject: String,
    /// Plain text with placeholders.
    pub text_template: String,
    /// HTML with placeholders.
    pub html_template: String,
    /// Frozen sender.
    pub sender: String,
}

/// Only Send permits a provider call.
pub enum Claim {
    /// Submit once.
    Send(Mail),
    /// Rate limit applies.
    Wait,
    /// No pending recipient.
    Done,
    /// Recipient lost eligibility.
    Skipped(Uuid),
    /// Return an earlier test result.
    Replay {
        /// Test recipient.
        recipient: Uuid,
        /// Original attempt.
        attempt: Uuid,
        /// Effective attempt outcome.
        outcome: String,
    },
}

/// Test replays report the original submission even after the draft closes.
async fn replay(
    tx: &Transaction<'_>,
    id: Uuid,
    test: Uuid,
    operator: Option<Uuid>,
) -> Result<Option<Claim>, Error> {
    let Some(row) = tx
        .query_opt(
            "SELECT r.release_id, r.account_id, r.id, a.id,
             CASE WHEN a.outcome='in-flight' AND a.deadline<=clock_timestamp() THEN
             'unknown' ELSE a.outcome END
             FROM email_recipients r JOIN email_attempts a ON a.recipient_id=r.id
             WHERE r.test_id=$1",
            &[&test],
        )
        .await?
    else {
        return Ok(None);
    };
    if row.get::<_, Uuid>(0) != id || Some(row.get::<_, Uuid>(1)) != operator {
        return Err(Error::Conflict);
    }
    Ok(Some(Claim::Replay {
        recipient: row.get(2),
        attempt: row.get(3),
        outcome: row.get(4),
    }))
}

/// Claim one recipient. The caller retains the fresh token for submission.
pub async fn claim(
    db: &mut Client,
    actor: Uuid,
    id: Uuid,
    request: Request<'_>,
    settings: &Settings,
    digest: Option<&[u8]>,
    review: Review<'_>,
) -> Result<Claim, Error> {
    let tx = db.transaction().await?;
    let (test, key, revision) = match request {
        Request::Test(test) => (Some(test), None, None),
        Request::Subscriber { key, revision } => (None, Some(key), Some(revision)),
    };
    let mode = control(&tx, test.is_some(), revision).await;
    if let Some(test) = test
        && let Some(prior) = replay(&tx, id, test, settings.test_user).await?
    {
        return Ok(prior);
    }
    let current_revision = mode?;
    let row = active_release(&tx, id, key, test.is_none() && review.only_user.is_some()).await?;
    enabled(&row, settings)?;
    let topic: &str = row.get("topic");
    if (test.is_none() && topic != "users") != digest.is_some()
        || digest.is_some_and(|d| d.len() != 32)
    {
        return Err(Error::Invalid);
    }
    let ready: bool = tx
        .query_one(
            "SELECT next_claim_at<=clock_timestamp() FROM email_dispatch_control",
            &[],
        )
        .await?
        .get(0);
    let (recipient, address, number) = if let Some(test) = test {
        check_draft(&tx, &row, false).await?;
        if !ready {
            return Ok(Claim::Wait);
        }
        let target =
            review::test_target(&tx, &row, actor, test, settings.test_user, review).await?;
        let address = target.address;
        let recipient = tx
            .query_one(
                "INSERT INTO email_recipients(
                release_id,topic,account_id,account_address,test_id,state)
             VALUES($1,$2,$3,$4,$5,'in-flight') RETURNING id",
                &[&id, &topic, &target.user, &address, &test],
            )
            .await?
            .get(0);
        (recipient, address, 1)
    } else {
        if row.get::<_, &str>("state") != "confirmed" {
            return Err(Error::Conflict);
        }
        let Some(next) = tx
            .query_opt(
                "SELECT id, reason FROM email_recipients
                 WHERE release_id=$1 AND test_id IS NULL AND state='pending'
                 ORDER BY id LIMIT 1",
                &[&id],
            )
            .await?
        else {
            return Ok(Claim::Done);
        };
        if !ready {
            return Ok(Claim::Wait);
        }
        let recipient: Uuid = next.get(0);
        let marker = review::marker(actor, current_revision, review);
        if next.get::<_, Option<&str>>(1) != Some(marker.as_str()) {
            return Err(Error::Conflict);
        }
        let current = review::eligible(&tx, &row, recipient, review.only_user).await?;
        let Some(address) = current else {
            tx.execute(
                "UPDATE email_recipients SET state='skipped', reason='ineligible'
                 WHERE id=$1 AND state='pending'",
                &[&recipient],
            )
            .await?;
            tx.commit().await?;
            return Ok(Claim::Skipped(recipient));
        };
        let prior: i32 = tx
            .query_one(
                "SELECT COALESCE(MAX(attempt_no),0) FROM email_attempts WHERE
                 recipient_id=$1",
                &[&recipient],
            )
            .await?
            .get(0);
        if prior >= settings.max_attempts {
            return Err(Error::Exhausted);
        }
        if tx
            .execute(
                "UPDATE email_recipients SET state='in-flight', reason=NULL WHERE id=$1
                 AND state='pending'",
                &[&recipient],
            )
            .await?
            != 1
        {
            return Err(Error::Conflict);
        }
        (recipient, address, prior + 1)
    };
    // Charge the operator once per batch or direct test. A paced step does
    // not consume any provider quota. Recovery uses an independent reserve.
    if (test.is_some() && !jobs::budget(&tx, &format!("batch/{actor}"), 60).await?)
        || !jobs::budget(&tx, "topics", 10_000).await?
        || !jobs::budget(&tx, &format!("topic/{}", crate::hash_secret(&address)), 20).await?
    {
        return Err(Error::Budget);
    }
    let attempt = reserve(&tx, actor, recipient, number, digest, settings).await?;
    tx.commit().await?;
    Ok(Claim::Send(Mail {
        recipient,
        attempt,
        address,
        topic: row.get("topic"),
        subject: row.get("subject"),
        text_template: row.get("text_template"),
        html_template: row.get("html_template"),
        sender: row.get("sender"),
    }))
}

/// Reserve both the shared slot and the attempt on the database clock.
async fn reserve(
    tx: &Transaction<'_>,
    actor: Uuid,
    recipient: Uuid,
    number: i32,
    digest: Option<&[u8]>,
    settings: &Settings,
) -> Result<Uuid, Error> {
    tx.execute(
        "UPDATE email_dispatch_control SET
         next_claim_at=clock_timestamp()+$1::bigint*interval '1 millisecond'",
        &[&settings.min_interval_ms],
    )
    .await?;
    Ok(tx
        .query_one(
            "INSERT INTO email_attempts(recipient_id, attempt_no, unsubscribe_digest,
             actor_id, started_at, deadline, outcome)
             VALUES ($1, $2, $3, $4, statement_timestamp(),
             statement_timestamp()+$5::integer*interval '1 second','in-flight')
             RETURNING id",
            &[
                &recipient,
                &number,
                &digest,
                &actor,
                &settings.deadline_secs,
            ],
        )
        .await?
        .get(0))
}
