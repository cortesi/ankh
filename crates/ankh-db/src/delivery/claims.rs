//! Single-recipient reservations.

use tokio_postgres::{Client, Transaction};
use uuid::Uuid;

use super::{Error, Settings, check_draft, control, enabled, release};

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

/// Lock the user before rechecking the exact subscription. A test uses the
/// operator's current active subscription. Never transfer an old claim.
pub(super) async fn eligible(
    tx: &Transaction<'_>,
    topic: &str,
    subscription: Option<Uuid>,
    test_user: Uuid,
) -> Result<Option<(Uuid, String)>, Error> {
    let user = tx
        .query_opt(
            "SELECT id, email, account_state FROM users WHERE id=CASE WHEN $1::uuid IS
             NULL THEN $2::uuid
             ELSE (SELECT user_id FROM email_subscriptions WHERE id=$1) END FOR NO KEY
             UPDATE",
            &[&subscription, &test_user],
        )
        .await?;
    let Some(user) = user else { return Ok(None) };
    let id: Uuid = user.get(0);
    if user.get::<_, &str>(2) != "active" || (id == test_user) != subscription.is_none() {
        return Ok(None);
    }
    let Some(row) = tx
        .query_opt(
            "SELECT id, address FROM email_subscriptions WHERE user_id=$1 AND topic=$2
             AND ended_at IS NULL
             AND ($3::uuid IS NULL OR id=$3) FOR NO KEY UPDATE",
            &[&id, &topic, &subscription],
        )
        .await?
    else {
        return Ok(None);
    };
    let email: String = user.get(1);
    if email.trim().to_lowercase() != row.get::<_, &str>(1).trim().to_lowercase() {
        return Ok(None);
    }
    Ok(Some((row.get(0), email)))
}

/// Test replays report the original submission even after the draft closes.
async fn replay(
    tx: &Transaction<'_>,
    id: Uuid,
    test: Uuid,
    operator: Uuid,
) -> Result<Option<Claim>, Error> {
    let Some(row) = tx
        .query_opt(
            "SELECT r.release_id, s.user_id, r.id, a.id,
             CASE WHEN a.outcome='in-flight' AND a.deadline<=clock_timestamp() THEN
             'unknown' ELSE a.outcome END
             FROM email_recipients r JOIN email_attempts a ON a.recipient_id=r.id
             JOIN email_subscriptions s ON s.id=r.subscription_id WHERE r.test_id=$1",
            &[&test],
        )
        .await?
    else {
        return Ok(None);
    };
    if row.get::<_, Uuid>(0) != id || row.get::<_, Uuid>(1) != operator {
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
    digest: &[u8],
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
    mode?;
    let row = release(&tx, id, key).await?;
    enabled(&row, settings)?;
    let topic: &str = row.get("topic");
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
        let (subscription, address) = eligible(&tx, topic, None, settings.test_user)
            .await?
            .ok_or(Error::Disabled)?;
        let recipient = tx
            .query_one(
                "INSERT INTO email_recipients(release_id, topic,
                 subscription_id, test_id, state)
                 VALUES($1, $2, $3, $4,'in-flight') RETURNING id",
                &[&id, &topic, &subscription, &test],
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
                "SELECT id, subscription_id FROM email_recipients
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
        let current = eligible(&tx, topic, Some(next.get(1)), settings.test_user).await?;
        let Some((_, address)) = current else {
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
    digest: &[u8],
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
