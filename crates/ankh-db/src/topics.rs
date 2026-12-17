//! Lock the topic before the account for enrollment. Account locks serialize
//! membership changes, including a first join with no subscription to lock.
//! Closing a period invalidates all its links and skips pending deliveries.
use ankh_types::{
    EmailMembership, EmailTopicPreference, EmailTopicsResponse, UpdateEmailTopicRequest, UserId,
};
use tokio_postgres::{Error, Row, Transaction};
use uuid::Uuid;

use crate::AnkhDb;

/// A refused change leaves the membership history untouched.
#[derive(Debug, thiserror::Error)]
pub enum TopicError {
    /// No matching account or topic.
    #[error("account or topic not found")]
    Missing,
    /// The membership changed or the requested transition is unavailable.
    #[error("reload the account and verify the latest choice")]
    Conflict,
    /// Only a verified address can subscribe manually.
    #[error("verify the account before subscribing")]
    Unverified,
    /// Storage failure.
    #[error("email preference storage failure")]
    Database(#[from] Error),
}

/// Reject the built-in audience. Only admins may end an optional retired topic
/// through this path.
async fn lock_topic(
    tx: &Transaction<'_>,
    key: &str,
    allow_retired: bool,
) -> Result<(), TopicError> {
    let row = tx.query_opt(
        "SELECT retired_at IS NOT NULL FROM email_topics WHERE key=$1 AND key <> 'users' FOR SHARE",
        &[&key],
    ).await?.ok_or(TopicError::Missing)?;
    if row.get::<_, bool>(0) && !allow_retired {
        return Err(TopicError::Conflict);
    }
    Ok(())
}

/// Account snapshot held until the membership write commits.
struct Owner {
    /// Stable account identifier.
    id: Uuid,
    /// Current email address.
    address: String,
    /// Whether the account has verified the address.
    verified: bool,
}

/// Lock the account before reading membership.
async fn owner(tx: &Transaction<'_>, id: Uuid) -> Result<Owner, TopicError> {
    let row = tx
        .query_opt(
            "SELECT email,verified_at IS NOT NULL FROM users WHERE id=$1 FOR NO KEY UPDATE",
            &[&id],
        )
        .await?
        .ok_or(TopicError::Missing)?;
    Ok(Owner {
        id,
        address: row.get(0),
        verified: row.get(1),
    })
}

/// Both the form and the write compare the latest period, including a closed
/// one.
fn preference(row: &Row) -> EmailTopicPreference {
    let membership = match row.get::<_, Option<Uuid>>("period_id") {
        Some(id) if row.get::<_, bool>("ended") => EmailMembership::Ended { id },
        Some(id) => EmailMembership::Active { id },
        None => EmailMembership::Never,
    };
    EmailTopicPreference {
        key: row.get("key"),
        membership,
        address_mismatch: matches!(membership, EmailMembership::Active { .. })
            && row.get("mismatch"),
    }
}

/// Read only the active keys the product offers. No account lock is needed for
/// this single snapshot.
pub async fn preferences(
    db: &AnkhDb,
    user_id: UserId,
    keys: &[String],
) -> Result<EmailTopicsResponse, TopicError> {
    let rows = db
        .client()
        .query(
            "SELECT u.id, u.verified_at IS NOT NULL, u.email, t.key, s.id AS period_id,
                s.ended_at IS NOT NULL AS ended, s.address <> u.email AS mismatch
         FROM users u
         LEFT JOIN email_topics t ON t.key=ANY($2) AND t.key <> 'users' AND t.retired_at IS NULL
         LEFT JOIN LATERAL (
             SELECT id,address,ended_at FROM email_subscriptions
             WHERE user_id=u.id AND topic=t.key ORDER BY started_at DESC LIMIT 1
         ) s ON true WHERE u.id=$1 AND u.suspended_at IS NULL ORDER BY t.key",
            &[&user_id.0, &keys],
        )
        .await?;
    let account = rows.first().ok_or(TopicError::Missing)?;
    Ok(EmailTopicsResponse {
        user_id: UserId(account.get(0)),
        email: account.get("email"),
        verified: account.get(1),
        topics: rows
            .iter()
            .filter(|r| r.get::<_, Option<&str>>("key").is_some())
            .map(preference)
            .collect(),
    })
}

/// Read after acquiring the account lock, so concurrent writers see the
/// committed period.
async fn current(
    tx: &Transaction<'_>,
    user: &Owner,
    key: &str,
) -> Result<EmailTopicPreference, TopicError> {
    let row = tx
        .query_one(
            "SELECT t.key, s.id AS period_id, s.ended_at IS NOT NULL AS ended,
                s.address <> $3 AS mismatch
         FROM email_topics t LEFT JOIN email_subscriptions s ON s.topic=t.key AND s.user_id=$1
         WHERE t.key=$2 ORDER BY s.started_at DESC LIMIT 1",
            &[&user.id, &key, &user.address],
        )
        .await?;
    Ok(preference(&row))
}

/// Keep successive periods ordered even if the wall clock moves backwards.
async fn join(
    tx: &Transaction<'_>,
    user: &Owner,
    key: &str,
    actor: Option<Uuid>,
) -> Result<Uuid, TopicError> {
    if !user.verified {
        return Err(TopicError::Unverified);
    }
    let via = if actor.is_some() { "admin" } else { "user" };
    let row = tx.query_one(
        "INSERT INTO email_subscriptions(user_id,topic,address,started_at,started_via,started_by)
         VALUES ($1,$2,$3,greatest(clock_timestamp(),(
             SELECT ended_at + interval '1 microsecond' FROM email_subscriptions
             WHERE user_id=$1 AND topic=$2 ORDER BY started_at DESC LIMIT 1
         )),$4,$5) RETURNING id",
        &[&user.id, &key, &user.address, &via, &actor],
    ).await?;
    Ok(row.get(0))
}

/// Who closed this period.
enum End {
    /// The account holder used a product form.
    User,
    /// A system administrator ended the subscription.
    Admin(Uuid),
    /// A recipient used the unsubscribe token.
    Link,
    /// The subscriber confirmed a replacement contact address.
    EmailChange,
}

/// Update only the observed subscription. The user lock prevents another change
/// before commit.
async fn leave(tx: &Transaction<'_>, id: Uuid, end: End) -> Result<(), TopicError> {
    let (via, actor) = match end {
        End::User => ("user", None),
        End::Admin(id) => ("admin", Some(id)),
        End::Link => ("link", None),
        End::EmailChange => ("email_change", None),
    };
    let affected = tx
        .execute(
            "UPDATE email_subscriptions
         SET ended_at=greatest(clock_timestamp(),started_at),ended_via=$2,ended_by=$3
         WHERE id=$1 AND ended_at IS NULL",
            &[&id, &via, &actor],
        )
        .await?;
    if affected != 1 {
        return Err(TopicError::Conflict);
    }
    tx.execute(
        "UPDATE email_recipients SET state='skipped', reason='unsubscribed'
         WHERE subscription_id=$1 AND state='pending'",
        &[&id],
    )
    .await?;
    Ok(())
}

/// Lock optional topics before locking the user. This includes topics with
/// a first enrollment in progress, which has no committed period to inspect.
pub async fn lock_subscriptions_in(tx: &Transaction<'_>, _user_id: UserId) -> crate::Result<()> {
    tx.query(
        "SELECT key FROM email_topics WHERE key <> 'users' ORDER BY key FOR SHARE",
        &[],
    )
    .await?;
    Ok(())
}

/// Recheck all periods under the user lock. Never redirect a subscription.
pub async fn end_subscriptions_in(tx: &Transaction<'_>, user_id: UserId) -> crate::Result<()> {
    let periods=tx.query("SELECT id FROM email_subscriptions WHERE user_id=$1 AND ended_at IS NULL ORDER BY topic FOR UPDATE",&[&user_id.0]).await?;
    for row in periods {
        leave(tx, row.get(0), End::EmailChange)
            .await
            .map_err(|err| match err {
                TopicError::Database(e) => crate::Error::Postgres(e),
                _ => crate::Error::PermissionDenied("subscription changed".to_owned()),
            })?;
    }
    Ok(())
}

/// Select the owner from the session. Check the displayed account and period
/// under lock.
pub async fn save(
    db: &mut AnkhDb,
    user_id: UserId,
    key: &str,
    input: &UpdateEmailTopicRequest,
) -> Result<EmailTopicPreference, TopicError> {
    let tx = db.client_mut().transaction().await?;
    lock_topic(&tx, key, false).await?;
    let user = owner(&tx, user_id.0).await?;
    if tx
        .query_one(
            "SELECT suspended_at IS NOT NULL FROM users WHERE id=$1",
            &[&user.id],
        )
        .await?
        .get(0)
    {
        return Err(TopicError::Missing);
    }
    if input.user_id.0 != user.id || input.email != user.address {
        return Err(TopicError::Conflict);
    }
    let mut view = current(&tx, &user, key).await?;
    if input.observed != view.membership || (view.address_mismatch && input.subscribed) {
        return Err(TopicError::Conflict);
    }
    match (view.membership, input.subscribed) {
        (EmailMembership::Active { id }, false) => {
            leave(&tx, id, End::User).await?;
            view.membership = EmailMembership::Ended { id };
            view.address_mismatch = false;
        }
        (EmailMembership::Never | EmailMembership::Ended { .. }, true) => {
            view.membership = EmailMembership::Active {
                id: join(&tx, &user, key, None).await?,
            };
        }
        _ => {}
    }
    tx.commit().await?;
    Ok(view)
}

/// An admin may enroll a verified account once. Only the owner may rejoin.
pub async fn subscribe(
    db: &mut AnkhDb,
    user_id: Uuid,
    topic: &str,
    actor: Uuid,
) -> Result<Uuid, TopicError> {
    let tx = db.client_mut().transaction().await?;
    lock_topic(&tx, topic, false).await?;
    let user = owner(&tx, user_id).await?;
    let view = current(&tx, &user, topic).await?;
    let id = match view.membership {
        EmailMembership::Never => join(&tx, &user, topic, Some(actor)).await?,
        EmailMembership::Active { id } if !view.address_mismatch => id,
        _ => return Err(TopicError::Conflict),
    };
    tx.commit().await?;
    Ok(id)
}

/// An admin may close only the named period, including after retirement.
pub async fn unsubscribe(
    db: &mut AnkhDb,
    user_id: Uuid,
    topic: &str,
    subscription_id: Uuid,
    actor: Uuid,
) -> Result<bool, TopicError> {
    let tx = db.client_mut().transaction().await?;
    lock_topic(&tx, topic, true).await?;
    let user = owner(&tx, user_id).await?;
    if current(&tx, &user, topic).await?.membership
        != (EmailMembership::Active {
            id: subscription_id,
        })
    {
        return Ok(false);
    }
    leave(&tx, subscription_id, End::Admin(actor)).await?;
    tx.commit().await?;
    Ok(true)
}

/// Follow only the attempt's original subscription, including after retirement.
pub async fn unsubscribe_link(db: &mut AnkhDb, digest: &[u8]) -> Result<(), TopicError> {
    let tx = db.client_mut().transaction().await?;
    let Some(row) = tx
        .query_opt(
            "SELECT s.user_id,s.topic,s.id FROM email_attempts a
         JOIN email_recipients r ON r.id=a.recipient_id
         JOIN email_subscriptions s ON s.id=r.subscription_id
         WHERE a.unsubscribe_digest=$1 AND s.ended_at IS NULL",
            &[&digest],
        )
        .await?
    else {
        return Ok(());
    };
    let user = match owner(&tx, row.get(0)).await {
        Ok(u) => u,
        Err(TopicError::Missing) => return Ok(()),
        Err(e) => return Err(e),
    };
    let id = row.get(2);
    if current(&tx, &user, row.get(1)).await?.membership == (EmailMembership::Active { id }) {
        leave(&tx, id, End::Link).await?;
    }
    tx.commit().await?;
    Ok(())
}
