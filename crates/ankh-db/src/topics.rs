//! Serialize consent changes on the account, then the subscription, then
//! pending mail. A new opt-in gets a fresh subscription ID. No old link can
//! affect it.
use ankh_types::{
    EmailTopic, EmailTopicPreference, EmailTopicsResponse, UpdateEmailTopicRequest, UserId,
};
use chrono::{NaiveDate, Utc};
use tokio_postgres::{Error, Transaction};
use uuid::Uuid;

use crate::AnkhDb;

/// A refused change leaves the consent history untouched.
#[derive(Debug, thiserror::Error)]
pub enum TopicError {
    /// The account no longer exists.
    #[error("account not found")]
    Missing,
    /// The displayed state has changed or an opt-out precludes direct
    /// enrollment.
    #[error("reload the account and verify the latest choice")]
    Conflict,
    /// Only a verified address can subscribe.
    #[error("verify the account before subscribing")]
    Unverified,
    /// Storage failure.
    #[error("email preference storage failure")]
    Database(#[from] Error),
}

/// Account snapshot taken under the user lock.
struct Owner {
    /// Stable account identifier.
    id: Uuid,
    /// Current account email.
    address: String,
    /// Whether this address was verified.
    verified: bool,
}

/// The account lock also serializes concurrent first saves with no prior
/// decisions.
async fn owner(tx: &Transaction<'_>, id: Uuid) -> Result<Owner, TopicError> {
    let row = tx
        .query_opt(
            "SELECT email, verified_at IS NOT NULL FROM users WHERE id=$1 FOR NO KEY UPDATE",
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

/// Choice and revision for one topic.
struct Choice {
    /// Open subscription, if any.
    active: Option<Uuid>,
    /// The address has changed since opt-in.
    mismatch: bool,
    /// Last decision, or zero before the first choice.
    revision: i64,
}

impl Choice {
    /// Bind a choice to the catalog text displayed to the user.
    fn display(&self, topic: &EmailTopic) -> EmailTopicPreference {
        EmailTopicPreference {
            topic: topic.clone(),
            subscribed: self.active.is_some() && !self.mismatch,
            revision: self.revision,
            address_mismatch: self.mismatch,
        }
    }
}

/// Read both facts from one snapshot after acquiring the user lock.
async fn choice(tx: &Transaction<'_>, user: &Owner, key: &str) -> Result<Choice, TopicError> {
    let row=tx.query_one("SELECT s.id, COALESCE(s.address <> $3,false),
        COALESCE((SELECT revision FROM email_decisions WHERE user_id=$1 AND topic=$2 ORDER BY revision DESC LIMIT 1),0)
        FROM (VALUES (1)) AS seed(n) LEFT JOIN email_subscriptions s ON s.user_id=$1 AND s.topic=$2 AND s.ended_at IS NULL",
        &[&user.id,&key,&user.address]).await?;
    Ok(Choice {
        active: row.get(0),
        mismatch: row.get(1),
        revision: row.get(2),
    })
}

/// Derive account identity from a session email. Never accept a user ID for
/// this read.
pub async fn preferences(
    db: &mut AnkhDb,
    email: &str,
    topics: &[EmailTopic],
) -> Result<EmailTopicsResponse, TopicError> {
    let tx = db.client_mut().transaction().await?;
    let row = tx
        .query_opt(
            "SELECT id,verified_at IS NOT NULL FROM users WHERE email=$1 FOR SHARE",
            &[&email],
        )
        .await?
        .ok_or(TopicError::Missing)?;
    let user = Owner {
        id: row.get(0),
        address: email.into(),
        verified: row.get(1),
    };
    let mut result = Vec::with_capacity(topics.len());
    for topic in topics {
        result.push(choice(&tx, &user, &topic.key).await?.display(topic));
    }
    tx.commit().await?;
    Ok(EmailTopicsResponse {
        user_id: UserId(user.id),
        email: user.address,
        verified: user.verified,
        topics: result,
    })
}

/// Source evidence. Only a settings action carries checkbox text.
enum Source<'a> {
    /// Choice in the authenticated form.
    Settings(&'a EmailTopic),
    /// A request recorded by a sysadmin.
    Direct(Uuid, Option<NaiveDate>),
    /// Operator opt-out.
    Admin(Uuid),
    /// Bearer link from a particular message.
    Link,
}

/// Open or close the subscription, invalidate links and record the decision
/// atomically.
async fn change(
    tx: &Transaction<'_>,
    user: &Owner,
    key: &str,
    current: &mut Choice,
    source: Source<'_>,
) -> Result<(), TopicError> {
    let (kind, actor, date, version, text) = match source {
        Source::Settings(t) => (
            "settings",
            None,
            None,
            Some(&t.consent_version),
            Some(&t.description),
        ),
        Source::Direct(actor, date) => ("direct-request", Some(actor), date, None, None),
        Source::Admin(actor) => ("admin-opt-out", Some(actor), None, None, None),
        Source::Link => ("link", None, None, None, None),
    };
    let id = if let Some(id) = current.active {
        let changed=tx.execute("UPDATE email_subscriptions SET ended_at=clock_timestamp() WHERE id=$1 AND ended_at IS NULL",&[&id]).await?;
        if changed != 1 {
            return Err(TopicError::Conflict);
        }
        tx.execute("UPDATE email_recipients SET state='skipped', reason='unsubscribed' WHERE subscription_id=$1 AND state='pending' AND test_id IS NULL",&[&id]).await?;
        current.active = None;
        id
    } else {
        if !user.verified {
            return Err(TopicError::Unverified);
        }
        let id = Uuid::new_v4();
        tx.execute("INSERT INTO email_subscriptions(id,user_id,topic,address,started_at) VALUES ($1,$2,$3,$4,clock_timestamp())",&[&id,&user.id,&key,&user.address]).await?;
        current.active = Some(id);
        id
    };
    current.revision += 1;
    current.mismatch = false;
    tx.execute("INSERT INTO email_decisions(user_id,topic,revision,subscription_id,subscribed,source,actor_id,requested_on,consent_version,consent_text,recorded_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,clock_timestamp())",&[&user.id,&key,&current.revision,&id,&current.active.is_some(),&kind,&actor,&date,&version,&text]).await?;
    Ok(())
}

/// Save only a choice made for this session's address, account, text and
/// revision.
pub async fn save(
    db: &mut AnkhDb,
    email: &str,
    topic: &EmailTopic,
    input: &UpdateEmailTopicRequest,
) -> Result<EmailTopicPreference, TopicError> {
    if email != input.email || input.consent_version != topic.consent_version {
        return Err(TopicError::Conflict);
    }
    let tx = db.client_mut().transaction().await?;
    let row = tx
        .query_opt(
            "SELECT id,verified_at IS NOT NULL FROM users WHERE email=$1 FOR NO KEY UPDATE",
            &[&email],
        )
        .await?
        .ok_or(TopicError::Missing)?;
    let user = Owner {
        id: row.get(0),
        address: email.into(),
        verified: row.get(1),
    };
    if user.id != input.user_id.0 {
        return Err(TopicError::Conflict);
    }
    let mut current = choice(&tx, &user, &topic.key).await?;
    if current.revision != input.expected_revision || (input.subscribed && current.mismatch) {
        return Err(TopicError::Conflict);
    }
    if current.active.is_some() != input.subscribed {
        change(
            &tx,
            &user,
            &topic.key,
            &mut current,
            Source::Settings(topic),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(current.display(topic))
}

/// Record a verified user's direct request without overriding any later
/// opt-out.
pub async fn subscribe(
    db: &mut AnkhDb,
    user_id: Uuid,
    topic: &str,
    actor: Uuid,
    requested_on: Option<NaiveDate>,
) -> Result<Uuid, TopicError> {
    if requested_on.is_some_and(|day| day > Utc::now().date_naive()) {
        return Err(TopicError::Conflict);
    }
    let tx = db.client_mut().transaction().await?;
    let user = owner(&tx, user_id).await?;
    let mut current = choice(&tx, &user, topic).await?;
    if !user.verified {
        return Err(TopicError::Unverified);
    }
    if current.mismatch || (current.active.is_none() && current.revision != 0) {
        return Err(TopicError::Conflict);
    }
    if current.active.is_none() {
        change(
            &tx,
            &user,
            topic,
            &mut current,
            Source::Direct(actor, requested_on),
        )
        .await?;
    }
    tx.commit().await?;
    current.active.ok_or(TopicError::Conflict)
}

/// End only the named subscription on the specified user and topic.
pub async fn unsubscribe(
    db: &mut AnkhDb,
    user_id: Uuid,
    topic: &str,
    subscription_id: Uuid,
    actor: Uuid,
) -> Result<bool, TopicError> {
    let tx = db.client_mut().transaction().await?;
    let user = owner(&tx, user_id).await?;
    let mut current = choice(&tx, &user, topic).await?;
    if current.active != Some(subscription_id) {
        return Ok(false);
    }
    change(&tx, &user, topic, &mut current, Source::Admin(actor)).await?;
    tx.commit().await?;
    Ok(true)
}

/// End the subscription that authorized this submission, even if its topic
/// retired.
pub async fn unsubscribe_link(db: &mut AnkhDb, digest: &[u8]) -> Result<(), TopicError> {
    let tx = db.client_mut().transaction().await?;
    let Some(row)=tx.query_opt("SELECT s.user_id,s.topic,s.id FROM email_attempts a
        JOIN email_recipients r ON r.id=a.recipient_id JOIN email_subscriptions s ON s.id=r.subscription_id
        WHERE a.unsubscribe_digest=$1 AND s.ended_at IS NULL",&[&digest]).await? else{return Ok(())};
    let user = match owner(&tx, row.get(0)).await {
        Ok(u) => u,
        Err(TopicError::Missing) => return Ok(()),
        Err(e) => return Err(e),
    };
    let topic: String = row.get(1);
    let mut current = choice(&tx, &user, &topic).await?;
    if current.active == Some(row.get(2)) {
        change(&tx, &user, &topic, &mut current, Source::Link).await?;
    }
    tx.commit().await?;
    Ok(())
}
