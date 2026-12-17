//! Consent operations and account-level views.

use ankh_db::{AnkhDb, topics};
use ankh_types::{
    admin::UserTargetRequest,
    update_admin::{ListQuery, RecipientsRequest, SubscribeRequest, UnsubscribeRequest},
};
use axum::{
    Extension, Json,
    extract::{Path, Query},
    response::Response,
};
use chrono::{NaiveDate, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    AdminError, AdminResult, AnkhWebState, Reply, connect, created, invalid, missing, page::Page,
    releases::EFFECTIVE,
};
use crate::services::auth::normalize_email;

/// Parameter one selects the test account. Parameter two contains current topic
/// keys.
const ELIGIBILITY: &str = "CASE WHEN s.id IS NULL THEN 'unsubscribed'
 WHEN s.ended_at IS NOT NULL THEN 'ended'
 WHEN NOT (s.topic=ANY($2::text[])) THEN 'retired'
 WHEN u.account_state<>'active' THEN u.account_state
 WHEN lower(btrim(u.email))<>lower(btrim(s.address)) THEN 'address-mismatch'
 WHEN u.id=$1 THEN 'operator' ELSE 'eligible' END";

/// Mask addresses before they leave the database.
const MASK: &str = "left(s.address,1)||'***@'||split_part(s.address,'@',2)";

/// Catalog keys for eligibility checks, including an empty catalog.
fn keys(state: &AnkhWebState) -> Vec<&str> {
    state
        .config()
        .updates
        .topics
        .iter()
        .map(|t| t.key.as_str())
        .collect()
}

/// Resolve personal selectors only from JSON bodies.
async fn target(db: &AnkhDb, user: UserTargetRequest) -> AdminResult<Uuid> {
    match (user.id, user.email) {
        (Some(id), None) => Uuid::parse_str(&id).map_err(|_| invalid()),
        (None, Some(email)) => Ok(db
            .client()
            .query_opt(
                "SELECT id FROM users WHERE email=$1",
                &[&normalize_email(&email)],
            )
            .await?
            .ok_or_else(missing)?
            .try_get(0)?),
        _ => Err(invalid()),
    }
}

/// Record a verified direct request. Only a catalog topic can accept new
/// enrollment.
pub(super) async fn subscribe(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Json(r): Json<SubscribeRequest>,
) -> AdminResult<Response> {
    if !keys(&state).contains(&r.topic.as_str()) {
        return Err(missing());
    }
    let date = r
        .requested_on
        .map(|input| {
            let date = input.parse::<NaiveDate>().map_err(|_| invalid())?;
            if input != date.to_string()
                || date > Utc::now().date_naive()
                || input.len() != 10
                || input.starts_with("0000")
            {
                return Err(invalid());
            }
            Ok(date)
        })
        .transpose()?;
    let id = topics::subscribe(
        &mut connect(&state).await?,
        r.user_id,
        &r.topic,
        actor,
        date,
    )
    .await?;
    Ok(created(
        id,
        json!({"user_id":r.user_id,"topic":r.topic,"subscription_id":id}),
    ))
}

/// A stale subscription selector must never follow a later opt-in.
pub(super) async fn unsubscribe(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Json(r): Json<UnsubscribeRequest>,
) -> AdminResult<Response> {
    if r.topic != r.confirm {
        return Err(invalid());
    }
    let mut db = connect(&state).await?;
    let user = target(&db, r.user).await?;
    if !topics::unsubscribe(&mut db, user, &r.topic, r.subscription, actor).await? {
        return Err(AdminError::conflict("Subscription is no longer active"));
    }
    Ok(created(
        r.subscription,
        json!({"user_id":user,"topic":r.topic,"subscription_id":r.subscription}),
    ))
}

/// Include historical keys from releases and subscriptions.
pub(super) async fn topics(
    Extension(state): Extension<AnkhWebState>,
    Query(q): Query<ListQuery>,
) -> Reply {
    let page = Page::<String>::new("topics", &q)?;
    let cfg = &state.config().updates;
    let sql=format!("WITH catalog AS (
 SELECT unnest($2::text[]) AS topic UNION SELECT topic FROM email_releases UNION SELECT topic FROM email_subscriptions
 ), report AS (
 SELECT c.topic AS key,NOT (c.topic=ANY($2)) AS retired,
 (SELECT jsonb_object_agg(reason,total) FROM (
 SELECT {ELIGIBILITY} AS reason,count(*) AS total FROM email_subscriptions s JOIN users u ON u.id=s.user_id
 WHERE s.topic=c.topic AND s.ended_at IS NULL GROUP BY 1) counts) AS eligibility,
 (SELECT count(*) FROM email_recipients r WHERE r.topic=c.topic AND r.test_id IS NULL AND r.state IN ('pending','in-flight')) AS outstanding,
 (SELECT e.id FROM email_releases e WHERE e.topic=c.topic ORDER BY created_at DESC,id DESC LIMIT 1) AS latest_release
 FROM catalog c WHERE ($3::text IS NULL OR c.topic=$3) AND ($4::text IS NULL OR c.topic>$4) ORDER BY c.topic LIMIT $5)
 SELECT to_jsonb(report),to_jsonb(report.key) FROM report ORDER BY key");
    let rows = connect(&state)
        .await?
        .client()
        .query(
            &sql,
            &[
                &cfg.test_user_id,
                &keys(&state),
                &q.topic,
                &page.after,
                &page.fetch,
            ],
        )
        .await?;
    if rows.is_empty() && q.topic.is_some() && page.after.is_none() {
        return Err(missing());
    }
    let mut result = page.finish(rows)?;
    for item in result["items"].as_array_mut().expect("list items") {
        if let Some(topic) = cfg.topics.iter().find(|t| item["key"] == t.key) {
            item["label"] = json!(topic.label);
            item["consent_version"] = json!(topic.consent_version);
            item["consent_text"] = json!(topic.description);
        }
        if item["eligibility"].is_null() {
            item["eligibility"] = json!({})
        }
    }
    Ok(Json(result))
}

/// Return each current choice alongside a separate page of decisions.
pub(super) async fn lookup(
    Extension(state): Extension<AnkhWebState>,
    Query(q): Query<ListQuery>,
    Json(user): Json<UserTargetRequest>,
) -> AdminResult<Response> {
    let db = connect(&state).await?;
    let id = target(&db, user).await?;
    let page = Page::<(String, i64)>::new(("user", id), &q)?;
    let sql=format!("WITH catalog AS (
 SELECT unnest($2::text[]) AS topic UNION SELECT topic FROM email_subscriptions WHERE user_id=$3
 )
 SELECT u.email,u.account_state,coalesce((SELECT jsonb_agg(to_jsonb(choice) ORDER BY choice.topic) FROM (
 SELECT c.topic,s.id AS subscription_id,s.id IS NOT NULL AND lower(btrim(s.address))=lower(btrim(u.email)) AS subscribed,
 coalesce(d.revision,0) AS revision,d.source,{ELIGIBILITY} AS eligibility
 FROM catalog c LEFT JOIN email_subscriptions s ON s.topic=c.topic AND s.user_id=u.id AND s.ended_at IS NULL
 LEFT JOIN LATERAL (SELECT revision,source FROM email_decisions WHERE user_id=u.id AND topic=c.topic ORDER BY revision DESC LIMIT 1) d ON true
 WHERE $4::text IS NULL OR c.topic=$4) choice),'[]'),u.verified_at IS NOT NULL
 FROM users u WHERE u.id=$3");
    let row = db
        .client()
        .query_opt(
            &sql,
            &[
                &state.config().updates.test_user_id,
                &keys(&state),
                &id,
                &q.topic,
            ],
        )
        .await?
        .ok_or_else(missing)?;
    let rows = if q.history.unwrap_or(false) {
        let (topic, revision) = page.after.clone().unzip();
        db.client().query("SELECT to_jsonb(d),jsonb_build_array(topic,revision) FROM email_decisions d
 WHERE user_id=$1 AND ($2::text IS NULL OR topic=$2) AND ($3::text IS NULL OR (topic,revision)>($3,$4))
 ORDER BY topic,revision LIMIT $5",&[&id,&q.topic,&topic,&revision,&page.fetch]).await?
    } else {
        vec![]
    };
    let mut result = page.finish(rows)?;
    result["user_id"] = json!(id);
    result["email"] = json!(row.try_get::<_, String>(0)?);
    result["account_state"] = json!(row.try_get::<_, String>(1)?);
    result["verified"] = json!(row.try_get::<_, bool>(3)?);
    result["choices"] = row.try_get::<_, Value>(2)?;
    Ok(created(id, result))
}

/// Page active or ended subscriptions in ID order.
pub(super) async fn subscribers(
    Extension(state): Extension<AnkhWebState>,
    Path(topic): Path<String>,
    Query(q): Query<ListQuery>,
) -> Reply {
    let page = Page::<Uuid>::new(("subscribers", &topic), &q)?;
    let ended = match q.state.as_deref().unwrap_or("active") {
        "active" => false,
        "ended" => true,
        _ => return Err(invalid()),
    };
    let sql=format!("WITH report AS (
 SELECT s.id AS subscription_id,s.user_id,s.started_at,s.ended_at,{MASK} AS destination,{ELIGIBILITY} AS eligibility
 FROM email_subscriptions s JOIN users u ON u.id=s.user_id WHERE s.topic=$3 AND (s.ended_at IS NOT NULL)=$4
 AND ($5::uuid IS NULL OR s.id>$5))
 SELECT to_jsonb(report),to_jsonb(subscription_id) FROM report WHERE $6::boolean IS NULL OR (eligibility='eligible')=$6
 ORDER BY subscription_id LIMIT $7");
    let rows = connect(&state)
        .await?
        .client()
        .query(
            &sql,
            &[
                &state.config().updates.test_user_id,
                &keys(&state),
                &topic,
                &ended,
                &page.after,
                &q.eligible,
                &page.fetch,
            ],
        )
        .await?;
    Ok(Json(page.finish(rows)?))
}

/// Keep tests and subscriber rows in distinct lists.
pub(super) async fn recipients(
    Extension(state): Extension<AnkhWebState>,
    Path(id): Path<Uuid>,
    Query(q): Query<ListQuery>,
    Json(r): Json<RecipientsRequest>,
) -> Reply {
    let db = connect(&state).await?;
    db.client()
        .query_opt("SELECT FROM email_releases WHERE id=$1", &[&id])
        .await?
        .ok_or_else(missing)?;
    let user = match r.user {
        Some(u) => Some(target(&db, u).await?),
        None => None,
    };
    let page = Page::<Uuid>::new(("recipients", id, user), &q)?;
    let sql=format!("WITH report AS (
 SELECT r.id,r.test_id,r.subscription_id,s.user_id,{MASK} AS destination,{EFFECTIVE} AS state,r.reason,
 CASE WHEN $4 THEN CASE ({ELIGIBILITY}) WHEN 'operator' THEN 'eligible' WHEN 'eligible' THEN 'not-operator' ELSE ({ELIGIBILITY}) END ELSE ({ELIGIBILITY}) END AS eligibility,
 (SELECT count(*) FROM email_attempts a WHERE a.recipient_id=r.id) AS attempt_count
 FROM email_recipients r JOIN email_subscriptions s ON s.id=r.subscription_id JOIN users u ON u.id=s.user_id
 WHERE r.release_id=$3 AND (r.test_id IS NOT NULL)=$4 AND ($5::uuid IS NULL OR r.id>$5) AND ($6::uuid IS NULL OR u.id=$6))
 SELECT to_jsonb(report),to_jsonb(id) FROM report
 WHERE ($7::boolean IS NULL OR (eligibility='eligible')=$7) AND ($8::text IS NULL OR state=$8)
 ORDER BY id LIMIT $9");
    let rows = db
        .client()
        .query(
            &sql,
            &[
                &state.config().updates.test_user_id,
                &keys(&state),
                &id,
                &q.tests.unwrap_or(false),
                &page.after,
                &user,
                &q.eligible,
                &q.state,
                &page.fetch,
            ],
        )
        .await?;
    Ok(Json(page.finish(rows)?))
}
