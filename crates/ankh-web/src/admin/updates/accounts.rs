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
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    AdminError, AdminResult, AnkhWebState, Reply, connect, created, invalid, missing, page::Page,
    releases::EFFECTIVE,
};
use crate::services::auth::normalize_email;

/// Optional delivery requires the original membership, address and active
/// account.
const ELIGIBILITY: &str = "CASE WHEN t.key='users' THEN
 CASE WHEN u.verified_at IS NULL THEN 'unverified' ELSE 'eligible' END
 WHEN s.id IS NULL THEN 'unsubscribed'
 WHEN s.ended_at IS NOT NULL THEN 'ended'
 WHEN t.retired_at IS NOT NULL THEN 'retired'
 WHEN u.account_state<>'active' THEN u.account_state
 WHEN u.verified_at IS NULL THEN 'unverified'
 WHEN lower(btrim(u.email))<>lower(btrim(s.address)) THEN 'address-mismatch'
 ELSE 'eligible' END";

/// Mask addresses before they leave the database.
const MASK: &str = "left(address,1)||'***@'||split_part(address,'@',2)";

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
    if r.topic == "users" {
        return Err(AdminError::conflict("Reserved topic"));
    }
    let id = topics::subscribe(&mut connect(&state).await?, r.user_id, &r.topic, actor).await?;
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
    if r.topic == "users" {
        return Err(AdminError::conflict("Reserved topic"));
    }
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

/// Return each latest membership and a separate page of membership periods.
pub(super) async fn lookup(
    Extension(state): Extension<AnkhWebState>,
    Query(q): Query<ListQuery>,
    Json(user): Json<UserTargetRequest>,
) -> AdminResult<Response> {
    let db = connect(&state).await?;
    let id = target(&db, user).await?;
    let page = Page::<(String, String, Uuid)>::new(("user", id), &q)?;
    let sql=format!("SELECT u.email,u.account_state,u.verified_at IS NOT NULL,
 coalesce((SELECT jsonb_agg(to_jsonb(choice) ORDER BY choice.topic) FROM (
 SELECT t.key AS topic,t.label,t.retired_at,s.id AS subscription_id,
 t.key='users' OR (s.id IS NOT NULL AND s.ended_at IS NULL) AS subscribed,
 CASE WHEN t.key='users' THEN jsonb_build_object('state','automatic')
 WHEN s.id IS NULL THEN jsonb_build_object('state','never')
 ELSE jsonb_build_object('id',s.id,'state',CASE WHEN s.ended_at IS NULL THEN 'active' ELSE 'ended' END)
 END AS membership,s.started_via,s.ended_via,{ELIGIBILITY} AS eligibility
 FROM email_topics t LEFT JOIN LATERAL (
 SELECT * FROM email_subscriptions WHERE user_id=u.id AND topic=t.key
 ORDER BY started_at DESC,id DESC LIMIT 1) s ON true
 WHERE $2::text IS NULL OR t.key=$2) choice),'[]')
 FROM account_standing u WHERE u.id=$1");
    let row = db
        .client()
        .query_opt(&sql, &[&id, &q.topic])
        .await?
        .ok_or_else(missing)?;
    let choices: Value = row.try_get(3)?;
    if q.topic.is_some() && choices.as_array().is_some_and(Vec::is_empty) {
        return Err(missing());
    }
    let rows = if q.history.unwrap_or(false) {
        let (topic, start, period) = match &page.after {
            Some((topic, start, period)) => (Some(topic), Some(start), Some(period)),
            None => (None, None, None),
        };
        db.client().query("SELECT to_jsonb(s)-'address',jsonb_build_array(topic,started_at,id) FROM email_subscriptions s
 WHERE user_id=$1 AND ($2::text IS NULL OR topic=$2) AND ($3::text IS NULL OR (topic,started_at,id)>($3,$4::text::timestamptz,$5::uuid))
 ORDER BY topic,started_at,id LIMIT $6",&[&id,&q.topic,&topic,&start,&period,&page.fetch]).await?
    } else {
        vec![]
    };
    let mut result = page.finish(rows)?;
    result["user_id"] = json!(id);
    result["email"] = json!(row.try_get::<_, String>(0)?);
    result["account_state"] = json!(row.try_get::<_, String>(1)?);
    result["verified"] = json!(row.try_get::<_, bool>(2)?);
    result["choices"] = choices;
    Ok(created(id, result))
}

/// Page optional subscription periods or automatic account memberships.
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
    let db = connect(&state).await?;
    db.client()
        .query_opt("SELECT FROM email_topics WHERE key=$1", &[&topic])
        .await?
        .ok_or_else(missing)?;
    let sql=format!("WITH members AS (
 SELECT s.id AS page_id,s.id AS subscription_id,s.user_id,s.started_at,s.ended_at,s.started_via,s.ended_via,s.address,{ELIGIBILITY} AS eligibility
 FROM email_subscriptions s JOIN account_standing u ON u.id=s.user_id JOIN email_topics t ON t.key=s.topic
 WHERE s.topic=$1 AND (s.ended_at IS NOT NULL)=$2 AND ($3::uuid IS NULL OR s.id>$3)
 UNION ALL SELECT id,NULL,id,NULL,NULL,NULL,NULL,email,
 CASE WHEN verified_at IS NULL THEN 'unverified' ELSE 'eligible' END FROM users
 WHERE $1='users' AND NOT $2 AND ($3::uuid IS NULL OR id>$3))
 SELECT (to_jsonb(members)-'address'-'page_id')||jsonb_build_object('destination',{MASK}),to_jsonb(page_id)
 FROM members WHERE $4::boolean IS NULL OR (eligibility='eligible')=$4 ORDER BY page_id LIMIT $5");
    let rows = db
        .client()
        .query(
            &sql,
            &[&topic, &ended, &page.after, &q.eligible, &page.fetch],
        )
        .await?;
    Ok(Json(page.finish(rows)?))
}

/// Keep tests and live rows separate. Never expose a review value in the
/// reason.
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
 SELECT r.id,r.test_id,r.subscription_id,u.id AS user_id,coalesce(r.account_address,s.address) AS address,
 {EFFECTIVE} AS state,CASE WHEN r.state IN ('skipped','failed') THEN r.reason END AS reason,
 CASE WHEN r.account_id IS NULL THEN {ELIGIBILITY}
 WHEN t.retired_at IS NOT NULL THEN 'retired'
 WHEN lower(btrim(r.account_address))<>lower(btrim(u.email)) THEN 'address-mismatch'
 WHEN u.verified_at IS NULL THEN 'unverified'
 WHEN r.test_id IS NOT NULL AND u.id IS DISTINCT FROM $1::uuid THEN 'not-operator'
 WHEN r.test_id IS NOT NULL AND u.account_state<>'active' THEN u.account_state
 ELSE 'eligible' END AS eligibility,
 (SELECT count(*) FROM email_attempts a WHERE a.recipient_id=r.id) AS attempt_count
 FROM email_recipients r JOIN email_topics t ON t.key=r.topic
 LEFT JOIN email_subscriptions s ON s.id=r.subscription_id JOIN account_standing u ON u.id=coalesce(r.account_id,s.user_id)
 WHERE r.release_id=$2 AND (r.test_id IS NOT NULL)=$3 AND ($4::uuid IS NULL OR r.id>$4) AND ($5::uuid IS NULL OR u.id=$5))
 SELECT (to_jsonb(report)-'address')||jsonb_build_object('destination',{MASK}),to_jsonb(id) FROM report
 WHERE ($6::boolean IS NULL OR (eligibility='eligible')=$6) AND ($7::text IS NULL OR state=$7)
 ORDER BY id LIMIT $8");
    let rows = db
        .client()
        .query(
            &sql,
            &[
                &state.config().updates.test_user_id,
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
