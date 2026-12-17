//! Release and attempt reports. No query selects tokens or destinations.

use ankh_types::update_admin::ListQuery;
use axum::{
    Extension, Json,
    extract::{Path, Query},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{AnkhWebState, Reply, connect, dispatch, invalid, missing, page::Page};

/// Expiry changes only the report. The original attempt stays open.
pub(super) const EFFECTIVE: &str = "CASE WHEN r.state='in-flight' AND EXISTS (
 SELECT FROM email_attempts a WHERE a.recipient_id=r.id AND a.outcome='in-flight'
 AND a.deadline<=statement_timestamp()) THEN 'unknown' ELSE r.state END";

/// Anonymous unknowns have no open recipient and cannot block completion.
const STATE: &str = "CASE WHEN e.state='confirmed' AND NOT EXISTS (
 SELECT FROM email_recipients r WHERE r.release_id=e.id AND r.test_id IS NULL
 AND r.state IN ('pending','in-flight')) THEN 'complete' ELSE e.state END";

/// Explicit fields keep large bodies out of release lists.
const FIELDS: &str =
    "e.id,e.topic,t.label,t.retired_at,e.release_key AS key,e.subject,e.sender,e.created_by,e.created_at,
 e.confirmed_by,e.confirmed_at,e.cancelled_by,e.cancelled_at,e.audience_size,e.exclusions";

/// Find releases, including historical drafts and completed sends.
pub(super) async fn list(
    Extension(state): Extension<AnkhWebState>,
    Query(q): Query<ListQuery>,
) -> Reply {
    let page = Page::<Uuid>::new("releases", &q)?;
    let sql = format!(
        "SELECT to_jsonb(report),to_jsonb(report.id) FROM (
 SELECT {FIELDS},{STATE} AS state FROM email_releases e JOIN email_topics t ON t.key=e.topic
 WHERE ($1::uuid IS NULL OR e.id>$1) AND ($2::text IS NULL OR e.topic=$2)
 AND ($3::text IS NULL OR e.release_key=$3)) report
 WHERE $4::text IS NULL OR state=$4 ORDER BY report.id LIMIT $5"
    );
    let rows = connect(&state)
        .await?
        .client()
        .query(
            &sql,
            &[&page.after, &q.topic, &q.key, &q.state, &page.fetch],
        )
        .await?;
    Ok(Json(page.finish(rows)?))
}

/// Choose a single frozen body instead of the summary.
#[derive(Deserialize)]
pub(super) struct Show {
    /// Stored format.
    part: Option<String>,
}

/// Read counts and deletion counters in a single statement snapshot.
pub(super) async fn show(
    Extension(state): Extension<AnkhWebState>,
    Path(id): Path<Uuid>,
    Query(q): Query<Show>,
) -> Reply {
    let db = connect(&state).await?;
    if let Some(part) = q.part {
        let field = match part.as_str() {
            "html" => "html_template",
            "text" => "text_template",
            "markdown" => "markdown",
            _ => return Err(invalid()),
        };
        let row = db
            .client()
            .query_opt(
                &format!("SELECT {field} FROM email_releases WHERE id=$1"),
                &[&id],
            )
            .await?
            .ok_or_else(missing)?;
        return Ok(Json(json!({"id":id,"body":row.try_get::<_,String>(0)?})));
    }
    let sql=format!("WITH totals AS (
 SELECT {EFFECTIVE} AS status,r.test_id IS NOT NULL AS test,false AS deleted,count(*) AS n
 FROM email_recipients r WHERE r.release_id=$1 GROUP BY 1,2
 UNION ALL SELECT state,false,true,total FROM email_deleted_counts WHERE release_id=$1
 ), grouped AS (
 SELECT replace(status,'-','_') AS status,sum(n) FILTER(WHERE NOT test) AS members,
 sum(n) FILTER(WHERE test) AS tests,sum(n) FILTER(WHERE deleted) AS anonymous FROM totals GROUP BY 1
 ), report AS (
 SELECT {FIELDS},{STATE} AS state,coalesce(c.mode,'off') AS mode,c.next_claim_at,
 coalesce((SELECT jsonb_object_agg(status,members) FROM grouped WHERE members IS NOT NULL),'{{}}') AS counts,
 coalesce((SELECT jsonb_object_agg(status,tests) FROM grouped WHERE tests IS NOT NULL),'{{}}') AS tests,
 coalesce((SELECT jsonb_object_agg(status,anonymous) FROM grouped WHERE anonymous IS NOT NULL),'{{}}') AS anonymous
 FROM email_releases e JOIN email_topics t ON t.key=e.topic LEFT JOIN email_dispatch_control c ON c.singleton WHERE e.id=$1)
 SELECT to_jsonb(report) FROM report");
    let mut result: Value = db
        .client()
        .query_opt(&sql, &[&id])
        .await?
        .ok_or_else(missing)?
        .try_get(0)?;
    let mut blockers = dispatch::blockers(&state);
    if !result["retired_at"].is_null() {
        blockers.push("retired topic")
    }
    if result["sender"] != state.mail().branding().sender {
        blockers.push("sender changed")
    }
    if result["mode"] != "live" {
        blockers.push("live mode required")
    }
    if result["tests"]["in_flight"].is_number() || result["tests"]["unknown"].is_number() {
        blockers.push("unresolved test")
    }
    result["blockers"] = json!(blockers);
    Ok(Json(result))
}

/// List open and resolved attempts without returning the unsubscribe digest.
pub(super) async fn attempts(
    Extension(state): Extension<AnkhWebState>,
    Path(id): Path<Uuid>,
    Query(q): Query<ListQuery>,
) -> Reply {
    let page = Page::<i32>::new(("attempts", id), &q)?;
    let db = connect(&state).await?;
    db.client()
        .query_opt("SELECT FROM email_recipients WHERE id=$1", &[&id])
        .await?
        .ok_or_else(missing)?;
    let rows=db.client().query("SELECT to_jsonb(report),to_jsonb(report.attempt_no) FROM (
 SELECT (SELECT e.sender FROM email_recipients r JOIN email_releases e ON e.id=r.release_id WHERE r.id=$1) AS sender,
 id,recipient_id,attempt_no,actor_id,started_at,deadline,finished_at,
 CASE WHEN outcome='in-flight' AND deadline<=statement_timestamp() THEN 'unknown' ELSE outcome END AS outcome,
 provider_id,error_code,resolved_by,resolved_at,evidence_ref,retry_requested
 FROM email_attempts WHERE recipient_id=$1 AND attempt_no>coalesce($2::integer,0)
 ORDER BY attempt_no LIMIT $3) report ORDER BY attempt_no",&[&id,&page.after,&page.fetch]).await?;
    Ok(Json(page.finish(rows)?))
}
