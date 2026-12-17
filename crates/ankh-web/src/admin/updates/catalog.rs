//! Product-local topic catalog. Retired keys cannot be reused.

use ankh_types::update_admin::{ListQuery, TopicCreateRequest, TopicEditRequest};
use axum::{
    Extension, Json,
    extract::{Path, Query},
};
use serde_json::Value;
use tokio_postgres::GenericClient;
use uuid::Uuid;

use super::{AdminError, AdminResult, AnkhWebState, Reply, connect, invalid, missing, page::Page};

/// Discarding an expired test releases the topic while preserving the attempt.
const BLOCKING: &str = "SELECT e.id FROM email_releases e WHERE e.topic=t.key AND
 (e.state='draft' OR EXISTS (SELECT FROM email_recipients r WHERE r.release_id=e.id
 AND r.state IN ('pending','in-flight') AND NOT (e.state='discarded' AND r.test_id IS NOT NULL)))
 ORDER BY e.id";

/// Built-in membership includes all accounts, regardless of access.
const COUNTS: &str = "t.*,t.retired_at IS NOT NULL AS retired,
 CASE WHEN t.key='users' THEN (SELECT count(*) FROM users)
 ELSE (SELECT count(*) FROM email_subscriptions s WHERE s.topic=t.key AND s.ended_at IS NULL)
 END AS active_count,
 CASE WHEN t.retired_at IS NOT NULL THEN 0
 WHEN t.key='users' THEN (SELECT count(*) FROM users WHERE verified_at IS NOT NULL)
 ELSE (SELECT count(*) FROM email_subscriptions s JOIN account_standing u ON s.user_id=u.id
 WHERE s.topic=t.key AND s.ended_at IS NULL AND u.account_state='active'
 AND u.verified_at IS NOT NULL AND lower(btrim(u.email))=lower(btrim(s.address)))
 END AS eligible_count,
 CASE WHEN t.key='users' THEN (SELECT count(*) FROM users WHERE verified_at IS NULL) END AS unverified_count";

/// Bound path and audit identifiers to the catalog key grammar.
pub(super) fn valid(key: &str) -> bool {
    key.len() <= 64
        && key.split('-').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// Labels are plain text. The mail renderer escapes HTML at output.
fn label(value: &str) -> AdminResult<&str> {
    let text = value.trim();
    if text.is_empty() || text.chars().count() > 100 || value.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(text)
}

/// Read a single key from the same snapshot as its counts and blockers.
async fn detail(db: &impl GenericClient, key: &str) -> Reply {
    if !valid(key) {
        return Err(invalid());
    }
    let sql = format!(
        "SELECT to_jsonb(report) FROM (SELECT {COUNTS},ARRAY({BLOCKING}) AS blocking_release_ids FROM email_topics t WHERE key=$1) report"
    );
    let value: Value = db
        .query_opt(&sql, &[&key])
        .await?
        .ok_or_else(missing)?
        .try_get(0)?;
    Ok(Json(value))
}

/// Show historical metadata even after retirement.
pub(super) async fn show(
    Extension(state): Extension<AnkhWebState>,
    Path(key): Path<String>,
) -> Reply {
    detail(connect(&state).await?.client(), &key).await
}

/// Page active topics in key order unless the caller requests all keys.
pub(super) async fn list(
    Extension(state): Extension<AnkhWebState>,
    Query(q): Query<ListQuery>,
) -> Reply {
    let page = Page::<String>::new("topics", &q)?;
    let sql = format!(
        "SELECT to_jsonb(report),to_jsonb(key) FROM (SELECT {COUNTS}
 FROM email_topics t WHERE ($1 OR t.retired_at IS NULL) AND ($2::text IS NULL OR t.key>$2)
 ORDER BY t.key LIMIT $3) report ORDER BY key"
    );
    let rows = connect(&state)
        .await?
        .client()
        .query(&sql, &[&q.all.unwrap_or(false), &page.after, &page.fetch])
        .await?;
    Ok(Json(page.finish(rows)?))
}

/// Reserve a permanent key with no members.
pub(super) async fn create(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Json(r): Json<TopicCreateRequest>,
) -> Reply {
    if !valid(&r.key) {
        return Err(invalid());
    }
    if r.key == "users" {
        return Err(AdminError::conflict("Reserved topic"));
    }
    let text = label(&r.label)?;
    let mut db = connect(&state).await?;
    let tx = db.client_mut().transaction().await?;
    let inserted=tx.execute(
        "INSERT INTO email_topics(key,label,changed_by) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
        &[&r.key,&text,&actor],
    ).await?;
    if inserted == 0 {
        return Err(AdminError::conflict("Topic key already reserved"));
    }
    let result = detail(&tx, &r.key).await?;
    tx.commit().await?;
    Ok(result)
}

/// Correct a label without changing existing mail or memberships.
pub(super) async fn edit(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Path(key): Path<String>,
    Json(r): Json<TopicEditRequest>,
) -> Reply {
    change(&state, actor, &key, Some(label(&r.label)?)).await
}

/// Retire the key permanently.
pub(super) async fn retire(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Path(key): Path<String>,
) -> Reply {
    change(&state, actor, &key, None).await
}

/// Acquire the topic lock before taking a new statement snapshot of blocking
/// work.
async fn change(state: &AnkhWebState, actor: Uuid, key: &str, new_label: Option<&str>) -> Reply {
    if !valid(key) {
        return Err(invalid());
    }
    if key == "users" {
        return Err(AdminError::conflict("Reserved topic"));
    }
    let mut db = connect(state).await?;
    let tx = db.client_mut().transaction().await?;
    let locked = tx
        .query_opt(
            "SELECT retired_at IS NOT NULL FROM email_topics WHERE key=$1 FOR NO KEY UPDATE",
            &[&key],
        )
        .await?
        .ok_or_else(missing)?;
    if locked.try_get::<_, bool>(0)? {
        return Err(AdminError::conflict("Topic is retired"));
    }
    let sql = format!("SELECT ARRAY({BLOCKING}) FROM email_topics t WHERE key=$1");
    let ids: Vec<Uuid> = tx.query_one(&sql, &[&key]).await?.try_get(0)?;
    if !ids.is_empty() {
        return Err(AdminError::conflict(format!("Blocking releases {ids:?}")));
    }
    tx.execute(
        "UPDATE email_topics SET label=coalesce($3,label),changed_by=$2,
 changed_at=statement_timestamp(),retired_at=CASE WHEN $3 IS NULL THEN statement_timestamp() END
 WHERE key=$1 AND retired_at IS NULL AND label IS DISTINCT FROM $3",
        &[&key, &actor, &new_label],
    )
    .await?;
    let result = detail(&tx, key).await?;
    tx.commit().await?;
    Ok(result)
}
