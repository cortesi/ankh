//! Use one selection for inspection, confirmation and direct tests.
use std::fmt::Write;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_postgres::{Client, IsolationLevel, Row, Transaction};
use uuid::Uuid;

use super::{
    Confirmation, Error, Settings, active_release, check_draft, control, drop_draft, enabled,
};
use crate::jobs;

/// Scope of an inspection. A request ID selects a direct test.
#[derive(Clone, Copy)]
pub struct Selection<'a> {
    /// Trusted product host.
    pub host: &'a str,
    /// Test request ID.
    pub request: Option<Uuid>,
    /// Require exactly this account.
    pub only_user: Option<Uuid>,
    /// Configured direct test account.
    pub test_user: Option<Uuid>,
    /// Confirmed key for live selections.
    pub key: Option<&'a str>,
}

/// Client confirmation of a displayed selection.
#[derive(Clone, Copy)]
pub struct Review<'a> {
    /// Trusted product host.
    pub host: &'a str,
    /// SHA-256 checksum shown by the dry run.
    pub hash: &'a str,
    /// Require exactly this account.
    pub only_user: Option<Uuid>,
}

/// One live or test target. Do not log these records.
pub(super) struct Target {
    /// Live recipient, absent for a direct check.
    recipient: Option<Uuid>,
    /// Destination account.
    pub(super) user: Uuid,
    /// Frozen envelope.
    pub(super) address: String,
    /// Original subscription, if any.
    subscription: Option<Uuid>,
    /// Reason to exclude this row.
    reason: Option<String>,
    /// Distinguish reviewed retries from earlier submissions.
    attempts: i32,
}

/// Load a direct test account without consulting subscriptions.
async fn direct(
    tx: &Transaction<'_>,
    user: Option<Uuid>,
    lock: bool,
) -> Result<Vec<Target>, Error> {
    let suffix = if lock { "FOR NO KEY UPDATE" } else { "" };
    let sql = format!("SELECT id,email,account_state FROM account_standing WHERE id=$1 {suffix}");
    let row = tx.query_opt(&sql, &[&user]).await?;
    Ok(row
        .into_iter()
        .map(|r| Target {
            user: r.get(0),
            address: r.get(1),
            recipient: None,
            subscription: None,
            attempts: 0,
            reason: (r.get::<_, &str>(2) != "active").then(|| r.get(2)),
        })
        .collect())
}

/// Lock account rows first in stable order. Account deletion cascades to
/// recipients. Read membership only after any such delete has finished.
async fn lock_targets(
    tx: &Transaction<'_>,
    id: Uuid,
    recipient: Option<Uuid>,
) -> Result<(), Error> {
    tx.query(
        "SELECT u.id FROM users u WHERE u.id IN (
        SELECT coalesce(r.account_id,s.user_id) FROM email_recipients r
        LEFT JOIN email_subscriptions s ON s.id=r.subscription_id
        WHERE r.release_id=$1 AND r.test_id IS NULL AND
        (CASE WHEN $2::uuid IS NULL THEN r.state IN ('pending','frozen') ELSE r.id=$2 END))
        ORDER BY u.id FOR NO KEY UPDATE",
        &[&id, &recipient],
    )
    .await?;
    tx.query(
        "SELECT s.id FROM email_subscriptions s
        JOIN email_recipients r ON s.id=r.subscription_id
        WHERE r.release_id=$1 AND r.test_id IS NULL AND
        (CASE WHEN $2::uuid IS NULL THEN r.state IN ('pending','frozen') ELSE r.id=$2 END)
        ORDER BY s.id FOR NO KEY UPDATE OF s",
        &[&id, &recipient],
    )
    .await?;
    Ok(())
}

/// Select all remaining work, or recheck a single claim or retry.
async fn live(
    tx: &Transaction<'_>,
    id: Uuid,
    recipient: Option<Uuid>,
    lock: bool,
) -> Result<Vec<Target>, Error> {
    if lock {
        lock_targets(tx, id, recipient).await?
    }
    let rows = tx.query(
        "SELECT r.id,u.id,coalesce(r.account_address,s.address),s.id,
        CASE WHEN s.ended_at IS NOT NULL THEN 'ended'
             WHEN u.verified_at IS NULL THEN 'unverified'
             WHEN s.id IS NOT NULL AND u.account_state<>'active' THEN u.account_state
             WHEN lower(btrim(u.email))<>lower(btrim(coalesce(r.account_address,s.address))) THEN 'address-mismatch' END,
        coalesce((SELECT max(attempt_no) FROM email_attempts WHERE recipient_id=r.id),0)
        FROM email_recipients r LEFT JOIN email_subscriptions s ON s.id=r.subscription_id
        JOIN account_standing u ON u.id=coalesce(r.account_id,s.user_id)
        WHERE r.release_id=$1 AND r.test_id IS NULL AND
        (CASE WHEN $2::uuid IS NULL THEN r.state IN ('pending','frozen') ELSE r.id=$2 END)
        ORDER BY u.id,r.id",
        &[&id,&recipient],
    ).await?;
    Ok(rows
        .into_iter()
        .map(|r| Target {
            recipient: Some(r.get(0)),
            user: r.get(1),
            address: r.get(2),
            subscription: r.get(3),
            reason: r.get(4),
            attempts: r.get(5),
        })
        .collect())
}

/// Keep the sole-member guard independent of the eligible audience.
/// Inactive members still count. A rejoin has a different subscription.
async fn guard(
    tx: &Transaction<'_>,
    row: &Row,
    targets: &[Target],
    only: Option<Uuid>,
    test: bool,
) -> Result<(), Error> {
    let Some(owner) = only else { return Ok(()) };
    let [target] = targets else {
        return Err(Error::Conflict);
    };
    if target.user != owner || target.reason.is_some() {
        return Err(Error::Conflict);
    }
    if test {
        return Ok(());
    }
    let topic: &str = row.get("topic");
    let count: i64 = if topic == "users" {
        tx.query_one("SELECT count(*) FROM users", &[])
            .await?
            .get(0)
    } else {
        tx.query_one(
            "SELECT count(*) FROM email_subscriptions WHERE topic=$1 AND ended_at IS NULL",
            &[&topic],
        )
        .await?
        .get(0)
    };
    if count != 1 || row.get::<_, i64>("audience_size") != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Check the immutable target under lock before a claim or retry.
pub(super) async fn eligible(
    tx: &Transaction<'_>,
    row: &Row,
    recipient: Uuid,
    only: Option<Uuid>,
) -> Result<Option<String>, Error> {
    let targets = live(tx, row.get("id"), Some(recipient), true).await?;
    guard(tx, row, &targets, only, false).await?;
    Ok(targets
        .into_iter()
        .find(|t| t.reason.is_none())
        .map(|t| t.address))
}

/// Arrays, strings, integers and nulls have one canonical representation.
fn checksum(value: &Value) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(value.to_string().as_bytes()) {
        write!(out, "{byte:02x}").expect("writing to String");
    }
    out
}

/// Bind each pending recipient to its latest confirmation. Resolving a
/// retry clears this value, so a standalone step cannot claim it.
pub(super) fn marker(actor: Uuid, revision: i64, review: Review<'_>) -> String {
    checksum(&json!([
        review.host,
        actor.to_string(),
        revision,
        review.hash,
        review.only_user.map(|u| u.to_string())
    ]))
}

/// Include the attempt count so a retry cannot reuse the original review.
fn hash(
    row: &Row,
    actor: Uuid,
    host: &str,
    request: Option<Uuid>,
    only: Option<Uuid>,
    targets: &[Target],
) -> String {
    let fields =
        ["subject", "markdown", "text_template", "html_template"].map(|k| row.get::<_, &str>(k));
    let content = checksum(&json!(fields));
    let list: Vec<_> = targets
        .iter()
        .filter(|t| t.reason.is_none())
        .map(|t| {
            json!([
                t.user.to_string(),
                t.address,
                t.subscription.map(|s| s.to_string()),
                t.attempts
            ])
        })
        .collect();
    checksum(&json!([
        host,
        if request.is_some() { "test" } else { "send" },
        actor.to_string(),
        row.get::<_, &str>("topic"),
        row.get::<_, Uuid>("id").to_string(),
        row.get::<_, &str>("release_key"),
        row.get::<_, &str>("sender"),
        content,
        request.map(|u| u.to_string()),
        only.map(|u| u.to_string()),
        list
    ]))
}

/// Recheck the configured account under its lock before creating any test.
pub(super) async fn test_target(
    tx: &Transaction<'_>,
    row: &Row,
    actor: Uuid,
    request: Uuid,
    user: Option<Uuid>,
    review: Review<'_>,
) -> Result<Target, Error> {
    let targets = direct(tx, user, true).await?;
    guard(tx, row, &targets, review.only_user, true).await?;
    if hash(
        row,
        actor,
        review.host,
        Some(request),
        review.only_user,
        &targets,
    ) != review.hash
    {
        return Err(Error::Conflict);
    }
    targets
        .into_iter()
        .find(|t| t.reason.is_none())
        .ok_or(Error::Disabled)
}

/// Read the complete selection in one read-only snapshot. No rate slot,
/// token, test or approval record is created.
pub async fn dry_run(
    db: &mut Client,
    actor: Uuid,
    id: Uuid,
    selection: Selection<'_>,
) -> Result<Value, Error> {
    let tx = db
        .build_transaction()
        .read_only(true)
        .isolation_level(IsolationLevel::RepeatableRead)
        .start()
        .await?;
    let row = tx.query_opt(
        "SELECT r.*, r.exclusions::text AS excluded,
        t.retired_at IS NULL AS active, coalesce(c.mode,'off') AS mode,
        c.next_claim_at>now() AS limited,
        coalesce((SELECT paused FROM worker_control WHERE id=1),true) AS paused,
        EXISTS(SELECT FROM email_recipients WHERE release_id=r.id AND test_id IS NOT NULL AND state='in-flight') AS testing
        FROM email_releases r JOIN email_topics t ON t.key=r.topic
        LEFT JOIN email_dispatch_control c ON c.singleton WHERE r.id=$1",
        &[&id],
    ).await?.ok_or(Error::Missing)?;
    let test = selection.request.is_some();
    let key: &str = row.get("release_key");
    if selection.key != (!test).then_some(key) {
        return Err(Error::Conflict);
    }
    let targets = if test {
        direct(&tx, selection.test_user, false).await?
    } else {
        live(&tx, id, None, false).await?
    };
    guard(&tx, &row, &targets, selection.only_user, test).await?;
    let review = hash(
        &row,
        actor,
        selection.host,
        selection.request,
        selection.only_user,
        &targets,
    );
    let mut recipients = Vec::new();
    let mut exclusions = Vec::new();
    for target in targets {
        if let Some(reason) = target.reason {
            exclusions.push(json!({"user_id":target.user.to_string(),"reason":reason}));
        } else {
            recipients.push(json!({"user_id":target.user.to_string(),"address":target.address,
                "subscription_id":target.subscription.map(|s|s.to_string()),"attempts":target.attempts}));
        }
    }
    let mode: &str = row.get("mode");
    let mut blockers = Vec::new();
    if row.get::<_, bool>("paused") {
        blockers.push("maintenance")
    }
    if mode == "off" || (!test && mode != "live") {
        blockers.push("mode")
    }
    if !row.get::<_, bool>("active") {
        blockers.push("retired")
    }
    if row.get::<_, bool>("testing") {
        blockers.push("unresolved-test")
    }
    if row.get::<_, Option<bool>>("limited") == Some(true) {
        blockers.push("rate-limit")
    }
    let state: &str = row.get("state");
    if !(state == "draft" || (!test && state == "confirmed")) {
        blockers.push("release-state")
    }
    if recipients.is_empty() {
        blockers.push(if test { "test-account" } else { "empty" })
    }
    let preview: Value = serde_json::from_str(row.get("excluded")).map_err(|_| Error::Invalid)?;
    tx.commit().await?;
    Ok(
        json!({"host":selection.host,"operation":if test{"test"}else{"send"},
        "topic":row.get::<_,&str>("topic"),"id":id.to_string(),"key":key,
        "sender":row.get::<_,&str>("sender"),"subject":row.get::<_,&str>("subject"),"count":recipients.len(),
        "recipients":recipients,"exclusions":exclusions,"preview_exclusions":preview,
        "audience_size":row.get::<_,i64>("audience_size"),"blockers":blockers,"mode":mode,
        "review":review,"request":selection.request.map(|r|r.to_string())}),
    )
}

/// Confirm exactly the rows reviewed in this transaction. Never repeat
/// selection during the transition, even if eligibility changes.
pub async fn confirm(
    db: &mut Client,
    actor: Uuid,
    id: Uuid,
    key: &str,
    settings: &Settings,
    review: Review<'_>,
) -> Result<Confirmation, Error> {
    let tx = db.transaction().await?;
    let revision = control(&tx, false, None).await?;
    let row = active_release(&tx, id, Some(key), review.only_user.is_some()).await?;
    enabled(&row, settings)?;
    let initial = row.get::<_, &str>("state") != "confirmed";
    if initial {
        check_draft(&tx, &row, false).await?
    }
    let mut targets = live(&tx, id, None, true).await?;
    guard(&tx, &row, &targets, review.only_user, false).await?;
    if hash(&row, actor, review.host, None, review.only_user, &targets) != review.hash {
        return Err(Error::Conflict);
    }
    if !jobs::budget(&tx, &format!("batch/{actor}"), 60).await? {
        return Err(Error::Budget);
    }
    targets.sort_by_key(|t| t.recipient);
    let ids: Vec<_> = targets.iter().filter_map(|t| t.recipient).collect();
    let reasons: Vec<_> = targets.iter().map(|t| t.reason.as_deref()).collect();
    let pending = targets.iter().filter(|t| t.reason.is_none()).count() as i64;
    tx.query(
        "SELECT id FROM email_recipients WHERE id=ANY($1) ORDER BY id FOR NO KEY UPDATE",
        &[&ids],
    )
    .await?;
    tx.execute(
        "UPDATE email_recipients r SET
        state=CASE WHEN a.reason IS NULL THEN 'pending' ELSE 'skipped' END,
        reason=coalesce(a.reason,$3)
        FROM unnest($1::uuid[],$2::text[]) AS a(id,reason) WHERE a.id=r.id",
        &[&ids, &reasons, &marker(actor, revision, review)],
    )
    .await?;
    let empty = initial && pending == 0;
    if empty {
        drop_draft(&tx, id, actor).await?
    } else if initial {
        tx.execute(
            "UPDATE email_releases SET state='confirmed',
             confirmed_at=clock_timestamp(), confirmed_by=$2 WHERE id=$1",
            &[&id, &actor],
        )
        .await?;
    }
    tx.commit().await?;
    let total = if initial {
        row.get("audience_size")
    } else {
        targets.len() as i64
    };
    Ok(Confirmation {
        revision,
        skipped: total - pending,
        empty,
    })
}
