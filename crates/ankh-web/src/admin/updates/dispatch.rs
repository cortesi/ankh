//! Draft control, explicit recovery and one submission per claim.

use ankh_db::delivery::{
    self, Claim, Decision, Draft, Outcome, Request, Review, Selection, Settings,
};
use ankh_mail::{TopicOutcome, TopicTemplate, render_topic};
use ankh_types::update_admin::{
    ConfirmRequest, ConfirmResponse, DryRunRequest, KeyRequest, ModeRequest, PreviewRequest,
    ResolveRequest, StepRequest, StepResponse, TestRequest,
};
use axum::{Extension, Json, extract::Path, http::StatusCode, response::Response};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use url::{Position, Url};
use uuid::Uuid;

use super::{
    AdminError, AdminResult, AnkhWebState, Reply, connect, created, disabled, invalid, missing,
};

/// Confirm the public host, including any nonstandard port.
pub(super) fn host(state: &AnkhWebState) -> AdminResult<String> {
    let url = Url::parse(&state.mail().link_url("")).map_err(|_| disabled())?;
    if !url.has_host() {
        return Err(disabled());
    }
    Ok(url[Position::BeforeHost..Position::AfterPort].to_owned())
}

/// Return all configuration failures so the operator can correct them together.
pub(super) fn blockers(state: &AnkhWebState) -> Vec<&'static str> {
    let cfg = &state.config().updates;
    let mail = state.mail();
    let mut reasons = vec![];
    if cfg.min_interval_ms <= 0 {
        reasons.push("UPDATES_MIN_INTERVAL_MS")
    }
    if cfg.max_attempts <= 0 {
        reasons.push("UPDATES_MAX_ATTEMPTS")
    }
    if mail.topic_transport().is_none() {
        reasons.push("transport")
    }
    if render_topic(mail.branding(), "Updates", true, "Updates", "Updates").is_err() {
        reasons.push("mail branding")
    }
    reasons
}

/// A live claim receives a fresh snapshot of application configuration.
fn settings(state: &AnkhWebState) -> AdminResult<Settings> {
    let cfg = &state.config().updates;
    if !blockers(state).is_empty() {
        return Err(disabled());
    }
    Ok(Settings {
        test_user: cfg.test_user_id,
        sender: state.mail().branding().sender.clone(),
        min_interval_ms: cfg.min_interval_ms,
        max_attempts: cfg.max_attempts,
        deadline_secs: 60,
    })
}

/// Inspect the service without contacting the mail provider.
pub(super) async fn doctor(Extension(state): Extension<AnkhWebState>) -> Reply {
    let db = connect(&state).await?;
    let version = db
        .version()
        .await
        .map_err(|_| AdminError::internal("schema read failed"))?;
    let cfg = &state.config().updates;
    let mail = state.mail();
    let branding = mail.branding();
    let mut result = json!({"host":host(&state).unwrap_or_default(),"origin":mail.link_url(""),"public_link_origin":mail.link_url(""),"product":branding.app_name,
 "schema_version":version,"transport":mail.topic_transport(),"sender":branding.sender,"test_user_id":cfg.test_user_id,"min_interval_ms":cfg.min_interval_ms,"max_attempts":cfg.max_attempts,"missing":blockers(&state),"mode":"off","revision":0});
    if version >= Some(5) {
        result["paused"] = json!(
            db.client()
                .query_one(
                    "SELECT coalesce((SELECT paused FROM worker_control WHERE id=1),true)",
                    &[]
                )
                .await?
                .try_get::<_, bool>(0)?
        );
    }
    if version >= Some(4) {
        result["open_work"] = db
            .client()
            .query_one(
                "SELECT jsonb_build_object(
          'drafts',(SELECT count(*) FROM email_releases WHERE state='draft'),
          'pending',(SELECT count(*) FROM email_recipients WHERE state='pending'),
          'unresolved',(SELECT count(*) FROM email_recipients WHERE state='in-flight'))",
                &[],
            )
            .await?
            .try_get(0)?;
    }
    if let Some(id) = cfg.test_user_id {
        result["test_user_active"] = json!(
            db.client()
                .query_opt(
                    "SELECT FROM account_standing WHERE id=$1 AND account_state='active'",
                    &[&id]
                )
                .await?
                .is_some()
        );
    }
    if cfg.test_user_id.is_none() {
        result["missing"]
            .as_array_mut()
            .expect("missing settings list")
            .push(json!("UPDATES_TEST_USER_ID"));
    }
    if version >= Some(3)
        && let Some(row) = db
            .client()
            .query_opt(
                "SELECT to_jsonb(c) - 'singleton' FROM email_dispatch_control c WHERE singleton",
                &[],
            )
            .await?
    {
        let control: serde_json::Map<String, serde_json::Value> = row
            .try_get::<_, serde_json::Value>(0)?
            .as_object()
            .cloned()
            .ok_or_else(invalid)?;
        result
            .as_object_mut()
            .expect("doctor is an object")
            .extend(control);
    }
    Ok(Json(result))
}

/// Turning mail off requires no working sender.
pub(super) async fn mode(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Json(r): Json<ModeRequest>,
) -> Reply {
    if r.confirm != host(&state)? {
        return Err(invalid());
    }
    if r.mode != "off" {
        settings(&state)?;
    }
    let revision = delivery::set_mode(
        connect(&state).await?.client_mut(),
        actor,
        &r.mode,
        r.revision,
    )
    .await?;
    Ok(Json(json!({"revision":revision,"mode":r.mode})))
}

/// Store the exact templates returned for review.
pub(super) async fn preview(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Json(r): Json<PreviewRequest>,
) -> AdminResult<Response> {
    let mut db = connect(&state).await?;
    let row = db
        .client()
        .query_opt(
            "SELECT label,retired_at IS NOT NULL FROM email_topics WHERE key=$1",
            &[&r.topic],
        )
        .await?
        .ok_or_else(missing)?;
    if row.try_get::<_, bool>(1)? {
        return Err(AdminError::conflict("Topic is retired"));
    }
    let label: String = row.try_get(0)?;
    let branding = state.mail().branding();
    let template = render_topic(branding, &label, r.topic != "users", &r.subject, &r.body)
        .map_err(|_| invalid())?;
    let id = delivery::preview(
        db.client_mut(),
        actor,
        Draft {
            topic: &r.topic,
            key: &r.key,
            subject: &template.subject,
            markdown: &r.body,
            text_template: &template.text_body,
            html_template: &template.html_body,
            sender: &branding.sender,
            label: &label,
            test_only: r.test_only,
            replace: r.replace,
        },
    )
    .await?;
    let row = db
        .client()
        .query_one(
            "SELECT audience_size,exclusions FROM email_releases WHERE id=$1",
            &[&id],
        )
        .await?;
    Ok(created(
        id,
        json!({"id":id,"topic":r.topic,"key":r.key,"subject":template.subject,"sender":branding.sender,"audience_size":row.try_get::<_,i64>(0)?,"exclusions":row.try_get::<_,serde_json::Value>(1)?,"text":template.text_body,"html":template.html_body}),
    ))
}

/// Discard the named draft.
pub(super) async fn discard(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Path(id): Path<Uuid>,
    Json(r): Json<KeyRequest>,
) -> Reply {
    delivery::discard(connect(&state).await?.client_mut(), actor, id, &r.confirm).await?;
    Ok(Json(json!({"id":id,"state":"discarded"})))
}

/// Cancel pending work without interrupting committed claims.
pub(super) async fn cancel(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Path(id): Path<Uuid>,
    Json(r): Json<KeyRequest>,
) -> Reply {
    delivery::cancel(connect(&state).await?.client_mut(), actor, id, &r.confirm).await?;
    Ok(Json(json!({"id":id,"state":"cancelled"})))
}

/// Bind subsequent claims to the current control revision.
pub(super) async fn confirm(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Path(id): Path<Uuid>,
    Json(r): Json<ConfirmRequest>,
) -> AdminResult<Json<ConfirmResponse>> {
    let c = delivery::confirm(
        connect(&state).await?.client_mut(),
        actor,
        id,
        &r.confirm,
        &settings(&state)?,
        Review {
            host: &host(&state)?,
            hash: &r.review,
            only_user: r.only_user,
        },
    )
    .await?;
    Ok(Json(ConfirmResponse {
        revision: c.revision,
        skipped: c.skipped,
        empty: c.empty,
    }))
}

/// Reconcile a claim without calling the provider.
pub(super) async fn resolve(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Path(id): Path<Uuid>,
    Json(r): Json<ResolveRequest>,
) -> Reply {
    let decision = Decision {
        outcome: r.outcome.as_deref(),
        provider_id: r.message_id.as_deref(),
        evidence: r.evidence.as_deref(),
        retry: r.retry,
    };
    delivery::resolve(
        connect(&state).await?.client_mut(),
        actor,
        id,
        r.confirm.as_deref(),
        decision,
        settings(&state).ok().as_ref(),
    )
    .await?;
    Ok(Json(json!({"id":id,"retry":r.retry})))
}

/// Inspect the same target selection used for a claim without minting any
/// tokens.
pub(super) async fn dry_run(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Path(id): Path<Uuid>,
    Json(r): Json<DryRunRequest>,
) -> Reply {
    let mut db = connect(&state).await?;
    let key = match (r.operation.as_str(), r.request, r.confirm) {
        ("send", None, Some(key)) => Some(key),
        ("send", None, None) => Some(
            db.client()
                .query_opt("SELECT release_key FROM email_releases WHERE id=$1", &[&id])
                .await?
                .ok_or_else(missing)?
                .try_get(0)?,
        ),
        ("test", Some(_), None) => None,
        _ => return Err(invalid()),
    };
    let mut result = delivery::dry_run(
        db.client_mut(),
        actor,
        id,
        Selection {
            host: &host(&state)?,
            request: r.request,
            only_user: r.only_user,
            test_user: state.config().updates.test_user_id,
            key: key.as_deref(),
        },
    )
    .await?;
    let mut reasons = blockers(&state);
    if r.operation == "send"
        && result["topic"] != "users"
        && !state.mail().link_url("").starts_with("https://")
    {
        reasons.push("HTTPS required for unsubscribe")
    }
    if result["sender"].is_string() && result["sender"] != state.mail().branding().sender {
        reasons.push("sender changed")
    }
    result["blockers"]
        .as_array_mut()
        .ok_or_else(invalid)?
        .extend(reasons.into_iter().map(|s| json!(s)));
    Ok(Json(result))
}

/// Only a live subscription has an unsubscribe token. The database rechecks the
/// target.
async fn claim(
    state: &AnkhWebState,
    actor: Uuid,
    id: Uuid,
    request: Request<'_>,
    review: Review<'_>,
) -> AdminResult<(Claim, Option<String>)> {
    let mut db = connect(state).await?;
    let optional = matches!(request, Request::Subscriber { .. })
        && db
            .client()
            .query_opt(
                "SELECT topic<>'users' FROM email_releases WHERE id=$1",
                &[&id],
            )
            .await?
            .ok_or_else(missing)?
            .try_get::<_, bool>(0)?;
    let token = if optional {
        if !state.mail().link_url("").starts_with("https://") {
            return Err(disabled());
        }
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|_| AdminError::internal("randomness unavailable"))?;
        Some(URL_SAFE_NO_PAD.encode(bytes))
    } else {
        None
    };
    let digest = token.as_ref().map(|token| Sha256::digest(token.as_bytes()));
    let claim = delivery::claim(
        db.client_mut(),
        actor,
        id,
        request,
        &settings(state)?,
        digest.as_ref().map(|d| &d[..]),
        review,
    )
    .await?;
    Ok((claim, token))
}

/// Never send again to repair an interrupted write.
async fn submit(
    state: &AnkhWebState,
    mail: delivery::Mail,
    token: Option<&str>,
    test: bool,
) -> AdminResult<&'static str> {
    let branding = state.mail().branding();
    let url = token.map(|token| branding.link_url(&format!("/api/v1/email/unsubscribe/{token}")));
    let template = TopicTemplate {
        optional: mail.topic != "users",
        subject: mail.subject,
        text_body: mail.text_template,
        html_body: mail.html_template,
    };
    let result = match template.message(branding, &mail.address, url.as_deref(), test) {
        Ok(message) if branding.sender == mail.sender => state.mail().send_topic(&message).await,
        _ => TopicOutcome::Permanent("invalid_message".into()),
    };
    let (outcome, label) = match &result {
        TopicOutcome::Accepted(id) => (Outcome::Accepted(id), "accepted"),
        TopicOutcome::Temporary(code) => (Outcome::Temporary(code), "temporary"),
        TopicOutcome::Permanent(code) => (Outcome::Permanent(code), "permanent"),
        TopicOutcome::Uncertain => return Err(uncertain()),
    };
    delivery::finish(connect(state).await?.client_mut(), mail.attempt, outcome).await?;
    Ok(label)
}

/// Keep an ambiguous submission open for evidence.
fn uncertain() -> AdminError {
    AdminError::new(
        StatusCode::CONFLICT,
        "uncertain",
        "Check the attempt before continuing",
    )
}

/// Send or inspect one operator test.
pub(super) async fn test(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Path(id): Path<Uuid>,
    Json(r): Json<TestRequest>,
) -> Reply {
    let (claim, token) = claim(
        &state,
        actor,
        id,
        Request::Test(r.request),
        Review {
            host: &host(&state)?,
            hash: &r.review,
            only_user: r.only_user,
        },
    )
    .await?;
    let (recipient, attempt, outcome) = match claim {
        Claim::Send(mail) => (
            mail.recipient,
            mail.attempt,
            submit(&state, mail, token.as_deref(), true)
                .await?
                .to_owned(),
        ),
        Claim::Replay {
            recipient,
            attempt,
            outcome,
        } => (recipient, attempt, outcome),
        Claim::Wait => return Err(AdminError::rate_limited("Check next_claim_at")),
        _ => return Err(AdminError::conflict("Test unavailable")),
    };
    match outcome.as_str() {
        "accepted" => Ok(Json(
            json!({"request":r.request,"recipient_id":recipient,"attempt_id":attempt,"outcome":outcome}),
        )),
        "in-flight" | "unknown" => Err(uncertain()),
        _ => Err(AdminError::new(
            StatusCode::CONFLICT,
            "rejected",
            format!("Test attempt {attempt} rejected ({outcome})"),
        )),
    }
}

/// Read pending work with the partial claim index, without counting the
/// audience.
pub(super) async fn step(
    Extension(state): Extension<AnkhWebState>,
    Extension(actor): Extension<Uuid>,
    Path(id): Path<Uuid>,
    Json(r): Json<StepRequest>,
) -> AdminResult<Json<StepResponse>> {
    let (claim, token) = claim(
        &state,
        actor,
        id,
        Request::Subscriber {
            key: &r.confirm,
            revision: r.revision,
        },
        Review {
            host: &host(&state)?,
            hash: &r.review,
            only_user: r.only_user,
        },
    )
    .await?;
    let waiting = matches!(&claim, Claim::Wait);
    let (recipient_id, outcome, submitted) = match claim {
        Claim::Send(mail) => (
            Some(mail.recipient),
            Some(
                submit(&state, mail, token.as_deref(), false)
                    .await?
                    .to_owned(),
            ),
            true,
        ),
        Claim::Skipped(id) => (Some(id), Some("skipped".to_owned()), false),
        Claim::Done | Claim::Wait => (None, None, false),
        Claim::Replay { .. } => return Err(AdminError::internal("unexpected test replay")),
    };
    let row=connect(&state).await?.client().query_one("SELECT EXISTS(SELECT 1 FROM email_recipients WHERE release_id=$1 AND state='pending' AND test_id IS NULL),
 next_claim_at, greatest(0,ceil(extract(epoch FROM next_claim_at-clock_timestamp())*1000))::bigint
 FROM email_dispatch_control WHERE singleton",&[&id]).await?;
    Ok(Json(StepResponse {
        recipient_id,
        outcome,
        submitted,
        pending: waiting || row.try_get::<_, bool>(0)?,
        next_claim_at: Some(row.try_get::<_, DateTime<Utc>>(1)?.to_rfc3339()),
        wait_ms: (row.try_get::<_, i64>(2)? as u64).max(u64::from(waiting)),
    }))
}
