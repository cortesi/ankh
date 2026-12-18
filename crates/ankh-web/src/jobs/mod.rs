//! Bounded worker loops. Topic sends always require a reviewed operator
//! request.
use std::{collections::HashMap, sync::Arc, time::Duration};

use ankh_db::{
    AnkhDbPool, Result,
    jobs::{self, Kind, Mail, Outcome, Purpose},
};
use ankh_mail::{Email, TopicOutcome, template};
use async_trait::async_trait;
use tokio::time::{Instant, timeout};
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::{AnkhWebState, ApiResult, MailState, lifecycle::Lifecycle};

/// Product work uses immutable outbox identities and its own target locks.
#[async_trait]
pub trait Handler: Send + Sync {
    /// Unique registration key.
    fn kind(&self) -> Kind;
    /// Recheck ordering, limits and target generation under the job lock.
    async fn eligible(&self, tx: &Transaction<'_>, target: Uuid) -> Result<bool>;
    /// Perform one bounded operation after the claim commits.
    async fn handle(&self, target: Uuid) -> Outcome;
    /// Only idempotent handlers may reclaim an expired attempt.
    fn replay_expired(&self) -> bool {
        true
    }
}

/// Render only from the committed claim. Do not retain raw links in state.
fn render(mail: &MailState, claim: &Mail) -> ApiResult<Email> {
    let token = &claim.token;
    let mut vars = HashMap::new();
    let name = match claim.purpose {
        Purpose::Verify | Purpose::Reset | Purpose::ConfirmEmail => {
            let (name, path) = match claim.purpose {
                Purpose::Verify => (template::EMAIL_VERIFICATION, "/verify-email"),
                Purpose::Reset => (template::PASSWORD_RESET, "/reset-password"),
                _ => (template::CONFIRM_EMAIL, "/confirm-email-change"),
            };
            vars.insert("action_url".into(), mail.action_url(path, token));
            name
        }
        Purpose::Invite | Purpose::WaitlistInvite => {
            let (name, url) = if let Some(org) = &claim.organization {
                vars.insert("org_name".into(), org.clone());
                (
                    template::ORG_INVITE,
                    mail.action_url("/accept-org-invite", token),
                )
            } else {
                (
                    template::WAITLIST_INVITE,
                    format!("{}?invite={token}", mail.link_url("/signup")),
                )
            };
            vars.insert("invite_url".into(), url);
            name
        }
        Purpose::Release => {
            vars.insert("login_url".into(), mail.link_url("/login"));
            template::WAITLIST_RELEASE
        }
        Purpose::ProviderVerify => {
            vars.insert(
                "action_url".into(),
                format!(
                    "{}#provider_verify={token}&provider_flow={}",
                    mail.link_url("/login"),
                    claim.lease.target
                ),
            );
            template::PROVIDER_VERIFY
        }
        Purpose::ProviderExisting => {
            vars.insert("login_url".into(), mail.link_url("/login"));
            template::PROVIDER_EXISTING
        }
        Purpose::SecurityNotice => template::SECURITY_NOTICE,
        Purpose::PasswordChanged => template::PASSWORD_CHANGED,
        Purpose::EmailChanged => template::EMAIL_CHANGED,
    };
    mail.render_email(name, &claim.address, &vars)
}

/// Only a typed temporary rejection allows another submission.
async fn submit(mail: &MailState, claim: &Mail, deadline: Duration) -> Outcome {
    let Ok(email) = render(mail, claim) else {
        return Outcome::Failed;
    };
    match timeout(deadline, mail.submit(&email)).await {
        Ok(TopicOutcome::Accepted(_)) => Outcome::Accepted,
        Ok(TopicOutcome::Temporary(_)) => Outcome::Retry,
        Ok(TopicOutcome::Permanent(_)) => Outcome::Failed,
        Ok(TopicOutcome::Uncertain) | Err(_) => Outcome::Uncertain,
    }
}

/// Run one account notification without holding a connection during I/O.
pub(super) async fn account(state: &AnkhWebState) -> Result<bool> {
    let mut db = state.db_pool().get().await?;
    let Some(_poll) = state.lifecycle.claim() else {
        return Ok(false);
    };
    let Some(claim) = jobs::claim_mail(db.client_mut()).await? else {
        return Ok(false);
    };
    drop(db);
    let _lease = state.lifecycle.lease();
    let outcome = submit(state.mail(), &claim, Duration::from_secs(20)).await;
    jobs::finish(state.db_pool().get().await?.client(), &claim.lease, outcome).await
}

/// Run one product job with the handler's expiry policy.
pub async fn product(pool: &AnkhDbPool, handler: &dyn Handler) -> Result<bool> {
    product_attempt(pool, handler, &Lifecycle::default()).await
}

/// Recheck local admission after waiting for a connection, before taking
/// the database pause lock. Keep the attempt registered across network I/O.
async fn product_attempt(
    pool: &AnkhDbPool,
    handler: &dyn Handler,
    lifecycle: &Lifecycle,
) -> Result<bool> {
    let mut db = pool.get().await?;
    let Some(_poll) = lifecycle.claim() else {
        return Ok(false);
    };
    let (claim, _lease) = {
        let tx = db.client_mut().transaction().await?;
        let Some(claim) = jobs::claim(&tx, handler.kind(), handler.replay_expired()).await? else {
            tx.commit().await?;
            return Ok(false);
        };
        let eligible = handler.eligible(&tx, claim.target).await?;
        tx.commit().await?;
        let lease = lifecycle.lease();
        if !eligible {
            return jobs::finish(db.client(), &claim, Outcome::Cancelled).await;
        }
        (claim, lease)
    };
    drop(db);
    let outcome = timeout(Duration::from_secs(90), handler.handle(claim.target))
        .await
        .unwrap_or(if handler.replay_expired() {
            Outcome::Retry
        } else {
            Outcome::Uncertain
        });
    jobs::finish(pool.get().await?.client(), &claim, outcome).await
}

/// Monitor the shared queue and retire expired credentials once per sweep.
async fn maintain(state: &AnkhWebState) {
    state.monitor_jobs().await;
    if let Ok(mut db) = state.db_pool().get().await
        && let Some(_maintenance) = state.lifecycle.background()
        && jobs::expire(db.client_mut()).await.is_err()
    {
        tracing::warn!("could not remove expired credentials");
    }
}

/// Use one serial loop per handler. A slow edge update cannot starve recovery.
pub(super) async fn run(state: AnkhWebState, handler: Option<Arc<dyn Handler>>) {
    let _worker = state.lifecycle.worker();
    let mut next_check = Instant::now();
    while !state.shutdown.is_cancelled() {
        if handler.is_none() && Instant::now() >= next_check {
            next_check = Instant::now() + Duration::from_secs(60);
            maintain(&state).await;
        }
        let result = match &handler {
            None => account(&state).await,
            Some(handler) => {
                product_attempt(state.db_pool(), handler.as_ref(), &state.lifecycle).await
            }
        };
        match result {
            Ok(true) => continue,
            Err(_) => tracing::warn!("worker database operation failed"),
            Ok(false) => {}
        }
        if timeout(Duration::from_secs(1), state.shutdown.cancelled())
            .await
            .is_ok()
        {
            break;
        }
    }
}

#[cfg(test)]
mod tests;
