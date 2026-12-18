//! Exercise committed claims with a recording provider and explicit database
//! clocks.
use std::{collections::VecDeque, future::pending, result, sync::Mutex};

use ankh_db::{
    AnkhDb,
    jobs::{claim_mail, enqueue, finish, inspect, schedule},
    test_support::with_fresh_db,
};
use ankh_mail::{MailBranding, MailCatalog, Mailer, PublicBaseUrl};
use ankh_testdata::{ADMIN, ALICE, SESSION_TTL, seed_identities};
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use serde_json::Value;
use tokio::{task::yield_now, time};
use tower::ServiceExt;

use super::*;
use crate::{
    AdminAudit, AdminAuditEvent, AdminAuditResult, RequestContext, emit_admin_audit,
    test_support::TestAppHarness,
};

/// Return only scripted outcomes and count the submissions.
#[derive(Default, Clone)]
struct Fake {
    /// One entry per expected submission.
    outcomes: Arc<Mutex<VecDeque<TopicOutcome>>>,
    /// Record messages to exercise replacement and consumption.
    sent: Arc<Mutex<Vec<Email>>>,
}

impl Mailer for Fake {
    async fn send(&self, _: &Email) -> ankh_mail::Result<()> {
        panic!("unclassified submission")
    }
    async fn submit(&self, email: &Email) -> TopicOutcome {
        self.sent.lock().unwrap().push(email.clone());
        self.outcomes
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected submission")
    }
}

/// Use the same runtime state as the polling loop.
fn state(pool: &AnkhDbPool, fake: Fake) -> AnkhWebState {
    let brand = MailBranding::new(
        "Ankh",
        PublicBaseUrl::new("https://example.com").unwrap(),
        "no-reply@example.com",
        "support@example.com",
    );
    AnkhWebState::new(
        pool.clone(),
        MailState::new(fake, MailCatalog::shared(), brand),
    )
}

/// Commit a fresh reset request.
async fn reset(db: &mut AnkhDb, user: Uuid) -> Result<Uuid> {
    let tx = db.client_mut().transaction().await?;
    let id = enqueue(&tx, Purpose::Reset, user).await?;
    tx.commit().await?;
    Ok(id)
}

#[tokio::test]
async fn mail_only_retries_explicit_refusals() {
    with_fresh_db(seed_identities, |fresh| async move {
        let user = fresh
            .get()
            .await?
            .get_user_by_email(ALICE.email)
            .await?
            .id
            .0;
        let provider = Fake::default();
        provider.outcomes.lock().unwrap().extend([
            TopicOutcome::Temporary("limited".into()),
            TopicOutcome::Uncertain,
            TopicOutcome::Accepted("receipt".into()),
        ]);
        let state = state(fresh.pool(), provider.clone());
        let id = reset(&mut fresh.get().await?, user).await?;
        fresh
            .get()
            .await?
            .client()
            .batch_execute("UPDATE worker_control SET paused=true")
            .await?;
        assert!(!state.run_mail_once().await?);
        assert_eq!(
            inspect(fresh.get().await?.client(), id)
                .await?
                .unwrap()
                .attempts,
            0
        );
        fresh
            .get()
            .await?
            .client()
            .batch_execute("UPDATE worker_control SET paused=false")
            .await?;
        assert!(state.run_mail_once().await?);
        assert_eq!(
            inspect(fresh.get().await?.client(), id)
                .await?
                .unwrap()
                .state,
            "queued"
        );
        fresh
            .get()
            .await?
            .client()
            .batch_execute("UPDATE worker_jobs SET next_attempt=now()")
            .await?;
        assert!(state.run_mail_once().await?);
        assert_eq!(
            inspect(fresh.get().await?.client(), id)
                .await?
                .unwrap()
                .state,
            "uncertain"
        );
        assert!(!state.run_mail_once().await?);
        let fresh_id = reset(&mut fresh.get().await?, user).await?;
        assert!(state.run_mail_once().await?);
        assert_eq!(
            inspect(fresh.get().await?.client(), fresh_id)
                .await?
                .unwrap()
                .state,
            "accepted"
        );
        let sent = provider.sent.lock().unwrap();
        assert_eq!(sent.len(), 3);
        assert_ne!(sent[1].text_body, sent[2].text_body);
        Ok(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn replaced_mail_cannot_overwrite_newer_digest_or_replay_after_crash() {
    with_fresh_db(seed_identities, |fresh| async move {
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let previous = reset(&mut db, user).await?;
        let first = claim_mail(db.client_mut()).await?.unwrap();
        let current = reset(&mut db, user).await?;
        let next = claim_mail(db.client_mut()).await?.unwrap();
        assert!(finish(db.client(), &first.lease, Outcome::Retry).await?);
        assert_eq!(
            inspect(db.client(), previous).await?.unwrap().state,
            "cancelled"
        );
        let hashes = db
            .client()
            .query(
                "SELECT token_hash FROM tokens WHERE user_id=$1 AND kind='password_reset'",
                &[&user],
            )
            .await?;
        assert_eq!(hashes.len(), 1);
        assert_eq!(
            hashes[0].get::<_, String>(0),
            ankh_db::hash_secret(&next.token)
        );
        assert_ne!(first.token, next.token);
        db.client()
            .batch_execute("UPDATE worker_jobs SET lease_until=now() WHERE state='running'")
            .await?;
        assert!(claim_mail(db.client_mut()).await?.is_none());
        assert!(!finish(db.client(), &next.lease, Outcome::Accepted).await?);
        assert_eq!(
            inspect(db.client(), current).await?.unwrap().state,
            "uncertain"
        );
        let stale = reset(&mut db, user).await?;
        db.client()
            .execute(
                "UPDATE users SET credential_revision=credential_revision+1 WHERE id=$1",
                &[&user],
            )
            .await?;
        assert!(claim_mail(db.client_mut()).await?.is_none());
        assert_eq!(
            inspect(db.client(), stale).await?.unwrap().state,
            "cancelled"
        );
        Ok(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn expired_product_lease_reassigned_once() {
    with_fresh_db(seed_identities, |fresh| async move {
        let mut db = fresh.get().await?;
        let tx = db.client_mut().transaction().await?;
        let target = Uuid::new_v4();
        schedule(&tx, Kind::Edge, target).await?;
        schedule(&tx, Kind::Edge, target).await?;
        let original = jobs::claim(&tx, Kind::Edge, true).await?.unwrap();
        tx.commit().await?;
        let tx = db.client_mut().transaction().await?;
        assert!(jobs::claim(&tx, Kind::Edge, true).await?.is_none());
        tx.execute(
            "UPDATE worker_jobs SET lease_until=now() WHERE id=$1",
            &[&original.id],
        )
        .await?;
        let newer = jobs::claim(&tx, Kind::Edge, true).await?.unwrap();
        tx.commit().await?;
        assert_eq!(newer.target, target);
        assert!(!finish(db.client(), &original, Outcome::Failed).await?);
        assert!(finish(db.client(), &newer, Outcome::Accepted).await?);
        assert!(!finish(db.client(), &newer, Outcome::Failed).await?);
        assert_eq!(
            inspect(db.client(), original.id).await?.unwrap().attempts,
            2
        );
        Ok(())
    })
    .await
    .unwrap()
}

/// Allow exactly the eligible outbox target.
struct Product(Uuid);

#[async_trait]
impl Handler for Product {
    fn kind(&self) -> Kind {
        Kind::Edge
    }
    async fn eligible(&self, _: &Transaction<'_>, target: Uuid) -> Result<bool> {
        Ok(target == self.0)
    }
    async fn handle(&self, _: Uuid) -> Outcome {
        Outcome::Accepted
    }
}

#[tokio::test]
async fn audited_retry_requires_eligible_product_target() {
    with_fresh_db(seed_identities,|fresh|async move{
        let (token,_)=fresh.get().await?.sysadmin_login(ADMIN.email,ADMIN.password,SESSION_TTL).await?;
        let target=Uuid::new_v4();
        let state=state(fresh.pool(),Fake::default()).with_job_handler(Arc::new(Product(target)));
        let app=TestAppHarness::new(state);
        for (kind,target_id,attempts,status) in [
            ("edge",Uuid::new_v4(),2,409), ("verify",Uuid::new_v4(),1,409),
            ("edge",Uuid::new_v4(),8,409), ("edge",target,6,200)
        ]{
            let id:Uuid=fresh.get().await?.client().query_one("INSERT INTO worker_jobs(kind,target,state,attempts,expires_at)
              VALUES($1,$2,'quarantined',$3,CASE WHEN $1='verify' THEN now() END) RETURNING id",
              &[&kind,&target_id,&attempts]).await?.get(0);
            let response=app.router().oneshot(Request::post(format!("/admin/v1/jobs/{id}/retry"))
                .header("Authorization",format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(),status);
            let bytes=to_bytes(response.into_body(),4096).await.unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains(&target_id.to_string()));
            assert!(fresh.get().await?.client().query_opt("SELECT FROM account_audit WHERE request_id=$1 AND action LIKE 'jobs.retry%'", &[&id]).await?.is_some());
        }
        assert!(product(fresh.pool(),&Product(target)).await?);
        assert!(!product(fresh.pool(),&Product(target)).await?);
        Ok(())
    }).await.unwrap()
}

/// Simulate a submitter which accepts the request but returns no evidence.
struct NoResponse;

impl Mailer for NoResponse {
    async fn send(&self, _: &Email) -> ankh_mail::Result<()> {
        pending().await
    }
}

#[tokio::test]
async fn timeout_and_deleted_account_never_resubmit() {
    with_fresh_db(seed_identities,|fresh| async move {
        let mut db=fresh.get().await?;
        let user=db.get_user_by_email(ALICE.email).await?.id.0;
        let id=reset(&mut db,user).await?;
        let claim=claim_mail(db.client_mut()).await?.unwrap();
        let brand=MailBranding::new("Ankh",PublicBaseUrl::new("https://example.com").unwrap(),
            "no-reply@example.com","support@example.com");
        let transport=MailState::new(NoResponse,MailCatalog::shared(),brand);
        let result=submit(&transport,&claim,Duration::ZERO).await;
        assert_eq!(result,Outcome::Uncertain);
        assert!(finish(db.client(),&claim.lease,result).await?);
        assert!(claim_mail(db.client_mut()).await?.is_none());
        assert_eq!(inspect(db.client(),id).await?.unwrap().state,"uncertain");

        let target:Uuid=db.client().query_one("WITH n AS (INSERT INTO namespaces(name,kind)
            VALUES('removed','user') RETURNING id)
            INSERT INTO users(email,namespace_id) SELECT 'removed@example.com',id FROM n RETURNING id",&[]).await?.get(0);
        let stale=reset(&mut db,target).await?;
        db.client().execute("DELETE FROM users WHERE id=$1",&[&target]).await?;
        assert!(claim_mail(db.client_mut()).await?.is_none());
        assert_eq!(inspect(db.client(),stale).await?.unwrap().state,"cancelled");
        Ok(())
    }).await.unwrap()
}

/// A sink might include a request body or credentials in its failure.
struct BrokenSink;

#[async_trait]
impl AdminAudit for BrokenSink {
    async fn record(&self, _: AdminAuditEvent) -> result::Result<(), String> {
        Err("private@example.com".repeat(512))
    }
}

#[tokio::test]
async fn failing_sink_keeps_bounded_redacted_samples_and_totals() {
    with_fresh_db(seed_identities, |fresh| async move {
        let state = state(fresh.pool(), Fake::default()).with_admin_audit(Arc::new(BrokenSink));
        let event = AdminAuditEvent::new(
            None,
            "user.delete",
            "user",
            "private",
            AdminAuditResult::Failure,
            &RequestContext {
                request_id: Uuid::new_v4().to_string(),
                ip: None,
                user_agent: None,
            },
        );
        for _ in 0..128 {
            emit_admin_audit(&state, event.clone()).await;
            state.record_hook_failure("private", "private@example.com");
        }
        let copy = state.clone();
        for samples in [copy.take_audit_failures(), copy.take_hook_failures()] {
            assert_eq!(samples.len(), 32);
            assert!(
                samples
                    .iter()
                    .all(|s| s.len() < 64 && !s.contains("private"))
            );
        }
        assert!(state.take_audit_failures().is_empty());
        assert!(state.take_hook_failures().is_empty());
        let (token, _) = fresh
            .get()
            .await?
            .sysadmin_login(ADMIN.email, ADMIN.password, SESSION_TTL)
            .await?;
        let response = TestAppHarness::new(state)
            .router()
            .oneshot(
                Request::get("/admin/v1/jobs/doctor")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let report: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(report["failures"]["audit"], 128);
        assert_eq!(report["failures"]["hooks"], 128);
        assert_eq!(report["account"]["web_sessions"], 2);
        assert!(!report.to_string().contains("private"));
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doctor_groups_overdue_actions_and_reports_missing_settings() {
    with_fresh_db(seed_identities,|fresh|async move{
        let db=fresh.get().await?;
        let client=db.client();
        assert_eq!(jobs::progress(client).await?,jobs::Progress::Healthy);
        let initial=jobs::doctor(client).await?.account.unwrap();
        assert_eq!(initial.schema_version,Some(initial.expected_schema_version));
        assert!(!initial.missing_settings);
        assert_eq!(initial.oldest_mail_seconds,None);
        client.batch_execute(
            "CREATE TEMP TABLE edge_outbox (id uuid PRIMARY KEY DEFAULT gen_random_uuid(),operation text);
             INSERT INTO edge_outbox(operation) SELECT 'member' FROM generate_series(1,250);
             INSERT INTO edge_outbox(operation) VALUES('status'),('private@example.com');
             INSERT INTO worker_jobs(kind,target,next_attempt)
                SELECT 'edge',id,now()-interval '3 minutes' FROM edge_outbox;
             INSERT INTO worker_jobs(kind,target,state) VALUES('sample',gen_random_uuid(),'quarantined');
             INSERT INTO worker_jobs(kind,target,created_at,expires_at,destination)
                VALUES ('confirm_email',gen_random_uuid(),now()-interval '5 minutes',now()+interval '1 hour','private@example.com');
             UPDATE sessions SET expires_at=now() WHERE user_id=(SELECT id FROM users ORDER BY id LIMIT 1);
             INSERT INTO device_sessions(user_id,token_hash,device_name,platform,expires_at)
                SELECT id,id::text,'player','linux',now()+interval '1 hour' FROM users LIMIT 1;"
        ).await?;
        assert_eq!(jobs::progress(client).await?,jobs::Progress::Overdue);
        let result=jobs::doctor(client).await?;
        assert_eq!(result.overdue,252);
        assert_eq!(result.quarantined,1);
        assert!(!serde_json::to_string(&result).unwrap().contains("private"));
        let account=result.account.unwrap();
        assert!(account.stalled);
        assert_eq!(account.web_sessions,1);
        assert_eq!(account.device_sessions,1);
        assert!(account.oldest_mail_seconds.unwrap()>=300);
        assert_eq!(account.actions.len(),4);
        assert!(account.actions.iter().any(|a|a.action=="edge/member" && a.overdue==250));
        client.batch_execute("UPDATE worker_control SET paused=true").await?;
        assert_eq!(jobs::progress(client).await?,jobs::Progress::Paused);
        assert!(!jobs::doctor(client).await?.account.unwrap().stalled);
        client.batch_execute("DELETE FROM ankh_settings; DELETE FROM worker_control").await?;
        assert_eq!(jobs::progress(client).await?,jobs::Progress::MissingSettings);
        let missing=jobs::doctor(client).await?;
        assert!(missing.paused);
        let account=missing.account.unwrap();
        assert!(account.missing_settings && account.missing_worker_control);
        Ok(())
    }).await.unwrap();
}

/// Start a disposable flow without a provider connection.
async fn queue_contact(db: &mut AnkhDb, email: &str) -> Result<Uuid> {
    let tx = db.client_mut().transaction().await?;
    let id = tx.query_one(
        "INSERT INTO provider_flows(provider,intent,binding_hash,client_id,callback,destination,
            contact_email,expires_at) VALUES('google','signup','binding','app','/callback','/',
            $1,now()+interval '10 minutes') RETURNING id", &[&email],
    ).await?.get(0);
    jobs::enqueue_provider_contact(&tx, id, email).await?;
    tx.commit().await?;
    Ok(id)
}

#[tokio::test]
async fn provider_contact_limits_requests_and_rotates_links_on_retry() {
    with_fresh_db(seed_identities, |fresh| async move {
        let mut db = fresh.get().await?;
        let fake = Fake::default();
        fake.outcomes.lock().unwrap().extend([
            TopicOutcome::Temporary("busy".into()),
            TopicOutcome::Accepted("ok".into()),
            TopicOutcome::Accepted("ok".into()),
        ]);
        let state = state(fresh.pool(), fake.clone());
        let address = "new@example.com";
        let flow = queue_contact(&mut db, address).await?;
        queue_contact(&mut db, address).await?;
        drop(db);
        assert!(state.run_mail_once().await?);
        fresh
            .get()
            .await?
            .client()
            .batch_execute("UPDATE worker_jobs SET next_attempt=now()")
            .await?;
        assert!(state.run_mail_once().await?);
        assert!(!state.run_mail_once().await?);
        let mut db = fresh.get().await?;
        let digest: String = db
            .client()
            .query_one(
                "SELECT contact_hash FROM provider_flows WHERE id=$1",
                &[&flow],
            )
            .await?
            .get(0);
        queue_contact(&mut db, ALICE.email).await?;
        queue_contact(&mut db, ALICE.email).await?;
        drop(db);
        assert!(state.run_mail_once().await?);
        assert!(!state.run_mail_once().await?);
        let messages = fake.sent.lock().unwrap();
        assert_eq!(messages.len(), 3);
        for (i, message) in messages[..2].iter().enumerate() {
            assert_eq!(message.to, address);
            let url = message
                .text_body
                .lines()
                .find(|l| l.starts_with("https://"))
                .unwrap();
            assert!(
                message
                    .html_body
                    .as_ref()
                    .unwrap()
                    .contains("#provider_verify=")
            );
            let token = url
                .strip_prefix("https://example.com/login#provider_verify=")
                .unwrap()
                .strip_suffix(&format!("&provider_flow={flow}"))
                .unwrap();
            assert_eq!(ankh_db::hash_secret(token) == digest, i == 1);
        }
        assert_eq!(messages[2].to, ALICE.email);
        assert!(messages[2].text_body.contains("Settings"));
        assert!(!messages[2].text_body.contains("#provider_verify"));
        Ok(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn stale_contacts_and_deleted_users_cannot_receive_provider_mail() {
    with_fresh_db(seed_identities, |fresh| async move {
        let mut db = fresh.get().await?;
        let flow = queue_contact(&mut db, "old@example.com").await?;
        db.client()
            .execute(
                "UPDATE provider_flows SET contact_email='changed@example.com',
            contact_job=NULL WHERE id=$1",
                &[&flow],
            )
            .await?;
        assert!(claim_mail(db.client_mut()).await?.is_none());

        let expired = queue_contact(&mut db, "expired@example.com").await?;
        db.client()
            .execute(
                "UPDATE provider_flows SET expires_at=now() WHERE id=$1",
                &[&expired],
            )
            .await?;
        assert!(claim_mail(db.client_mut()).await?.is_none());

        let id: Uuid = db
            .client()
            .query_one(
                "WITH n AS (INSERT INTO namespaces(name,kind)
            VALUES('closed','user') RETURNING id)
            INSERT INTO users(email,namespace_id,verified_at) SELECT 'closed@example.com',id,now()
            FROM n RETURNING id",
                &[],
            )
            .await?
            .get(0);
        queue_contact(&mut db, "closed@example.com").await?;
        let tx = db.client_mut().transaction().await?;
        enqueue(&tx, Purpose::SecurityNotice, id).await?;
        tx.commit().await?;
        db.client()
            .execute("DELETE FROM users WHERE id=$1", &[&id])
            .await?;
        for _ in 0..2 {
            assert!(claim_mail(db.client_mut()).await?.is_none());
        }
        let cancelled: i64 = db
            .client()
            .query_one(
                "SELECT count(*) FROM worker_jobs WHERE state='cancelled' AND reason='stale'",
                &[],
            )
            .await?
            .get(0);
        assert_eq!(cancelled, 4);
        Ok(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn each_committed_security_change_sends_one_notice() {
    with_fresh_db(seed_identities, |fresh| async move {
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let fake = Fake::default();
        fake.outcomes.lock().unwrap().extend([
            TopicOutcome::Accepted("ok".into()),
            TopicOutcome::Accepted("ok".into()),
        ]);
        let state = state(fresh.pool(), fake.clone());
        for commit in [true, false, true] {
            let tx = db.client_mut().transaction().await?;
            enqueue(&tx, Purpose::SecurityNotice, user).await?;
            if commit {
                tx.commit().await?;
            } else {
                tx.rollback().await?;
            }
        }
        drop(db);
        assert!(state.run_mail_once().await?);
        assert!(state.run_mail_once().await?);
        assert!(!state.run_mail_once().await?);
        let sent = fake.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert!(
            sent.iter()
                .all(|m| m.to == ALICE.email && m.text_body.contains("support@example.com"))
        );
        Ok(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn signup_request_limits_precede_queue_and_dispatch_budget() {
    with_fresh_db(seed_identities, |fresh| async move {
        let mut db = fresh.get().await?;
        let address = "budget@example.com";
        let digest = ankh_db::hash_secret(address);
        db.client()
            .execute(
                "INSERT INTO mail_budget(bucket,used) VALUES($1,10)",
                &[&format!("contact/request/{digest}")],
            )
            .await?;
        queue_contact(&mut db, address).await?;
        assert!(
            !db.client()
                .query_one(
                    "SELECT EXISTS(SELECT FROM worker_jobs WHERE kind='provider_verify')",
                    &[],
                )
                .await?
                .get::<_, bool>(0)
        );

        db.client()
            .batch_execute(
                "UPDATE mail_budget SET started_at=now()-interval '2 hours';
            INSERT INTO mail_budget(bucket,used) VALUES('account',1000)",
            )
            .await?;
        let flow = queue_contact(&mut db, address).await?;
        assert!(claim_mail(db.client_mut()).await?.is_none());
        assert!(
            db.client()
                .query_one(
                    "SELECT j.reason='budget' AND j.attempts=0 AND f.contact_hash IS NULL
             FROM provider_flows f JOIN worker_jobs j ON f.contact_job=j.id WHERE f.id=$1",
                    &[&flow],
                )
                .await?
                .get::<_, bool>(0)
        );
        Ok(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn lifecycle_limits_stale_health_during_pool_saturation() -> Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let server = state(fresh.pool(), Fake::default());
        assert!(!server.is_ready());
        assert!(
            server
                .activate(ankh_db::Migration::standalone(&[]), true)
                .await
        );
        assert!(server.is_ready());
        // The fixture pool has one connection. Prevent any successful refresh.
        let held = fresh.get().await?;
        time::pause();
        yield_now().await;
        for _ in 0..40 {
            time::advance(Duration::from_secs(1)).await;
            yield_now().await;
        }
        assert!(server.is_ready());
        assert_eq!(
            server.drain_status().diagnostic,
            Some("database unavailable")
        );
        time::advance(Duration::from_secs(21)).await;
        assert!(!server.is_ready());
        time::resume();
        drop(held);
        server.drain_updates().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn lifecycle_drain_stops_waiting_claim_but_leaves_sibling_running() -> Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let provider = Fake::default();
        provider
            .outcomes
            .lock()
            .unwrap()
            .push_back(TopicOutcome::Accepted("receipt".into()));
        let first = state(fresh.pool(), provider.clone());
        let second = state(fresh.pool(), provider.clone());
        for server in [&first, &second] {
            assert!(
                server
                    .activate(ankh_db::Migration::standalone(&[]), true)
                    .await
            );
        }
        let mut held = fresh.get().await?;
        let user = held.get_user_by_email(ALICE.email).await?.id.0;
        reset(&mut held, user).await?;
        let waiting = first.run_mail_once();
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("poll did not wait for a connection"),
            () = yield_now() => {}
        }
        first.begin_drain();
        drop(held);
        assert!(!waiting.await?);
        assert!(first.drain_status().idle());
        assert!(!first.is_ready());
        assert!(second.is_ready());
        assert!(second.run_mail_once().await?);
        assert_eq!(provider.sent.lock().unwrap().len(), 1);
        first.drain_updates().await;
        second.drain_updates().await;
        Ok(())
    })
    .await
}
