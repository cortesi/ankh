//! PostgreSQL lifecycle checks with isolated databases and explicit clocks.
use tokio::runtime::Builder;
use tokio_postgres::{Config, NoTls};

use super::*;
use crate::test_support::{FreshDb, default_postgres_port, with_fresh_db};

/// Run a scenario on a fresh schema.
fn run<F: Future<Output = ()>>(scenario: impl FnOnce(FreshDb) -> F) {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(with_fresh_db(
            |_| async { Ok(()) },
            |fresh| async move {
                scenario(fresh).await;
                Ok(())
            },
        ))
        .unwrap()
}

/// Seed an active, opted-in account.
async fn member(db: &Client, name: &str) -> Uuid {
    db.query_one(
        "WITH n AS (INSERT INTO namespaces(name, kind) VALUES ($1,'user') RETURNING
         id),
         u AS (INSERT INTO users(email, namespace_id, password_hash, account_state,
         verified_at)
         SELECT $1||'@example.com', id,'locked','active', now() FROM n RETURNING
         id, email)
         INSERT INTO email_subscriptions(user_id, topic, address) SELECT id,'news',
         email FROM u RETURNING user_id",
        &[&name],
    )
    .await
    .unwrap()
    .get(0)
}

/// Use one operator and one subscriber.
async fn setup(db: &mut Client) -> Settings {
    let test_user = member(db, "operator").await;
    member(db, "reader").await;
    assert_eq!(set_mode(db, test_user, "live", 0).await.unwrap(), 1);
    Settings {
        test_user,
        sender: "sender".into(),
        topics: vec!["news".into()],
        min_interval_ms: 60000,
        max_attempts: 2,
        deadline_secs: 60,
    }
}

/// One known copy.
fn draft(settings: &Settings) -> Draft<'static> {
    Draft {
        topic: "news",
        key: "one",
        subject: "News",
        markdown: "original",
        text_template: "plain",
        html_template: "html",
        sender: "sender",
        test_user: Some(settings.test_user),
        replace: None,
    }
}

/// Freeze and confirm once.
async fn start(db: &mut Client, s: &Settings) -> Uuid {
    let id = preview(db, s.test_user, draft(s)).await.unwrap();
    let result = confirm(db, s.test_user, id, "one", s).await.unwrap();
    assert!(!result.empty);
    assert_eq!(result.skipped, 0);
    id
}

/// Expire open attempts without waiting.
async fn expire(db: &Client) {
    db.batch_execute(
        "UPDATE email_attempts SET started_at=now()-interval '2 minutes',
         deadline=now()-interval '1 minute' WHERE outcome='in-flight';
         UPDATE email_dispatch_control SET next_claim_at=now()",
    )
    .await
    .unwrap()
}

/// One subscriber step at the initial control revision.
const STEP: Request<'static> = Request::Subscriber {
    key: "one",
    revision: 1,
};

/// Require a fresh attempt.
async fn send(db: &mut Client, s: &Settings, id: Uuid, digest: u8) -> Mail {
    let Claim::Send(mail) = claim(db, s.test_user, id, STEP, s, &[digest; 32])
        .await
        .unwrap()
    else {
        panic!("expected submission")
    };
    assert_eq!(mail.address, "reader@example.com");
    assert_eq!(mail.text_template, "plain");
    mail
}

#[test]
fn expired_test_replays_and_cannot_change_replacement() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user;
        let id = preview(db, actor, draft(&s)).await.unwrap();
        assert!(
            matches!(preview(db,actor,draft(&s)).await,Err(Error::Existing(found)) if found==id)
        );
        let test = Request::Test(Uuid::new_v4());
        let Claim::Send(mail) = claim(db, actor, id, test, &s, &[1; 32]).await.unwrap() else {
            panic!()
        };
        assert_eq!(mail.address, "operator@example.com");
        assert!(matches!(
            discard(db, actor, id, "one").await,
            Err(Error::Conflict)
        ));
        expire(db).await;
        assert!(
            matches!(claim(db,actor,id,test,&s,&[2;32]).await,Ok(Claim::Replay{outcome,..}) if outcome=="unknown")
        );
        assert!(matches!(
            confirm(db, actor, id, "one", &s).await,
            Err(Error::Conflict)
        ));
        assert!(matches!(
            preview(
                db,
                actor,
                Draft {
                    replace: Some(id),
                    ..draft(&s)
                }
            )
            .await,
            Err(Error::Conflict)
        ));
        discard(db, actor, id, "one").await.unwrap();
        let other = preview(db, actor, draft(&s)).await.unwrap();
        assert!(matches!(
            claim(db, actor, other, test, &s, &[3; 32]).await,
            Err(Error::Conflict)
        ));
        finish(db, mail.attempt, Outcome::Accepted("late"))
            .await
            .unwrap();
        assert!(
            matches!(claim(db,actor,id,test,&s,&[4;32]).await,Ok(Claim::Replay{outcome,..}) if outcome=="accepted")
        );
        let new = preview(
            db,
            actor,
            Draft {
                replace: Some(other),
                ..draft(&s)
            },
        )
        .await
        .unwrap();
        assert_ne!(other, new);
        assert!(matches!(
            confirm(db, actor, other, "one", &s).await,
            Err(Error::Conflict)
        ));
        assert!(!confirm(db, actor, new, "one", &s).await.unwrap().empty);
    });
}

#[test]
fn freeze_excludes_later_subscribers_and_empty_confirmation_frees_key() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user;
        let id = preview(db, actor, draft(&s)).await.unwrap();
        let row = db
            .query_one(
                "SELECT audience_size,exclusions->>'operator' FROM email_releases",
                &[],
            )
            .await
            .unwrap();
        assert_eq!((row.get::<_, i64>(0), row.get::<_, &str>(1)), (1, "1"));
        db.execute(
            "UPDATE email_subscriptions SET ended_at=now() WHERE user_id<>$1",
            &[&actor],
        )
        .await
        .unwrap();
        member(db, "newcomer").await;
        let result = confirm(db, actor, id, "one", &s).await.unwrap();
        assert!(result.empty);
        assert_eq!(result.skipped, 1);
        let new = start(db, &s).await;
        assert_ne!(new, id);
        db.execute(
            "UPDATE users SET email='changed@example.com' WHERE id<>$1 AND
             email LIKE 'newcomer%'",
            &[&actor],
        )
        .await
        .unwrap();
        assert!(matches!(
            claim(db, actor, new, STEP, &s, &[0; 32]).await,
            Ok(Claim::Skipped(_))
        ));
        assert!(matches!(
            claim(db, actor, new, STEP, &s, &[0; 32]).await,
            Ok(Claim::Done)
        ));
    });
}

/// Request a retry based on recorded provider proof.
const RETRY: Decision<'static> = Decision {
    outcome: None,
    evidence: None,
    provider_id: None,
    retry: true,
};

#[test]
fn provider_retry_replay_preserves_queue_and_limit() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user;
        let id = start(db, &s).await;
        let first = send(db, &s, id, 1).await.attempt;
        finish(db, first, Outcome::Temporary("throttle"))
            .await
            .unwrap();
        resolve(db, actor, first, Some("one"), RETRY, Some(&s))
            .await
            .unwrap();
        assert!(matches!(
            claim(db, actor, id, STEP, &s, &[2; 32]).await,
            Ok(Claim::Wait)
        ));
        expire(db).await;
        let second = send(db, &s, id, 2).await.attempt;
        finish(db, first, Outcome::Temporary("throttle"))
            .await
            .unwrap();
        resolve(db, actor, first, Some("one"), RETRY, None)
            .await
            .unwrap();
        finish(db, second, Outcome::Temporary("throttle"))
            .await
            .unwrap();
        assert!(matches!(
            resolve(db, actor, second, Some("one"), RETRY, Some(&s)).await,
            Err(Error::Exhausted)
        ));
        assert!(matches!(
            claim(db, actor, id, STEP, &s, &[3; 32]).await,
            Ok(Claim::Done)
        ));
    });
}

#[test]
fn unknown_needs_evidence_and_a_final_decision_cannot_gain_a_retry() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user;
        let id = start(db, &s).await;
        let first = send(db, &s, id, 1).await.attempt;
        let proof = Decision {
            outcome: Some("temporary"),
            evidence: Some("ticket"),
            ..RETRY
        };
        assert!(matches!(
            resolve(db, actor, first, Some("one"), proof, Some(&s)).await,
            Err(Error::Conflict)
        ));
        expire(db).await;
        assert!(matches!(
            resolve(db, actor, first, Some("one"), RETRY, Some(&s)).await,
            Err(Error::Conflict)
        ));
        resolve(db, actor, first, Some("one"), proof, Some(&s))
            .await
            .unwrap();
        let second = send(db, &s, id, 2).await.attempt;
        resolve(db, actor, first, Some("one"), proof, None)
            .await
            .unwrap();
        assert!(matches!(
            resolve(
                db,
                actor,
                first,
                Some("one"),
                Decision {
                    evidence: Some("other"),
                    ..proof
                },
                None
            )
            .await,
            Err(Error::Conflict)
        ));
        expire(db).await;
        resolve(
            db,
            actor,
            second,
            None,
            Decision {
                retry: false,
                ..proof
            },
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            resolve(db, actor, second, Some("one"), proof, Some(&s)).await,
            Err(Error::Conflict)
        ));
        assert!(matches!(
            finish(db, second, Outcome::Accepted("late")).await,
            Err(Error::Conflict)
        ));
    });
}

/// The fresh database pool holds one connection. Use another for races.
async fn competitor(fresh: &FreshDb) -> Client {
    let (client, connection) = Config::new()
        .host("localhost")
        .port(default_postgres_port())
        .dbname(fresh.database_name())
        .connect(NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    client
}

#[test]
fn concurrent_confirmation_and_claim_reserve_one_attempt() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user;
        let id = preview(db, actor, draft(&s)).await.unwrap();
        let mut other = competitor(&fresh).await;
        let settings = s.clone();
        let task = tokio::spawn(async move {
            confirm(&mut other, actor, id, "one", &s).await.unwrap();
            (s, other)
        });
        confirm(db, actor, id, "one", &settings).await.unwrap();
        let (s, mut other) = task.await.unwrap();

        let task = tokio::spawn(async move {
            claim(&mut other, actor, id, STEP, &settings, &[2; 32])
                .await
                .unwrap()
        });
        let result = claim(db, actor, id, STEP, &s, &[1; 32]).await.unwrap();
        assert!(matches!(
            (result, task.await.unwrap()),
            (Claim::Done, Claim::Send(_)) | (Claim::Send(_), Claim::Done)
        ));
    });
}

#[test]
fn stale_loop_and_cancellation_stop_claims_but_keep_receipts() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user;
        member(db, "other").await;
        let id = start(db, &s).await;
        assert!(matches!(
            set_mode(db, actor, "off", 0).await,
            Err(Error::Revision)
        ));
        set_mode(db, actor, "off", 1).await.unwrap();
        assert!(matches!(
            confirm(db, actor, id, "one", &s).await,
            Err(Error::Disabled)
        ));
        set_mode(db, actor, "live", 2).await.unwrap();
        assert!(matches!(
            claim(db, actor, id, STEP, &s, &[0; 32]).await,
            Err(Error::Revision)
        ));
        let revision = confirm(db, actor, id, "one", &s).await.unwrap().revision;
        assert_eq!(revision, 3);
        let step = Request::Subscriber {
            key: "one",
            revision,
        };
        let Claim::Send(mail) = claim(db, actor, id, step, &s, &[0; 32]).await.unwrap() else {
            panic!()
        };
        cancel(db, actor, id, "one").await.unwrap();
        expire(db).await;
        finish(db, mail.attempt, Outcome::Accepted("late"))
            .await
            .unwrap();
        finish(db, mail.attempt, Outcome::Accepted("late"))
            .await
            .unwrap();
        assert!(matches!(
            finish(db, mail.attempt, Outcome::Accepted("other")).await,
            Err(Error::Conflict)
        ));
        assert!(matches!(
            claim(db, actor, id, step, &s, &[1; 32]).await,
            Err(Error::Conflict)
        ));
        assert!(matches!(
            preview(db, actor, draft(&s)).await,
            Err(Error::Existing(_))
        ));
        let states: Vec<String> = db
            .query_one(
                "SELECT array_agg(state ORDER BY state) FROM email_recipients",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(states, ["accepted", "skipped"]);
    });
}

/// Commit the cascade only once it blocks the competing operation.
async fn delete_during<T>(fresh: &FreshDb, actor: Uuid, action: impl AsyncFnOnce(Client) -> T) {
    let owner = competitor(fresh).await;
    owner.batch_execute("BEGIN").await.unwrap();
    let tx = owner;
    tx.execute("DELETE FROM users WHERE id<>$1", &[&actor])
        .await
        .unwrap();
    let worker = competitor(fresh).await;
    let pid: i32 = worker
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let waiter = async move {
        for _ in 0..1000 {
            if tx
                .query_one("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", &[&pid])
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                tx.batch_execute("COMMIT").await.unwrap();
                return;
            }
        }
        panic!("worker did not wait for deletion")
    };
    let task = tokio::spawn(waiter);
    action(worker).await;
    task.await.unwrap();
}

#[test]
fn deletion_during_confirmation_and_finish_keeps_anonymous_totals() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user;
        let id = preview(db, actor, draft(&s)).await.unwrap();
        delete_during(&fresh, actor, async |mut worker| {
            assert!(
                confirm(&mut worker, actor, id, "one", &s)
                    .await
                    .unwrap()
                    .empty
            )
        })
        .await;
        member(db, "again").await;
        let id = start(db, &s).await;
        let Claim::Send(mail) = claim(db, actor, id, STEP, &s, &[1; 32]).await.unwrap() else {
            panic!()
        };
        delete_during(&fresh, actor, async |mut worker| {
            assert!(matches!(
                finish(&mut worker, mail.attempt, Outcome::Accepted("late")).await,
                Err(Error::Missing)
            ))
        })
        .await;
        let totals: Vec<String> = db
            .query_one(
                "SELECT array_agg(state ORDER BY state) FROM
                 email_deleted_counts WHERE total=1",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(totals, ["removed", "unknown"]);
    });
}
