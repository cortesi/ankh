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
         INSERT INTO email_subscriptions(user_id, topic, address,started_via) SELECT id,'news',
         email,'user' FROM u RETURNING user_id",
        &[&name],
    )
    .await
    .unwrap()
    .get(0)
}

/// Use one operator and one subscriber.
async fn setup(db: &mut Client) -> Settings {
    db.batch_execute("INSERT INTO email_topics(key,label) VALUES ('news','News')")
        .await
        .unwrap();
    let test_user = member(db, "operator").await;
    db.execute(
        "UPDATE email_subscriptions SET ended_at=now(),ended_via='user' WHERE user_id=$1",
        &[&test_user],
    )
    .await
    .unwrap();
    member(db, "reader").await;
    assert_eq!(set_mode(db, test_user, "live", 0).await.unwrap(), 1);
    Settings {
        test_user: Some(test_user),
        sender: "sender".into(),
        min_interval_ms: 60000,
        max_attempts: 2,
        deadline_secs: 60,
    }
}

/// One known copy.
fn draft() -> Draft<'static> {
    Draft {
        topic: "news",
        key: "one",
        subject: "News",
        markdown: "original",
        text_template: "plain",
        html_template: "html",
        sender: "sender",
        label: "News",
        test_only: false,
        replace: None,
    }
}

/// Use a consistent origin and key for fixture selections.
fn selection(actor: Uuid, request: Option<Uuid>) -> Selection<'static> {
    Selection {
        host: "example.com",
        test_user: Some(actor),
        request,
        only_user: None,
        key: request.is_none().then_some("one"),
    }
}

/// Obtain an actual checksum from the read-only path.
async fn inspect(db: &mut Client, actor: Uuid, id: Uuid, request: Option<Uuid>) -> String {
    dry_run(db, actor, id, selection(actor, request))
        .await
        .unwrap()["review"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Scope a checksum to its host.
fn approved(hash: &str) -> Review<'_> {
    Review {
        host: "example.com",
        hash,
        only_user: None,
    }
}

/// Inspect current work before confirming.
async fn review_confirm(
    db: &mut Client,
    actor: Uuid,
    id: Uuid,
    key: &str,
    s: &Settings,
) -> Result<Confirmation, Error> {
    let hash = inspect(db, actor, id, None).await;
    confirm(db, actor, id, key, s, approved(&hash)).await
}

/// Supply a fresh hash for a single-step send or direct check.
async fn review_claim(
    db: &mut Client,
    actor: Uuid,
    id: Uuid,
    req: Request<'_>,
    s: &Settings,
    digest: &[u8],
) -> Result<Claim, Error> {
    let test = match req {
        Request::Test(id) => Some(id),
        Request::Subscriber { .. } => None,
    };
    let hash = inspect(db, actor, id, test).await;
    claim(
        db,
        actor,
        id,
        req,
        s,
        test.is_none().then_some(digest),
        approved(&hash),
    )
    .await
}

/// Freeze and confirm once.
async fn start(db: &mut Client, s: &Settings) -> Uuid {
    let id = preview(db, s.test_user.unwrap(), draft()).await.unwrap();
    let result = review_confirm(db, s.test_user.unwrap(), id, "one", s)
        .await
        .unwrap();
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
    let Claim::Send(mail) = review_claim(db, s.test_user.unwrap(), id, STEP, s, &[digest; 32])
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
        let actor = s.test_user.unwrap();
        let id = preview(db, actor, draft()).await.unwrap();
        assert!(matches!(preview(db,actor,draft()).await,Err(Error::Existing(found)) if found==id));
        let test = Request::Test(Uuid::new_v4());
        let Claim::Send(mail) = review_claim(db, actor, id, test, &s, &[1; 32])
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(mail.address, "operator@example.com");
        assert!(matches!(
            discard(db, actor, id, "one").await,
            Err(Error::Conflict)
        ));
        expire(db).await;
        assert!(
            matches!(review_claim(db,actor,id,test,&s,&[2;32]).await,Ok(Claim::Replay{outcome,..}) if outcome=="unknown")
        );
        assert!(matches!(
            review_confirm(db, actor, id, "one", &s).await,
            Err(Error::Conflict)
        ));
        assert!(matches!(
            preview(
                db,
                actor,
                Draft {
                    replace: Some(id),
                    ..draft()
                }
            )
            .await,
            Err(Error::Conflict)
        ));
        discard(db, actor, id, "one").await.unwrap();
        let other = preview(db, actor, draft()).await.unwrap();
        assert!(matches!(
            review_claim(db, actor, other, test, &s, &[3; 32]).await,
            Err(Error::Conflict)
        ));
        finish(db, mail.attempt, Outcome::Accepted("late"))
            .await
            .unwrap();
        assert!(
            matches!(review_claim(db,actor,id,test,&s,&[4;32]).await,Ok(Claim::Replay{outcome,..}) if outcome=="accepted")
        );
        let new = preview(
            db,
            actor,
            Draft {
                replace: Some(other),
                ..draft()
            },
        )
        .await
        .unwrap();
        assert_ne!(other, new);
        assert!(matches!(
            review_confirm(db, actor, other, "one", &s).await,
            Err(Error::Conflict)
        ));
        assert!(
            !review_confirm(db, actor, new, "one", &s)
                .await
                .unwrap()
                .empty
        );
    });
}

#[test]
fn freeze_excludes_later_subscribers_and_empty_confirmation_frees_key() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user.unwrap();
        let id = preview(db, actor, draft()).await.unwrap();
        let row = db
            .query_one(
                "SELECT audience_size,exclusions::text FROM email_releases",
                &[],
            )
            .await
            .unwrap();
        assert_eq!((row.get::<_, i64>(0), row.get::<_, &str>(1)), (1, "{}"));
        db.execute(
            "UPDATE email_subscriptions SET ended_at=now(),ended_via='user' WHERE user_id<>$1",
            &[&actor],
        )
        .await
        .unwrap();
        member(db, "newcomer").await;
        let result = review_confirm(db, actor, id, "one", &s).await.unwrap();
        assert!(result.empty);
        assert_eq!(result.skipped, 1);
        let new = start(db, &s).await;
        assert_ne!(new, id);
        let hash = inspect(db, actor, new, None).await;
        db.execute(
            "UPDATE users SET email='changed@example.com' WHERE id<>$1 AND
             email LIKE 'newcomer%'",
            &[&actor],
        )
        .await
        .unwrap();
        assert!(matches!(
            claim(db, actor, new, STEP, &s, Some(&[0; 32]), approved(&hash)).await,
            Ok(Claim::Skipped(_))
        ));
        assert!(matches!(
            review_claim(db, actor, new, STEP, &s, &[0; 32]).await,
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
        let actor = s.test_user.unwrap();
        let id = start(db, &s).await;
        let first = send(db, &s, id, 1).await.attempt;
        finish(db, first, Outcome::Temporary("throttle"))
            .await
            .unwrap();
        resolve(db, actor, first, Some("one"), RETRY, Some(&s))
            .await
            .unwrap();
        assert!(matches!(
            review_claim(db, actor, id, STEP, &s, &[2; 32]).await,
            Ok(Claim::Wait)
        ));
        expire(db).await;
        assert!(matches!(
            review_claim(db, actor, id, STEP, &s, &[2; 32]).await,
            Err(Error::Conflict)
        ));
        review_confirm(db, actor, id, "one", &s).await.unwrap();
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
            review_claim(db, actor, id, STEP, &s, &[3; 32]).await,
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
        let actor = s.test_user.unwrap();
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
        assert!(matches!(
            review_claim(db, actor, id, STEP, &s, &[2; 32]).await,
            Err(Error::Conflict)
        ));
        review_confirm(db, actor, id, "one", &s).await.unwrap();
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
        let actor = s.test_user.unwrap();
        let id = preview(db, actor, draft()).await.unwrap();
        let mut other = competitor(&fresh).await;
        let settings = s.clone();
        let task = tokio::spawn(async move {
            review_confirm(&mut other, actor, id, "one", &s)
                .await
                .unwrap();
            (s, other)
        });
        review_confirm(db, actor, id, "one", &settings)
            .await
            .unwrap();
        let (s, mut other) = task.await.unwrap();

        let task = tokio::spawn(async move {
            review_claim(&mut other, actor, id, STEP, &settings, &[2; 32])
                .await
                .unwrap()
        });
        let result = review_claim(db, actor, id, STEP, &s, &[1; 32])
            .await
            .unwrap();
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
        let actor = s.test_user.unwrap();
        member(db, "other").await;
        let id = start(db, &s).await;
        assert!(matches!(
            set_mode(db, actor, "off", 0).await,
            Err(Error::Revision)
        ));
        set_mode(db, actor, "off", 1).await.unwrap();
        assert!(matches!(
            review_confirm(db, actor, id, "one", &s).await,
            Err(Error::Disabled)
        ));
        set_mode(db, actor, "live", 2).await.unwrap();
        assert!(matches!(
            review_claim(db, actor, id, STEP, &s, &[0; 32]).await,
            Err(Error::Revision)
        ));
        let revision = review_confirm(db, actor, id, "one", &s)
            .await
            .unwrap()
            .revision;
        assert_eq!(revision, 3);
        let step = Request::Subscriber {
            key: "one",
            revision,
        };
        let Claim::Send(mail) = review_claim(db, actor, id, step, &s, &[0; 32])
            .await
            .unwrap()
        else {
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
            review_claim(db, actor, id, step, &s, &[1; 32]).await,
            Err(Error::Conflict)
        ));
        assert!(matches!(
            preview(db, actor, draft()).await,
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
        let actor = s.test_user.unwrap();
        let id = preview(db, actor, draft()).await.unwrap();
        delete_during(&fresh, actor, async |mut worker| {
            assert!(matches!(
                review_confirm(&mut worker, actor, id, "one", &s).await,
                Err(Error::Conflict)
            ))
        })
        .await;
        assert!(
            review_confirm(db, actor, id, "one", &s)
                .await
                .unwrap()
                .empty
        );
        member(db, "again").await;
        let id = start(db, &s).await;
        let Claim::Send(mail) = review_claim(db, actor, id, STEP, &s, &[1; 32])
            .await
            .unwrap()
        else {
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

#[test]
fn dry_run_binds_host_actor_and_request_without_reserving_work() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user.unwrap();
        let id = preview(
            db,
            actor,
            Draft {
                topic: "users",
                label: "All users",
                test_only: true,
                ..draft()
            },
        )
        .await
        .unwrap();
        set_mode(db, actor, "off", 1).await.unwrap();
        let request = Uuid::new_v4();
        let view = dry_run(db, actor, id, selection(actor, Some(request)))
            .await
            .unwrap();
        assert_eq!(view["audience_size"], 0);
        assert_eq!(view["count"], 1);
        assert_eq!(view["mode"], "off");
        assert_eq!(view["recipients"][0]["address"], "operator@example.com");
        let review = approved(view["review"].as_str().unwrap());
        let test = Request::Test(request);
        set_mode(db, actor, "test", 2).await.unwrap();
        for (operator, req, approval) in [
            (
                actor,
                test,
                Review {
                    host: "another.example",
                    ..review
                },
            ),
            (Uuid::new_v4(), test, review),
            (actor, Request::Test(Uuid::new_v4()), review),
        ] {
            assert!(matches!(
                claim(db, operator, id, req, &s, None, approval).await,
                Err(Error::Conflict)
            ));
        }
        assert_eq!(
            db.query_one("SELECT count(*) FROM email_recipients", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        let Claim::Send(mail) = claim(db, actor, id, test, &s, None, review).await.unwrap() else {
            panic!()
        };
        assert_eq!(mail.address, "operator@example.com");
        let mut changed = s;
        changed.test_user = None;
        assert!(matches!(
            claim(db, actor, id, test, &changed, None, review).await,
            Err(Error::Conflict)
        ));
        let row = db
            .query_one(
                "SELECT account_id,subscription_id IS NULL,unsubscribe_digest IS NULL
            FROM email_recipients r JOIN email_attempts a ON a.recipient_id=r.id",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, Uuid>(0), actor);
        assert!(row.get::<_, bool>(1) && row.get::<_, bool>(2));
    });
}

#[test]
fn notices_freeze_verified_addresses_even_when_suspended_or_waitlisted() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user.unwrap();
        member(db, "unknown").await;
        db.batch_execute("UPDATE users SET account_state='suspended',suspended_from='active',
            suspended_at=now() WHERE email='reader@example.com';
            UPDATE users SET account_state='verified_waitlisted' WHERE email='operator@example.com';
            UPDATE users SET account_state='unverified',verified_at=NULL WHERE email='unknown@example.com'").await.unwrap();
        let id = preview(
            db,
            actor,
            Draft {
                topic: "users",
                label: "All users",
                ..draft()
            },
        )
        .await
        .unwrap();
        let view = dry_run(db, actor, id, selection(actor, None))
            .await
            .unwrap();
        assert_eq!(view["count"], 2);
        assert_eq!(view["preview_exclusions"]["unverified"], 1);
        member(db, "late").await;
        let review = approved(view["review"].as_str().unwrap());
        confirm(db, actor, id, "one", &s, review).await.unwrap();
        db.execute(
            "UPDATE users SET email='changed@example.com' WHERE id=$1",
            &[&actor],
        )
        .await
        .unwrap();
        let mut sent = 0;
        for _ in 0..2 {
            expire(db).await;
            match claim(db, actor, id, STEP, &s, None, review).await.unwrap() {
                Claim::Send(mail) => {
                    assert_eq!(mail.address, "reader@example.com");
                    sent += 1;
                    finish(db, mail.attempt, Outcome::Accepted("notice"))
                        .await
                        .unwrap();
                }
                Claim::Skipped(_) => (),
                _ => panic!(),
            }
        }
        assert_eq!(sent, 1);
    });
}

#[test]
fn owner_review_refuses_extra_unverified_members_and_cannot_drop_its_scope() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user.unwrap();
        let owner: Uuid = db
            .query_one("SELECT id FROM users WHERE id<>$1", &[&actor])
            .await
            .unwrap()
            .get(0);
        let id = preview(db, actor, draft()).await.unwrap();
        let scope = Selection {
            only_user: Some(owner),
            ..selection(actor, None)
        };
        let view = dry_run(db, actor, id, scope).await.unwrap();
        let review = Review {
            only_user: Some(owner),
            ..approved(view["review"].as_str().unwrap())
        };
        assert!(matches!(
            confirm(
                db,
                actor,
                id,
                "one",
                &s,
                Review {
                    only_user: None,
                    ..review
                }
            )
            .await,
            Err(Error::Conflict)
        ));
        confirm(db, actor, id, "one", &s, review).await.unwrap();
        let other = member(db, "late").await;
        db.execute(
            "UPDATE users SET account_state='unverified',verified_at=NULL WHERE id=$1",
            &[&other],
        )
        .await
        .unwrap();
        assert!(matches!(
            dry_run(db, actor, id, scope).await,
            Err(Error::Conflict)
        ));
        assert!(matches!(
            claim(db, actor, id, STEP, &s, Some(&[1; 32]), review).await,
            Err(Error::Conflict)
        ));
        assert!(matches!(
            claim(
                db,
                actor,
                id,
                STEP,
                &s,
                Some(&[1; 32]),
                Review {
                    only_user: None,
                    ..review
                }
            )
            .await,
            Err(Error::Conflict)
        ));
    });
}

#[test]
fn subscribed_operator_gets_ordinary_mail_and_retirement_blocks_retry() {
    run(async |fresh| {
        let mut conn = fresh.get().await.unwrap();
        let db = conn.client_mut();
        let s = setup(db).await;
        let actor = s.test_user.unwrap();
        db.batch_execute("UPDATE email_subscriptions SET ended_at=now(), ended_via='user' WHERE ended_at IS NULL;
          INSERT INTO email_subscriptions(user_id,topic,address,started_via)
          SELECT id,'news',email,'user' FROM users WHERE email='operator@example.com'").await.unwrap();
        assert!(matches!(
            preview(
                db,
                actor,
                Draft {
                    label: "old",
                    ..draft()
                }
            )
            .await,
            Err(Error::Conflict)
        ));
        let id = start(db, &s).await;
        let Claim::Send(mail) = review_claim(db, actor, id, STEP, &s, &[1; 32])
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(mail.address, "operator@example.com");
        finish(db, mail.attempt, Outcome::Temporary("throttle"))
            .await
            .unwrap();
        db.batch_execute("UPDATE email_topics SET retired_at=now() WHERE key='news'")
            .await
            .unwrap();
        assert!(matches!(
            resolve(db, actor, mail.attempt, Some("one"), RETRY, Some(&s)).await,
            Err(Error::Disabled)
        ));
        assert!(matches!(
            review_confirm(db, actor, id, "one", &s).await,
            Err(Error::Disabled)
        ));
    });
}
