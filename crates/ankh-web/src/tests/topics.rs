//! Consent through the public router, including links sent before a topic
//! retired.

use ankh_db::{
    AnkhDb,
    test_support::default_postgres_port,
    topics::{self, TopicError},
};
use ankh_testdata::{ALICE_SESSION_TOKEN, BOB_SESSION_TOKEN};
use ankh_types::{EmailTopic, EmailTopicsResponse, UpdateEmailTopicRequest};
use chrono::NaiveDate;

use super::*;
use crate::UpdatesConfig;

const LIST: &str = "/api/v1/me/email-topics";
const SAVE: &str = "/api/v1/me/email-topics/app-updates";
const KEY: &str = "app-updates";
const FIRST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SECOND: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
const FORM: &str = "application/x-www-form-urlencoded";
const ONE_CLICK: &str = "List-Unsubscribe=One-Click";

fn catalog(fresh: &FreshDb) -> TestAppHarness {
    let config = AnkhWebConfig {
        updates: UpdatesConfig {
            topics: vec![EmailTopic {
                key: KEY.into(),
                label: "App updates".into(),
                description: "Send me the changelog.".into(),
                consent_version: "v1".into(),
            }],
            ..UpdatesConfig::default()
        },
        ..AnkhWebConfig::default()
    };
    // FreshDb reserves one connection. Give the two browser tabs independent
    // sessions.
    let pool = ankh_db::create_pg_pool_with_max_size(
        format!(
            "host=localhost port={} dbname={}",
            default_postgres_port(),
            fresh.database_name()
        ),
        2,
    )
    .unwrap();
    TestAppHarness::new(test_state_with_config(pool, config))
}

async fn send(app: &TestAppHarness, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    read_response(app.router().oneshot(req).await.unwrap()).await
}

async fn settings(app: &TestAppHarness, token: &str) -> EmailTopicsResponse {
    let (status, headers, body) = send(
        app,
        empty_request(Method::GET, LIST, Some(&format!("session={token}"))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    serde_json::from_slice(&body).unwrap()
}

fn choice(view: &EmailTopicsResponse, subscribed: bool) -> UpdateEmailTopicRequest {
    UpdateEmailTopicRequest {
        email: view.email.clone(),
        user_id: view.user_id,
        consent_version: view.topics[0].topic.consent_version.clone(),
        expected_revision: view.topics[0].revision,
        subscribed,
    }
}

fn put(token: &str, input: &UpdateEmailTopicRequest) -> Request<Body> {
    request(
        Method::PUT,
        SAVE,
        Body::from(serde_json::to_vec(input).unwrap()),
        Some(&format!("session={token}")),
        true,
    )
}

#[tokio::test(flavor = "current_thread")]
async fn session_and_all_displayed_preconditions_guard_first_save() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh);
        let alice = settings(&app, ALICE_SESSION_TOKEN).await;
        assert_eq!(alice.email, ALICE.email);
        assert!(alice.verified);
        assert_eq!(alice.topics[0].revision, 0);
        assert!(!alice.topics[0].subscribed);
        let input = choice(&alice, true);
        let mut anonymous = put(ALICE_SESSION_TOKEN, &input);
        anonymous.headers_mut().remove(COOKIE);
        for req in [anonymous, empty_request(Method::GET, LIST, None)] {
            assert_eq!(send(&app, req).await.0, StatusCode::UNAUTHORIZED);
        }
        let mut form = put(ALICE_SESSION_TOKEN, &input);
        form.headers_mut()
            .insert(CONTENT_TYPE, FORM.parse().unwrap());
        assert!(send(&app, form).await.0.is_client_error());
        let mut unknown = put(ALICE_SESSION_TOKEN, &input);
        *unknown.uri_mut() = "/api/v1/me/email-topics/other".parse().unwrap();
        assert!(send(&app, unknown).await.0.is_client_error());

        // A different tab logs in to Bob's account, also at revision zero.
        let bob = settings(&app, BOB_SESSION_TOKEN).await;
        assert_eq!(bob.topics[0].revision, 0);
        assert!(!bob.verified);
        assert!(
            send(&app, put(BOB_SESSION_TOKEN, &choice(&bob, true)))
                .await
                .0
                .is_client_error()
        );
        let db = fresh.get().await?;
        db.mark_email_verified(BOB.email).await?;
        assert_eq!(
            send(&app, put(BOB_SESSION_TOKEN, &input)).await.0,
            StatusCode::CONFLICT
        );
        for stale in [
            UpdateEmailTopicRequest {
                user_id: bob.user_id,
                ..input.clone()
            },
            UpdateEmailTopicRequest {
                email: bob.email,
                ..input.clone()
            },
            UpdateEmailTopicRequest {
                consent_version: "v0".into(),
                ..input.clone()
            },
            UpdateEmailTopicRequest {
                expected_revision: 1,
                ..input.clone()
            },
        ] {
            assert_eq!(
                send(&app, put(ALICE_SESSION_TOKEN, &stale)).await.0,
                StatusCode::CONFLICT
            );
        }
        assert!(
            db.client()
                .query("SELECT * FROM email_decisions", &[])
                .await?
                .is_empty()
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_first_saves_commit_one_decision_and_no_op_preserves_it() -> ankh_db::Result<()>
{
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh);
        let alice = settings(&app, ALICE_SESSION_TOKEN).await;
        let input = choice(&alice, true);
        let (a, b) = tokio::join!(
            send(&app, put(ALICE_SESSION_TOKEN, &input)),
            send(&app, put(ALICE_SESSION_TOKEN, &input))
        );
        let mut statuses = [a.0, b.0];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
        let current = settings(&app, ALICE_SESSION_TOKEN).await;
        assert!(current.topics[0].subscribed);
        assert_eq!(current.topics[0].revision, 1);
        let (status, _, body) = send(&app, put(ALICE_SESSION_TOKEN, &choice(&current, true))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse_json(&body), json!(current.topics[0]));
        let db = fresh.get().await?;
        let row = db
            .client()
            .query_one(
                "SELECT source, consent_version, consent_text, actor_id FROM email_decisions",
                &[],
            )
            .await?;
        assert_eq!(row.get::<_, String>(0), "settings");
        assert_eq!(row.get::<_, String>(1), "v1");
        assert_eq!(row.get::<_, String>(2), "Send me the changelog.");
        assert_eq!(row.get::<_, Option<Uuid>>(3), None);
        db.client()
            .execute(
                "UPDATE email_subscriptions SET address='old@example.com'",
                &[],
            )
            .await?;
        let mismatch = settings(&app, ALICE_SESSION_TOKEN).await;
        assert!(!mismatch.topics[0].subscribed);
        assert!(mismatch.topics[0].address_mismatch);
        assert_eq!(
            send(&app, put(ALICE_SESSION_TOKEN, &choice(&mismatch, true)))
                .await
                .0,
            StatusCode::CONFLICT
        );
        db.client()
            .execute(
                "UPDATE users SET verified_at=NULL, account_state='unverified' WHERE email=$1",
                &[&ALICE.email],
            )
            .await?;
        assert_eq!(
            send(&app, put(ALICE_SESSION_TOKEN, &choice(&mismatch, false)))
                .await
                .0,
            StatusCode::OK
        );
        let after = settings(&app, ALICE_SESSION_TOKEN).await;
        assert_eq!(after.topics[0].revision, 2);
        assert!(!after.topics[0].subscribed);
        assert!(!after.topics[0].address_mismatch);
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn direct_request_keeps_its_evidence_and_cannot_reopen_an_opt_out() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let actor = Uuid::new_v4();
        let other = Uuid::new_v4();
        let day = NaiveDate::from_ymd_opt(2020, 1, 1).unwrap();
        let id = topics::subscribe(&mut db, user, KEY, actor, Some(day))
            .await
            .unwrap();
        assert_eq!(
            topics::subscribe(&mut db, user, KEY, other, None)
                .await
                .unwrap(),
            id
        );
        assert!(
            !topics::unsubscribe(&mut db, user, KEY, Uuid::new_v4(), other)
                .await
                .unwrap()
        );
        assert!(
            topics::unsubscribe(&mut db, user, KEY, id, other)
                .await
                .unwrap()
        );
        assert!(matches!(
            topics::subscribe(&mut db, user, KEY, actor, Some(day)).await,
            Err(TopicError::Conflict)
        ));
        let rows = db
            .client()
            .query(
                "SELECT source, actor_id, requested_on, consent_version, consent_text
             FROM email_decisions ORDER BY revision",
                &[],
            )
            .await?;
        assert_eq!(rows.len(), 2);
        for (row, (source, operator, date)) in rows.iter().zip([
            ("direct-request", actor, Some(day)),
            ("admin-opt-out", other, None),
        ]) {
            assert_eq!(row.get::<_, String>(0), source);
            assert_eq!(row.get::<_, Uuid>(1), operator);
            assert_eq!(row.get::<_, Option<NaiveDate>>(2), date);
            assert_eq!(row.get::<_, Option<String>>(3), None);
            assert_eq!(row.get::<_, Option<String>>(4), None);
        }
        Ok(())
    })
    .await
}

/// Seed a retry in flight and a separate pending delivery for the same
/// subscription.
async fn deliveries(db: &AnkhDb, subscription: Uuid) -> ankh_db::Result<()> {
    for (key, state) in [("one", "in-flight"), ("two", "pending")] {
        let id: Uuid = db.client().query_one(
            "WITH release AS (
               INSERT INTO email_releases(topic,release_key,subject,markdown,text_template,html_template,sender,
                   audience_size,state,created_by,confirmed_by,confirmed_at)
               VALUES ($1,$2,'Update','body','text','html','news@example.com',1,'confirmed',gen_random_uuid(),gen_random_uuid(),now())
               RETURNING id)
             INSERT INTO email_recipients(release_id,topic,subscription_id,state)
             SELECT id,$1,$3,$4 FROM release RETURNING id",
            &[&KEY, &key, &subscription, &state]).await?.get(0);
        if state == "in-flight" {
            db.client().execute(
                "INSERT INTO email_attempts(recipient_id,attempt_no,unsubscribe_digest,actor_id,deadline,outcome,error_code,finished_at)
                 VALUES ($1,1,sha256(convert_to($2,'UTF8')),gen_random_uuid(),now()+interval '1 minute','temporary','timeout',now()),
                        ($1,2,sha256(convert_to($3,'UTF8')),gen_random_uuid(),now()+interval '1 minute','in-flight',NULL,NULL)",
                &[&id, &FIRST, &SECOND]).await?;
        }
    }
    Ok(())
}

fn link(token: &str) -> String {
    format!("/api/v1/email/unsubscribe/{token}")
}

fn post_link(token: &str, content_type: &str, body: &'static str) -> Request<Body> {
    Request::post(link(token))
        .header(CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .unwrap()
}

fn assert_private(headers: &HeaderMap, body: &[u8]) {
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(headers["referrer-policy"], "no-referrer");
    assert!(!headers.contains_key(LOCATION));
    let page = String::from_utf8_lossy(body);
    for secret in [ALICE.email, ALICE.username, "<script", "<img", "<iframe"] {
        assert!(!page.contains(secret));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn scanners_and_malformed_posts_preserve_consent() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh);
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let subscription = topics::subscribe(&mut db, user, KEY, Uuid::new_v4(), None)
            .await
            .unwrap();
        deliveries(&db, subscription).await?;
        for method in [Method::GET, Method::HEAD] {
            let (status, headers, body) =
                send(&app, empty_request(method.clone(), &link(FIRST), None)).await;
            assert_eq!(status, StatusCode::OK);
            assert_private(&headers, &body);
            if method == Method::HEAD {
                assert!(body.is_empty());
            } else {
                let page = String::from_utf8(body).unwrap();
                assert_eq!(page.matches("<button").count(), 1);
                assert!(page.contains("Unsubscribe"));
                assert!(page.contains("List-Unsubscribe"));
                assert!(page.contains("One-Click"));
            }
        }
        for (mime, body) in [
            (FORM, ""),
            (
                FORM,
                "List-Unsubscribe=One-Click&List-Unsubscribe=One-Click",
            ),
            (FORM, "List-Unsubscribe=No"),
            ("text/plain", ONE_CLICK),
            ("multipart/form-data; boundary=missing", ONE_CLICK),
        ] {
            let (status, _, _) = send(&app, post_link(FIRST, mime, body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let after = settings(&app, ALICE_SESSION_TOKEN).await;
        assert_eq!(after.topics[0].revision, 1);
        assert!(after.topics[0].subscribed);
        Ok(())
    })
    .await
}

async fn exercise_unsubscribe(token: &str, mime: &str, body: &'static str) -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh);
        let retired = TestAppHarness::new(test_state(app.state().db_pool().clone()));
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let subscription = topics::subscribe(&mut db, user, KEY, Uuid::new_v4(), None)
            .await
            .unwrap();
        deliveries(&db, subscription).await?;
        assert!(
            settings(&retired, ALICE_SESSION_TOKEN)
                .await
                .topics
                .is_empty()
        );
        let (status, headers, result) = send(&retired, post_link(token, mime, body)).await;
        assert_eq!(status, StatusCode::OK);
        assert_private(&headers, &result);
        let off = settings(&app, ALICE_SESSION_TOKEN).await;
        assert!(!off.topics[0].subscribed);
        assert_eq!(off.topics[0].revision, 2);
        let row = db
            .client()
            .query_one(
                "SELECT source,subscription_id FROM email_decisions WHERE revision=2",
                &[],
            )
            .await?;
        assert_eq!(row.get::<_, String>(0), "link");
        assert_eq!(row.get::<_, Uuid>(1), subscription);
        let rows = db
            .client()
            .query(
                "SELECT state,reason FROM email_recipients ORDER BY state",
                &[],
            )
            .await?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get::<_, String>(0), "in-flight");
        assert_eq!(rows[1].get::<_, String>(0), "skipped");
        assert_eq!(rows[1].get::<_, String>(1), "unsubscribed");
        assert!(
            send(&retired, put(ALICE_SESSION_TOKEN, &choice(&off, true)))
                .await
                .0
                .is_client_error()
        );
        assert_eq!(
            send(&app, put(ALICE_SESSION_TOKEN, &choice(&off, true)))
                .await
                .0,
            StatusCode::OK
        );
        let new_id: Uuid = db
            .client()
            .query_one(
                "SELECT id FROM email_subscriptions WHERE ended_at IS NULL",
                &[],
            )
            .await?
            .get(0);
        assert_ne!(subscription, new_id);
        for old in [
            FIRST,
            SECOND,
            "invalid",
            "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA",
        ] {
            let (status, headers, page) = send(&app, post_link(old, FORM, ONE_CLICK)).await;
            assert_eq!(status, StatusCode::OK);
            assert_private(&headers, &page);
            assert_eq!(page, result);
        }
        assert!(
            !topics::unsubscribe(&mut db, user, KEY, subscription, Uuid::new_v4())
                .await
                .unwrap()
        );
        let after = settings(&app, ALICE_SESSION_TOKEN).await;
        assert_eq!(after.topics[0].revision, 3);
        assert!(after.topics[0].subscribed);
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn url_encoded_post_ends_only_the_original_subscription() -> ankh_db::Result<()> {
    exercise_unsubscribe(FIRST, FORM, ONE_CLICK).await
}

#[tokio::test(flavor = "current_thread")]
async fn multipart_post_works_for_a_retry_without_a_provider_response() -> ankh_db::Result<()> {
    let body = "--abc\r\nContent-Disposition: form-data; name=\"List-Unsubscribe\"\r\n\r\nOne-Click\r\n--abc--\r\n";
    exercise_unsubscribe(SECOND, "multipart/form-data; boundary=abc", body).await
}

#[tokio::test(flavor = "current_thread")]
async fn failed_link_decision_rolls_back_subscription_and_delivery_changes() -> ankh_db::Result<()>
{
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh);
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let id = topics::subscribe(&mut db, user, KEY, Uuid::new_v4(), None)
            .await
            .unwrap();
        deliveries(&db, id).await?;
        db.client()
            .batch_execute(
                "ALTER TABLE email_decisions ADD CONSTRAINT fail_link CHECK (source <> 'link')",
            )
            .await?;
        let (status, headers, page) = send(&app, post_link(FIRST, FORM, ONE_CLICK)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_private(&headers, &page);
        let after = settings(&app, ALICE_SESSION_TOKEN).await;
        assert!(after.topics[0].subscribed);
        assert_eq!(after.topics[0].revision, 1);
        db.client()
            .query_one(
                "SELECT id FROM email_recipients WHERE state='pending' AND reason IS NULL",
                &[],
            )
            .await?;
        db.client()
            .batch_execute("ALTER TABLE email_decisions DROP CONSTRAINT fail_link")
            .await?;
        assert_eq!(
            send(&app, post_link(FIRST, FORM, ONE_CLICK)).await.0,
            StatusCode::OK
        );
        assert!(!settings(&app, ALICE_SESSION_TOKEN).await.topics[0].subscribed);
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn deletion_keeps_anonymous_counts_and_reused_address_starts_off() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh);
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let id = topics::subscribe(&mut db, user, KEY, Uuid::new_v4(), None)
            .await
            .unwrap();
        deliveries(&db, id).await?;
        db.delete_user(ALICE.email).await?;
        let row = db
            .client()
            .query_one(
                "SELECT (SELECT count(*) FROM email_decisions),
                    (SELECT count(*) FROM email_subscriptions),
                    (SELECT count(*) FROM email_attempts),
                    (SELECT count(*) FROM email_recipients),
                    (SELECT count(*) FROM email_releases)",
                &[],
            )
            .await?;
        for i in 0..4 {
            assert_eq!(row.get::<_, i64>(i), 0);
        }
        assert_eq!(row.get::<_, i64>(4), 2);
        let counts = db
            .client()
            .query(
                "SELECT state, total FROM email_deleted_counts ORDER BY state",
                &[],
            )
            .await?;
        assert_eq!(counts.len(), 2);
        for (row, state) in counts.iter().zip(["removed", "unknown"]) {
            assert_eq!(row.get::<_, String>(0), state);
            assert_eq!(row.get::<_, i64>(1), 1);
        }
        db.add_user("newaccount", ALICE.email, ALICE.password)
            .await?;
        db.mark_email_verified(ALICE.email).await?;
        db.add_session(ALICE_SESSION_TOKEN, ALICE.email, SESSION_TTL)
            .await?;
        let new = settings(&app, ALICE_SESSION_TOKEN).await;
        assert_ne!(new.user_id.0, user);
        assert!(!new.topics[0].subscribed);
        assert_eq!(new.topics[0].revision, 0);
        Ok(())
    })
    .await
}
