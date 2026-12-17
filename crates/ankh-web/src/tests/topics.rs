//! Consent through the public router, including links sent before a topic
//! retired.

use ankh_db::{
    AnkhDb,
    test_support::default_postgres_port,
    topics::{self, TopicError},
};
use ankh_testdata::{ALICE_SESSION_TOKEN, BOB_SESSION_TOKEN};
use ankh_types::{EmailMembership, EmailTopicsResponse, UpdateEmailTopicRequest};
use axum::{Extension, Router};

use super::*;
use crate::{api, email_settings_router};

const LIST: &str = "/api/v1/me/email-topics";
const SAVE: &str = "/api/v1/me/email-topics/app-updates";
const KEY: &str = "app-updates";
const FIRST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SECOND: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
const FORM: &str = "application/x-www-form-urlencoded";
const ONE_CLICK: &str = "List-Unsubscribe=One-Click";

async fn catalog(fresh: &FreshDb) -> Router {
    fresh
        .get()
        .await
        .unwrap()
        .client()
        .execute(
            "INSERT INTO email_topics(key,label) VALUES ($1,'Updates') ON CONFLICT DO NOTHING",
            &[&KEY],
        )
        .await
        .unwrap();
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
    api::router(&AnkhWebConfig::default())
        .merge(email_settings_router(KEY))
        .layer(Extension(test_state(pool)))
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    read_response(app.clone().oneshot(req).await.unwrap()).await
}

async fn settings(app: &Router, token: &str) -> EmailTopicsResponse {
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
        observed: view.topics[0].membership,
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
        let app = catalog(&fresh).await;
        let alice = settings(&app, ALICE_SESSION_TOKEN).await;
        assert_eq!(alice.email, ALICE.email);
        assert!(alice.verified);
        assert_eq!(alice.topics[0].membership, EmailMembership::Never);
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

        // A different tab logs in to Bob's account, also without history.
        let bob = settings(&app, BOB_SESSION_TOKEN).await;
        assert_eq!(bob.topics[0].membership, EmailMembership::Never);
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
                observed: EmailMembership::Ended { id: Uuid::new_v4() },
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
                .query("SELECT * FROM email_subscriptions", &[])
                .await?
                .is_empty()
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_first_saves_open_one_period_and_no_op_preserves_it() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh).await;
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
        let EmailMembership::Active { id } = current.topics[0].membership else {
            panic!("missing membership")
        };
        let (status, _, body) = send(&app, put(ALICE_SESSION_TOKEN, &choice(&current, true))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse_json(&body), json!(current.topics[0]));
        let db = fresh.get().await?;
        let row = db
            .client()
            .query_one(
                "SELECT started_via, started_by, id FROM email_subscriptions",
                &[],
            )
            .await?;
        assert_eq!(row.get::<_, String>(0), "user");
        assert_eq!(row.get::<_, Option<Uuid>>(1), None);
        assert_eq!(row.get::<_, Uuid>(2), id);
        db.client()
            .execute(
                "UPDATE email_subscriptions SET address='old@example.com'",
                &[],
            )
            .await?;
        let mismatch = settings(&app, ALICE_SESSION_TOKEN).await;
        assert_eq!(
            mismatch.topics[0].membership,
            EmailMembership::Active { id }
        );
        assert!(mismatch.topics[0].address_mismatch);
        assert_eq!(
            send(&app, put(ALICE_SESSION_TOKEN, &choice(&mismatch, true)))
                .await
                .0,
            StatusCode::CONFLICT
        );
        db.client()
            .execute(
                "UPDATE users SET verified_at=NULL WHERE email=$1",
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
        assert_eq!(after.topics[0].membership, EmailMembership::Ended { id });
        assert!(!after.topics[0].address_mismatch);
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn direct_request_keeps_its_evidence_and_cannot_reopen_an_opt_out() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let app=catalog(&fresh).await;
        let before=settings(&app,ALICE_SESSION_TOKEN).await;
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let actor = Uuid::new_v4();
        let other = Uuid::new_v4();

        let id = topics::subscribe(&mut db, user, KEY, actor)
            .await
            .unwrap();
        assert_eq!(
            topics::subscribe(&mut db, user, KEY, other)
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
            topics::subscribe(&mut db, user, KEY, actor).await,
            Err(TopicError::Conflict)
        ));
        let row=db.client().query_one(
            "SELECT started_via,started_by,ended_via,ended_by FROM email_subscriptions", &[]
        ).await?;
        assert_eq!(row.get::<_,String>(0),"admin");
        assert_eq!(row.get::<_,Uuid>(1),actor);
        assert_eq!(row.get::<_,String>(2),"admin");
        assert_eq!(row.get::<_,Uuid>(3),other);
        assert_eq!(send(&app,put(ALICE_SESSION_TOKEN,&choice(&before,true))).await.0,StatusCode::CONFLICT);
        let ended=settings(&app,ALICE_SESSION_TOKEN).await;
        assert_eq!(ended.topics[0].membership,EmailMembership::Ended{id});
        assert_eq!(send(&app,put(ALICE_SESSION_TOKEN,&choice(&ended,true))).await.0,StatusCode::OK);
        db.client().query_one(
            "SELECT 1 FROM email_subscriptions a JOIN email_subscriptions b ON a.user_id=b.user_id
             WHERE a.id=$1 AND b.ended_at IS NULL AND b.started_at >= a.ended_at + interval '1 microsecond'",
            &[&id]
        ).await?;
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
        let app = catalog(&fresh).await;
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let subscription = topics::subscribe(&mut db, user, KEY, Uuid::new_v4())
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
        assert_eq!(
            after.topics[0].membership,
            EmailMembership::Active { id: subscription }
        );
        Ok(())
    })
    .await
}

async fn exercise_unsubscribe(token: &str, mime: &str, body: &'static str) -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh).await;

        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let subscription = topics::subscribe(&mut db, user, KEY, Uuid::new_v4())
            .await
            .unwrap();
        deliveries(&db, subscription).await?;
        let (status, headers, result) = send(&app, post_link(token, mime, body)).await;
        assert_eq!(status, StatusCode::OK);
        assert_private(&headers, &result);
        let off = settings(&app, ALICE_SESSION_TOKEN).await;
        assert_eq!(
            off.topics[0].membership,
            EmailMembership::Ended { id: subscription }
        );
        let row = db
            .client()
            .query_one("SELECT ended_via,id FROM email_subscriptions", &[])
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
        assert!(matches!(
            topics::subscribe(&mut db, user, KEY, Uuid::new_v4()).await,
            Err(TopicError::Conflict)
        ));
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
        assert_eq!(
            after.topics[0].membership,
            EmailMembership::Active { id: new_id }
        );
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
async fn failed_delivery_skip_rolls_back_subscription_and_delivery_changes() -> ankh_db::Result<()>
{
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh).await;
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let id = topics::subscribe(&mut db, user, KEY, Uuid::new_v4())
            .await
            .unwrap();
        deliveries(&db, id).await?;
        db.client()
            .batch_execute(
                "ALTER TABLE email_recipients ADD CONSTRAINT fail_link CHECK (state <> 'skipped')",
            )
            .await?;
        let (status, headers, page) = send(&app, post_link(FIRST, FORM, ONE_CLICK)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_private(&headers, &page);
        let after = settings(&app, ALICE_SESSION_TOKEN).await;
        assert_eq!(after.topics[0].membership, EmailMembership::Active { id });
        db.client()
            .query_one(
                "SELECT id FROM email_recipients WHERE state='pending' AND reason IS NULL",
                &[],
            )
            .await?;
        db.client()
            .batch_execute("ALTER TABLE email_recipients DROP CONSTRAINT fail_link")
            .await?;
        assert_eq!(
            send(&app, post_link(FIRST, FORM, ONE_CLICK)).await.0,
            StatusCode::OK
        );
        assert_eq!(
            settings(&app, ALICE_SESSION_TOKEN).await.topics[0].membership,
            EmailMembership::Ended { id }
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn deletion_keeps_anonymous_counts_and_reused_address_starts_off() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh).await;
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let id = topics::subscribe(&mut db, user, KEY, Uuid::new_v4())
            .await
            .unwrap();
        deliveries(&db, id).await?;
        let org = db.get_org_by_name(DEFAULT_ORG.name).await?;
        let bob = db.get_user_by_email(BOB.email).await?;
        db.transfer_org_ownership(org.id, bob.id).await?;
        db.delete_user(ALICE.email).await?;
        let row = db
            .client()
            .query_one(
                "SELECT (SELECT count(*) FROM email_subscriptions),
                    (SELECT count(*) FROM email_attempts),
                    (SELECT count(*) FROM email_recipients),
                    (SELECT count(*) FROM email_releases)",
                &[],
            )
            .await?;
        for i in 0..3 {
            assert_eq!(row.get::<_, i64>(i), 0);
        }
        assert_eq!(row.get::<_, i64>(3), 2);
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
        assert_eq!(new.topics[0].membership, EmailMembership::Never);
        Ok(())
    })
    .await
}

/// The product chooses the form keys. A catalog mutation never adds a control.
#[tokio::test(flavor = "current_thread")]
async fn unoffered_memberships_and_builtin_audience_are_not_form_targets() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let first = catalog(&fresh).await;
        let second = catalog(&fresh).await;
        let default = api::router(&AnkhWebConfig::default())
            .layer(Extension(test_state(fresh.pool().clone())));
        let cookie = format!("session={ALICE_SESSION_TOKEN}");
        let request = empty_request(Method::GET, LIST, Some(&cookie));
        assert_eq!(send(&default, request).await.0, StatusCode::NOT_FOUND);
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let actor = Uuid::new_v4();
        let alice = settings(&first, ALICE_SESSION_TOKEN).await;
        for key in ["gardening", "field-notes"] {
            db.client()
                .execute(
                    "INSERT INTO email_topics(key,label) VALUES ($1,'Other')",
                    &[&key],
                )
                .await?;
            let id = topics::subscribe(&mut db, user, key, actor).await.unwrap();
            let mut req = put(
                ALICE_SESSION_TOKEN,
                &UpdateEmailTopicRequest {
                    observed: EmailMembership::Active { id },
                    ..choice(&alice, false)
                },
            );
            *req.uri_mut() = format!("{LIST}/{key}").parse().unwrap();
            assert_eq!(send(&second, req).await.0, StatusCode::NOT_FOUND);
            let query = empty_request(Method::GET, &format!("{LIST}?key={key}"), Some(&cookie));
            assert!(send(&first, query).await.0.is_client_error());
            assert_eq!(settings(&second, ALICE_SESSION_TOKEN).await, alice);
            assert!(
                topics::unsubscribe(&mut db, user, key, id, actor)
                    .await
                    .unwrap()
            );
        }
        assert!(
            topics::subscribe(&mut db, user, "users", actor)
                .await
                .is_err()
        );
        assert!(
            topics::unsubscribe(&mut db, user, "users", Uuid::new_v4(), actor)
                .await
                .is_err()
        );
        let mut forged = put(ALICE_SESSION_TOKEN, &choice(&alice, true));
        *forged.uri_mut() = "/api/v1/me/email-topics/users".parse().unwrap();
        assert_eq!(send(&first, forged).await.0, StatusCode::NOT_FOUND);
        let id = topics::subscribe(&mut db, user, KEY, actor).await.unwrap();
        assert_eq!(
            settings(&second, ALICE_SESSION_TOKEN).await.topics[0].membership,
            EmailMembership::Active { id }
        );
        db.client()
            .execute(
                "UPDATE email_topics SET retired_at=now() WHERE key=$1",
                &[&KEY],
            )
            .await?;
        assert!(
            settings(&first, ALICE_SESSION_TOKEN)
                .await
                .topics
                .is_empty()
        );
        assert!(
            settings(&second, ALICE_SESSION_TOKEN)
                .await
                .topics
                .is_empty()
        );
        assert_eq!(
            send(&first, put(ALICE_SESSION_TOKEN, &choice(&alice, true)))
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert!(
            topics::unsubscribe(&mut db, user, KEY, id, actor)
                .await
                .unwrap()
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn retired_topic_keeps_existing_links_and_deletion_clears_membership() -> ankh_db::Result<()>
{
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh).await;
        let mut db = fresh.get().await?;
        let user = db.get_user_by_email(ALICE.email).await?.id.0;
        let id = topics::subscribe(&mut db, user, KEY, Uuid::new_v4())
            .await
            .unwrap();
        deliveries(&db, id).await?;
        db.client().batch_execute(
            "UPDATE email_attempts SET outcome='accepted',provider_id='receipt',finished_at=now()
             WHERE outcome='in-flight';
             UPDATE email_recipients SET state=CASE
               WHEN state='pending' THEN 'skipped' ELSE 'accepted' END;
             UPDATE email_topics SET retired_at=now() WHERE key='app-updates'"
        ).await?;
        assert!(settings(&app, ALICE_SESSION_TOKEN).await.topics.is_empty());
        assert_eq!(
            send(&app, post_link(FIRST, FORM, ONE_CLICK)).await.0,
            StatusCode::OK
        );
        db.client()
            .query_one(
                "SELECT id FROM email_subscriptions WHERE id=$1 AND ended_via='link'",
                &[&id],
            )
            .await?;
        let org = db.get_org_by_name(DEFAULT_ORG.name).await?;
        let bob = db.get_user_by_email(BOB.email).await?;
        db.transfer_org_ownership(org.id, bob.id).await?;
        db.delete_user(ALICE.email).await?;
        assert!(
            db.client()
                .query("SELECT id FROM email_subscriptions", &[])
                .await?
                .is_empty()
        );
        assert_eq!(
            send(&app, post_link(SECOND, FORM, ONE_CLICK)).await.0,
            StatusCode::OK
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn new_accounts_get_the_product_default_once_even_before_verification() -> ankh_db::Result<()>
{
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh).await;
        let pool = ankh_db::create_pg_pool_with_max_size_and_config(
            format!(
                "host=localhost port={} dbname={}",
                default_postgres_port(),
                fresh.database_name()
            ),
            2,
            ankh_db::AnkhDbConfig {
                initial_topic: Some(KEY.into()),
                password_hashing: ankh_db::PasswordHashing::testing(),
                ..Default::default()
            },
        )?;
        let mut db = pool.get().await?;
        db.add_user("carol", "carol@example.com", ALICE.password)
            .await?;
        db.add_user_without_password("derek", "derek@example.com")
            .await?;
        let rows = db.client().query(
            "SELECT s.user_id,s.address FROM email_subscriptions s JOIN users u ON s.user_id=u.id
             WHERE u.verified_at IS NULL AND u.email=s.address AND s.started_via='default'
             AND s.started_by IS NULL AND s.topic=$1 AND s.ended_at IS NULL ORDER BY s.address",
            &[&KEY]
        ).await?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get::<_, String>(1), "carol@example.com");
        assert_eq!(rows[1].get::<_, String>(1), "derek@example.com");
        let token = Uuid::new_v4().to_string();
        db.add_session(&token, "carol@example.com", SESSION_TTL)
            .await?;
        let shown = settings(&app, &token).await;
        assert!(!shown.verified);
        assert!(matches!(
            shown.topics[0].membership,
            EmailMembership::Active { .. }
        ));
        assert_eq!(
            send(&app, put(&token, &choice(&shown, false))).await.0,
            StatusCode::OK
        );
        assert!(
            db.add_user_without_password("duplicate", "carol@example.com")
                .await
                .is_err()
        );
        db.mark_email_verified("carol@example.com").await?;
        assert!(matches!(
            settings(&app, &token).await.topics[0].membership,
            EmailMembership::Ended { .. }
        ));
        db.client()
            .execute(
                "UPDATE email_topics SET retired_at=now() WHERE key=$1",
                &[&KEY],
            )
            .await?;
        db.add_user_without_password("edith", "edith@example.com")
            .await?;
        assert_eq!(
            db.client()
                .query("SELECT id FROM email_subscriptions", &[])
                .await?
                .len(),
            2
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn retirement_under_lock_refuses_a_concurrent_first_join() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let app = catalog(&fresh).await;
        let first = settings(&app, ALICE_SESSION_TOKEN).await;
        let mut db = fresh.get().await?;
        let tx = db.client_mut().transaction().await?;
        tx.execute(
            "UPDATE email_topics SET retired_at=now() WHERE key=$1",
            &[&KEY],
        )
        .await?;
        let (response, commit) = tokio::join!(
            biased;
            send(&app,put(ALICE_SESSION_TOKEN,&choice(&first,true))),
            tx.commit()
        );
        commit?;
        assert_eq!(response.0, StatusCode::CONFLICT);
        assert!(
            db.client()
                .query("SELECT id FROM email_subscriptions", &[])
                .await?
                .is_empty()
        );
        Ok(())
    })
    .await
}
