//! Router tests for browser authorization, device limits and suspension.

use std::{str, time::Duration};

use ankh_constants::{DEVICE_SESSION_LIMIT, DEVICE_SESSION_TTL};
use ankh_db::{AccountEvent, UserRef};
use axum::{Router, routing::get};
use chrono::Utc;

use super::*;
use crate::{DeviceBearerSession, errors};

/// Suspend a user directly in the database.
async fn suspend(fresh: &FreshDb, email: &str) -> ankh_db::Result<()> {
    let mut db = fresh.get().await?;
    db.suspend_user(UserRef::Email(email), Utc::now())
        .await
        .expect("suspend user");
    Ok(())
}

/// Return the PKCE authorize URI used by these tests.
fn authorize_uri(state: &str) -> String {
    format!(
        "/api/v1/device/authorize?code_challenge={TEST_DEVICE_CHALLENGE}&\
         state={state}&redirect_port=41012&device_name=Desktop&platform=macos"
    )
}

/// Start in a signed-in or signed-out browser. GET never returns a code.
async fn begin(harness: &TestAppHarness, cookie: Option<&str>) -> (String, String) {
    begin_at(
        harness,
        cookie,
        &authorize_uri(&uuid::Uuid::new_v4().to_string()),
    )
    .await
}

async fn begin_at(harness: &TestAppHarness, cookie: Option<&str>, uri: &str) -> (String, String) {
    let res = harness
        .router()
        .oneshot(empty_request(Method::GET, uri, cookie))
        .await
        .unwrap();
    let (status, headers, _) = read_response(res).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(headers["referrer-policy"], "no-referrer");
    let id = headers[LOCATION]
        .to_str()
        .unwrap()
        .strip_prefix("/authorize-device?request=")
        .unwrap();
    assert!(uuid::Uuid::parse_str(id).is_ok());
    (id.to_owned(), session_cookie(&headers))
}

async fn view(harness: &TestAppHarness, id: &str, cookie: &str) -> Value {
    let res = harness
        .router()
        .oneshot(empty_request(
            Method::GET,
            &format!("/api/v1/device/authorize/{id}"),
            Some(cookie),
        ))
        .await
        .unwrap();
    let (status, _, body) = read_response(res).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    parse_json(&body)
}

fn confirmation(id: &str, cookie: &str, details: &Value) -> Request<Body> {
    json_request(
        "/api/v1/device/authorize",
        &json!({"request":id,"confirmation":details["confirmation"]}),
        Some(cookie),
    )
}

async fn approve(harness: &TestAppHarness) -> String {
    let login = login_cookie(harness).await;
    let state = uuid::Uuid::new_v4().to_string();
    let (id, binding) = begin_at(harness, Some(&login), &authorize_uri(&state)).await;
    let cookie = format!("{login}; {binding}");
    let data = view(harness, &id, &cookie).await;
    assert_eq!(data["account"]["email"], ALICE.email);
    let res = harness
        .router()
        .oneshot(confirmation(&id, &cookie, &data))
        .await
        .unwrap();
    let (status, _, body) = read_response(res).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let ack = parse_json(&body);
    let callback = ack["callback_url"].as_str().unwrap();
    assert!(callback.starts_with("http://127.0.0.1:41012/callback?"));
    assert_eq!(query_value(callback, "state"), state);
    query_value(callback, "code")
}

async fn exchange(harness: &TestAppHarness, code: &str) -> (StatusCode, Value) {
    let mut req = json_request(
        "/api/v1/device/token",
        &json!({"code":code,"code_verifier":TEST_DEVICE_VERIFIER}),
        None,
    );
    req.headers_mut().remove("origin");
    let res = harness.router().oneshot(req).await.unwrap();
    let (status, headers, body) = read_response(res).await;
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    (status, parse_json(&body))
}

pub(super) async fn exchange_device_code(harness: &TestAppHarness) -> (StatusCode, Value) {
    exchange(harness, &approve(harness).await).await
}

#[tokio::test]
async fn router_device_authorize_and_token_exchange() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let entry = authorize_uri("approved");
        let (id, binding) = begin_at(&harness, None, &entry).await;
        assert!(view(&harness, &id, &binding).await["account"].is_null());
        let login = login_cookie(&harness).await;
        let cookie = format!("{login}; {binding}");
        let data = view(&harness, &id, &cookie).await;
        assert_eq!(view(&harness, &id, &cookie).await, data);
        assert!(data["confirmation"].is_string());
        let db = fresh.get().await?;
        let grants: i64 = db
            .client()
            .query_one("SELECT count(*) FROM device_auth_grants", &[])
            .await?
            .get(0);
        assert_eq!(grants, 0);
        drop(db);

        let mut cross = confirmation(&id, &cookie, &data);
        cross
            .headers_mut()
            .insert("origin", "https://example.com".parse().unwrap());
        assert_eq!(
            harness.router().oneshot(cross).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let absent = harness
            .router()
            .oneshot(confirmation(&id, &login, &data))
            .await
            .unwrap();
        assert_eq!(absent.status(), StatusCode::FORBIDDEN);
        let new_cookie = format!("{}; {binding}", login_cookie(&harness).await);
        let stale = harness
            .router()
            .oneshot(confirmation(&id, &new_cookie, &data))
            .await
            .unwrap();
        assert_eq!(stale.status(), StatusCode::BAD_REQUEST);
        let data = view(&harness, &id, &new_cookie).await;
        let (a, b) = tokio::join!(
            harness
                .router()
                .oneshot(confirmation(&id, &new_cookie, &data)),
            harness
                .router()
                .oneshot(confirmation(&id, &new_cookie, &data))
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        let (accepted, duplicate) = if a.status().is_success() {
            (a, b)
        } else {
            (b, a)
        };
        assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
        let (status, _, body) = read_response(accepted).await;
        assert_eq!(status, StatusCode::OK);
        let ack = parse_json(&body);
        let code = query_value(ack["callback_url"].as_str().unwrap(), "code");
        let replay = harness
            .router()
            .oneshot(empty_request(Method::GET, &entry, Some(&new_cookie)))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
        let (status, session) = exchange(&harness, &code).await;
        assert_eq!(status, StatusCode::OK, "{session}");
        assert_eq!(session["device_name"], "Desktop");
        assert_eq!(session["platform"], "macos");
        assert_eq!(session["account"]["state"], "active");
        assert!(session["session_id"].is_string());
        assert_eq!(exchange(&harness, &code).await.0, StatusCode::BAD_REQUEST);
        Ok(())
    })
    .await
}

/// Opening the same native URL never renews the expiry, creates a second
/// request or gives the browser secret to another browser.
#[tokio::test]
async fn browser_reopen_keeps_the_original_binding_and_deadline() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let entry = authorize_uri("reopen");
        let expired = format!("{entry}&deadline=1");
        let stale = harness.router().oneshot(empty_request(Method::GET, &expired, None)).await.unwrap();
        assert_eq!(stale.status(), StatusCode::BAD_REQUEST);
        let deadline = Utc::now().timestamp() + 90;
        let (id, binding) = begin_at(&harness, None, &format!("{entry}&deadline={deadline}")).await;
        for cookie in [Some(binding.as_str()), None] {
            let opened = harness.router().oneshot(empty_request(Method::GET, &entry, cookie)).await.unwrap();
            assert_eq!(opened.status(), StatusCode::SEE_OTHER);
            assert_eq!(opened.headers()[LOCATION].to_str().unwrap(), format!("/authorize-device?request={id}"));
            assert!(!opened.headers().contains_key("set-cookie"));
        }
        assert_eq!(view(&harness, &id, &binding).await["device_name"], "Desktop");
        let foreign = harness.router().oneshot(empty_request(Method::GET, &format!("/api/v1/device/authorize/{id}"), None)).await.unwrap();
        assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
        let changed = entry.replace("41012", "41013");
        let result = harness.router().oneshot(empty_request(Method::GET, &changed, Some(&binding))).await.unwrap();
        assert_eq!(result.status(), StatusCode::BAD_REQUEST);
        let row = fresh.get().await?.client().query_one(
            "SELECT extract(epoch FROM expires_at)::bigint FROM pending_actions WHERE client_state='reopen'", &[]
        ).await?;
        assert_eq!(row.get::<_,i64>(0), deadline);
        Ok(())
    }).await
}

#[tokio::test]
async fn cancellation_and_expiry_are_isolated_between_tabs() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let entry = authorize_uri("cancel-me");
        let (a, first) = begin_at(&harness, None, &entry).await;
        let (b, second) = begin(&harness, None).await;
        let cookie = format!("{}; {first}; {second}", login_cookie(&harness).await);
        let data = view(&harness, &a, &cookie).await;
        let cancel = harness
            .router()
            .oneshot(empty_request(
                Method::DELETE,
                &format!("/api/v1/device/authorize/{a}"),
                Some(&cookie),
            ))
            .await
            .unwrap();
        let (status, _, body) = read_response(cancel).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            parse_json(&body)["callback_url"],
            "http://127.0.0.1:41012/callback?error=access_denied&state=cancel-me"
        );
        let replay = harness
            .router()
            .oneshot(empty_request(Method::GET, &entry, Some(&cookie)))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            harness
                .router()
                .oneshot(confirmation(&a, &cookie, &data))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let data = view(&harness, &b, &cookie).await;
        fresh
            .get()
            .await?
            .client()
            .execute(
                "UPDATE users SET address_revision=address_revision+1 WHERE email=$1",
                &[&ALICE.email],
            )
            .await?;
        assert_eq!(
            harness
                .router()
                .oneshot(confirmation(&b, &cookie, &data))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let data = view(&harness, &b, &cookie).await;
        fresh
            .get()
            .await?
            .client()
            .execute(
                "UPDATE pending_actions SET expires_at=clock_timestamp()",
                &[],
            )
            .await?;
        assert_eq!(
            harness
                .router()
                .oneshot(confirmation(&b, &cookie, &data))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn device_password_login_is_not_mounted() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, _| async move {
        let res = harness
            .router()
            .oneshot(json_request("/api/v1/device/login", &json!({}), None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        Ok(())
    })
    .await
}

/// Give Alice `count` active device sessions, without a limit.
async fn fill_device_sessions(fresh: &FreshDb, count: u32) -> ankh_db::Result<()> {
    let mut db = fresh.get().await?;
    let alice = db.get_user_by_email(ALICE.email).await?;
    for index in 0..count {
        db.create_device_session_with_limit(
            alice.id,
            format!("Device {index}").as_str(),
            &DevicePlatform::Linux,
            SESSION_TTL,
            None,
        )
        .await?;
    }
    Ok(())
}

/// The confirmation screen and the exchange both enforce the limit.
#[tokio::test]
async fn device_sign_ins_stop_at_the_default_session_limit() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let code = approve(&harness).await;
        fill_device_sessions(&fresh, DEVICE_SESSION_LIMIT).await?;
        let (id, binding) = begin(&harness, None).await;
        let data = view(
            &harness,
            &id,
            &format!("{}; {binding}", login_cookie(&harness).await),
        )
        .await;
        assert_eq!(data["at_limit"], true);
        assert!(data["confirmation"].is_null());
        assert_eq!(exchange(&harness, &code).await.0, StatusCode::BAD_REQUEST);
        Ok(())
    })
    .await
}

/// Proves device authorization rejects `redirect_port=0` with 400 instead of
/// failing a database check constraint with 500.
#[tokio::test(flavor = "current_thread")]
async fn device_authorize_rejects_zero_redirect_port() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, _fresh| async move {
        let cookie = login_cookie(&harness).await;
        let uri = format!(
            "/api/v1/device/authorize?code_challenge={TEST_DEVICE_CHALLENGE}&state=state-123&redirect_port=0&device_name=Desktop&platform=macos"
        );
        let response = harness
            .router()
            .oneshot(empty_request(Method::GET, &uri, Some(&cookie)))
            .await
            .expect("authorize response");
        let (status, _headers, body) = read_response(response).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        Ok(())
    })
    .await
}

/// Proves a config without a session limit lets each device sign in past the
/// default limit on the code exchange.
#[tokio::test(flavor = "current_thread")]
async fn device_sign_ins_have_no_limit_when_configured_off() -> ankh_db::Result<()> {
    with_session_limit_harness(None, |harness, fresh| async move {
        fill_device_sessions(&fresh, DEVICE_SESSION_LIMIT).await?;

        let (status, body) = exchange_device_code(&harness).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");

        let db = fresh.get().await?;
        let alice = db.get_user_by_email(ALICE.email).await?;
        let active = db
            .list_device_sessions_for_user(alice.id)
            .await?
            .iter()
            .filter(|session| session.revoked_at.is_none())
            .count();
        assert_eq!(
            active,
            usize::try_from(DEVICE_SESSION_LIMIT).expect("fits") + 1
        );
        Ok(())
    })
    .await
}

/// Proves an active account gets a normal, listable device session.
#[tokio::test(flavor = "current_thread")]
async fn device_login_returns_a_device_session() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let (status, body) = exchange_device_code(&harness).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(body["account"]["email"], json!(ALICE.email));
        let token = body["token"].as_str().expect("token");
        let session_id = body["session_id"].as_str().expect("session id");

        let db = fresh.get().await?;
        let session = db.validate_device_session(token).await?;
        assert_eq!(session.id.to_string(), session_id);
        assert_eq!(session.device_name, "Desktop");
        assert_eq!(session.platform, DevicePlatform::Macos);
        let alice = db.get_user_by_email(ALICE.email).await?;
        assert!(
            db.list_device_sessions_for_user(alice.id)
                .await?
                .iter()
                .any(|listed| listed.id == session.id)
        );
        Ok(())
    })
    .await
}

/// An unverified or waitlisted account cannot approve a device.
#[tokio::test]
async fn device_authorize_refuses_unverified_account() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let (id, binding) = begin(&harness, None).await;
        let res = harness
            .router()
            .oneshot(json_request(
                "/api/v1/auth/login",
                &json!({"email":BOB.email,"password":BOB.password}),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let cookie = format!("{}; {binding}", session_cookie(res.headers()));
        let data = view(&harness, &id, &cookie).await;
        assert_eq!(data["account"]["state"], "unverified");
        assert!(data["confirmation"].is_null());
        let db = fresh.get().await?;
        db.set_user_waitlisted(BOB.email, true).await?;
        db.mark_email_verified(BOB.email).await?;
        drop(db);
        let data = view(&harness, &id, &cookie).await;
        assert_eq!(data["account"]["state"], "verified_waitlisted");
        assert!(data["confirmation"].is_null());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn device_token_refuses_account_suspended_after_authorize() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let code = approve(&harness).await;
        suspend(&fresh, ALICE.email).await?;
        assert_eq!(exchange(&harness, &code).await.0, StatusCode::BAD_REQUEST);
        Ok(())
    })
    .await
}

/// Web login and direct session creation refuse a suspended account.
#[tokio::test(flavor = "current_thread")]
async fn suspended_user_is_refused_on_the_web() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        suspend(&fresh, ALICE.email).await?;
        let response = harness
            .router()
            .oneshot(json_request(
                "/api/v1/auth/login",
                &json!({ "email": ALICE.email, "password": ALICE.password }),
                None,
            ))
            .await
            .expect("login response");
        let (status, headers, body) = read_response(response).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!headers.contains_key(SET_COOKIE));
        assert_eq!(
            parse_json(&body)["error"]["message"],
            json!(errors::SUSPENDED)
        );

        assert!(
            fresh
                .get()
                .await?
                .create_session(ALICE.email, SESSION_TTL)
                .await
                .is_err()
        );
        Ok(())
    })
    .await
}

/// Proves the bearer extractor extends a session on use and refuses a
/// session of a suspended user.
#[tokio::test(flavor = "current_thread")]
async fn device_bearer_extends_session_and_refuses_suspended_user() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let probe = Router::new()
            .route(
                "/probe",
                get(
                    |DeviceBearerSession(session): DeviceBearerSession| async move {
                        session.expires_at.to_rfc3339()
                    },
                ),
            )
            .layer(axum::Extension(harness.state().clone()));
        let (alice, created) = {
            let mut db = fresh.get().await?;
            let alice = db.get_user_by_email(ALICE.email).await?;
            let created = db
                .create_device_session(
                    alice.id,
                    "Laptop",
                    &DevicePlatform::Macos,
                    Duration::from_secs(60),
                )
                .await?;
            (alice, created)
        };

        let before = Utc::now();
        let response = probe
            .clone()
            .oneshot(empty_bearer_request(Method::GET, "/probe", &created.token))
            .await
            .expect("probe response");
        let (status, _headers, body) = read_response(response).await;
        assert_eq!(status, StatusCode::OK);
        let expires_at =
            chrono::DateTime::parse_from_rfc3339(str::from_utf8(&body).expect("utf-8 body"))
                .expect("expiry");
        let ttl = chrono::Duration::from_std(DEVICE_SESSION_TTL).expect("ttl fits");
        assert!(expires_at >= before + ttl - chrono::Duration::minutes(1));

        suspend(&fresh, ALICE.email).await?;
        assert!(
            fresh
                .get()
                .await?
                .create_device_session(alice.id, "Laptop", &DevicePlatform::Macos, SESSION_TTL)
                .await
                .is_err()
        );
        let response = probe
            .oneshot(empty_bearer_request(Method::GET, "/probe", &created.token))
            .await
            .expect("probe response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    })
    .await
}

/// Proves the admin release route refuses a waitlisted account that is not
/// verified, and releases it once it is verified.
#[tokio::test(flavor = "current_thread")]
async fn admin_release_requires_verification() -> ankh_db::Result<()> {
    with_recording_admin_harness(|harness, fresh, audit, _hooks| async move {
        let admin = admin_token(&harness).await;
        fresh
            .get()
            .await?
            .set_user_waitlisted(BOB.email, true)
            .await?;
        let bob = fresh.get().await?.get_user_by_email(BOB.email).await?.id;
        let release = |expected_state: &'static str| {
            let router = harness.router();
            let admin = admin.clone();
            async move {
                let response = router
                    .oneshot(json_bearer_request(
                        Method::POST,
                        "/admin/v1/users/release",
                        &json!({ "id": bob, "expected_state":expected_state }),
                        &admin,
                    ))
                    .await
                    .expect("admin response");
                let (status, _headers, body) = read_response(response).await;
                (status, parse_json(&body))
            }
        };

        let (status, body) = release("unverified_waitlisted").await;
        assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
        assert_eq!(
            body["error"]["message"],
            json!("account is not verified yet")
        );
        assert!(fresh.get().await?.is_user_waitlisted(BOB.email).await?);

        fresh.get().await?.mark_email_verified(BOB.email).await?;
        let (status, body) = release("verified_waitlisted").await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert!(
            fresh
                .get()
                .await?
                .get_user_by_email(BOB.email)
                .await?
                .state
                .inactive_state()
                .is_none()
        );

        let events = audit.take_events();
        assert_recorded(&events, "user.release:user:failure");
        assert_recorded(&events, "user.release:user:success");
        Ok(())
    })
    .await
}

/// Proves the admin suspend route revokes sessions, dispatches the hook, and
/// audits, and the reinstate route restores the state; repeated calls
/// conflict.
#[tokio::test(flavor = "current_thread")]
async fn admin_suspend_and_reinstate() -> ankh_db::Result<()> {
    with_recording_admin_harness(|harness, fresh, audit, hooks| async move {
        let admin = admin_token(&harness).await;
        let cookie = login_cookie(&harness).await;
        let (alice_id, device_id) = {
            let mut db = fresh.get().await?;
            let alice = db.get_user_by_email(ALICE.email).await?;
            let created = db
                .create_device_session(alice.id, "Laptop", &DevicePlatform::Macos, SESSION_TTL)
                .await?;
            (alice.id, created.session.id)
        };
        let post = |uri: &'static str, body: Value| {
            let router = harness.router();
            let admin = admin.clone();
            async move {
                let response = router
                    .oneshot(json_bearer_request(Method::POST, uri, &body, &admin))
                    .await
                    .expect("admin response");
                let (status, _headers, body) = read_response(response).await;
                (status, parse_json(&body))
            }
        };

        let (status, body) = post("/admin/v1/users/suspend", json!({ "email": ALICE.email })).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(body["state"], json!("suspended"));
        assert_eq!(body["revoked_device_sessions"], json!(1));
        assert!(body["revoked_web_sessions"].as_u64() >= Some(1));
        assert_recorded(
            &hooks.take_calls(),
            format!("device_sessions_revoked:{alice_id}:{device_id}").as_str(),
        );

        let response = harness
            .router()
            .oneshot(empty_request(Method::GET, "/api/v1/orgs", Some(&cookie)))
            .await
            .expect("orgs response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let (status, _body) = post(
            "/admin/v1/users/suspend",
            json!({ "id": alice_id.to_string() }),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _body) = post(
            "/admin/v1/users/release",
            json!({ "id": alice_id,"expected_state":"suspended" }),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, body) = post(
            "/admin/v1/users/reinstate",
            json!({ "id": alice_id.to_string() }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(body["state"], json!("active"));
        let (status, _body) =
            post("/admin/v1/users/reinstate", json!({ "email": ALICE.email })).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _body) = post(
            "/admin/v1/users/suspend",
            json!({ "email": "ghost@example.com" }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // The suspension revoked the device session for good.
        let db = fresh.get().await?;
        assert!(db.get_device_session(device_id).await?.revoked_at.is_some());
        assert!(
            db.apply_account_event(UserRef::Id(alice_id), AccountEvent::Reinstate)
                .await
                .is_err()
        );

        let events = audit.take_events();
        assert_recorded(&events, "user.suspend:user:success");
        assert_recorded(&events, "user.suspend:user:failure");
        assert_recorded(&events, "user.reinstate:user:success");
        assert_recorded(&events, "user.reinstate:user:failure");
        Ok(())
    })
    .await
}

/// Send `DELETE /api/v1/device/session` with `token`, and return its status.
async fn device_sign_out(harness: &TestAppHarness, token: &str) -> StatusCode {
    let response = harness
        .router()
        .oneshot(empty_bearer_request(
            Method::DELETE,
            "/api/v1/device/session",
            token,
        ))
        .await
        .expect("device sign-out response");
    let (status, _headers, _body) = read_response(response).await;
    status
}

/// Proves a device signs itself out: the route revokes the session of its
/// bearer, returns 204, fires the revocation hook with that session, and
/// refuses the revoked token with 401. Another session of the user stays.
#[tokio::test(flavor = "current_thread")]
async fn a_device_signs_itself_out() -> ankh_db::Result<()> {
    with_recording_admin_harness(|harness, fresh, _audit, hooks| async move {
        let (status, first) = exchange_device_code(&harness).await;
        assert_eq!(status, StatusCode::OK, "body: {first}");
        let (status, second) = exchange_device_code(&harness).await;
        assert_eq!(status, StatusCode::OK, "body: {second}");
        let token = first["token"].as_str().expect("token");
        let session_id = first["session_id"].as_str().expect("session id");
        let _sign_ins = hooks.take_calls();

        assert_eq!(
            device_sign_out(&harness, token).await,
            StatusCode::NO_CONTENT
        );
        let user_id = fresh.get().await?.get_user_by_email(ALICE.email).await?.id;
        assert_eq!(
            hooks.take_calls(),
            vec![format!("device_sessions_revoked:{user_id}:{session_id}")]
        );
        assert_eq!(
            device_sign_out(&harness, token).await,
            StatusCode::UNAUTHORIZED
        );
        let sessions = fresh
            .get()
            .await?
            .list_device_sessions_for_user(user_id)
            .await?;
        assert_eq!(sessions.len(), 1);
        assert_eq!(
            sessions[0].id.to_string(),
            second["session_id"].as_str().expect("second session id")
        );
        Ok(())
    })
    .await
}

/// Proves the sign-out route refuses a request without a valid token.
#[tokio::test(flavor = "current_thread")]
async fn the_device_sign_out_needs_a_valid_token() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, _fresh| async move {
        assert_eq!(
            device_sign_out(&harness, "not-a-token").await,
            StatusCode::UNAUTHORIZED
        );
        let response = harness
            .router()
            .oneshot(empty_request(
                Method::DELETE,
                "/api/v1/device/session",
                None,
            ))
            .await
            .expect("device sign-out response");
        let (status, _headers, _body) = read_response(response).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        Ok(())
    })
    .await
}

/// Verification may direct the browser back to a confirmation page. It cannot
/// authorize a device or accept an invitation on the user's behalf.
async fn verify_for_action(
    harness: &TestAppHarness,
    fresh: &FreshDb,
    email: &str,
    id: &str,
    cookie: &str,
) -> ankh_db::Result<Value> {
    use ankh_db::TokenKind;

    let token = fresh
        .get()
        .await?
        .create_token(email, TokenKind::EmailVerification, SESSION_TTL)
        .await?;
    let response = harness
        .router()
        .oneshot(json_request(
            "/api/v1/auth/verify-email",
            &json!({"token":token,"request":id}),
            Some(cookie),
        ))
        .await
        .unwrap();
    let (status, headers, body) = read_response(response).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert!(!headers.contains_key(SET_COOKIE));
    assert!(fresh.get().await?.is_email_verified(email).await?);
    Ok(parse_json(&body))
}

/// Only the initiating browser with the verified account can resume.
#[tokio::test]
async fn verification_checks_browser_session_and_pending_device() -> ankh_db::Result<()> {
    use ankh_testdata::{ALICE_SESSION_TOKEN, BOB_SESSION_TOKEN};

    for case in [
        "valid",
        "foreign",
        "unbound",
        "expired",
        "consumed",
        "malformed",
    ] {
        with_seeded_harness(|harness, fresh| async move {
            let (mut id, binding) = begin(&harness, None).await;
            let mut cookie = format!("session={BOB_SESSION_TOKEN}; {binding}");
            match case {
                "foreign" => cookie = format!("session={ALICE_SESSION_TOKEN}; {binding}"),
                "unbound" => cookie = format!("session={BOB_SESSION_TOKEN}"),
                "malformed" => id = "//another.example/".into(),
                "expired" => {
                    fresh
                        .get()
                        .await?
                        .client()
                        .execute(
                            "UPDATE pending_actions SET expires_at=clock_timestamp()",
                            &[],
                        )
                        .await?;
                }
                "consumed" => {
                    fresh
                        .get()
                        .await?
                        .client()
                        .execute(
                            "UPDATE pending_actions SET consumed_at=clock_timestamp()",
                            &[],
                        )
                        .await?;
                }
                _ => {}
            }
            let result = verify_for_action(&harness, &fresh, BOB.email, &id, &cookie).await?;
            assert_eq!(result["matched_session"], case != "foreign", "{case}");
            if case == "valid" {
                assert_eq!(
                    result["next_step"],
                    format!("/authorize-device?request={id}")
                );
                assert!(view(&harness, &id, &cookie).await["confirmation"].is_string());
            } else {
                assert!(result["next_step"].is_null(), "{case}");
            }
            let grants: i64 = fresh
                .get()
                .await?
                .client()
                .query_one("SELECT count(*) FROM device_auth_grants", &[])
                .await?
                .get(0);
            assert_eq!(grants, 0);
            Ok(())
        })
        .await?;
    }
    Ok(())
}

/// Return only to a live invitation for the address that was just verified.
#[tokio::test]
async fn verification_checks_invitation_recipient() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let response = harness
            .router()
            .oneshot(json_request(
                "/api/v1/org-invites",
                &json!({"token":PENDING_ORG_INVITE.token}),
                None,
            ))
            .await
            .unwrap();
        let (status, headers, body) = read_response(response).await;
        assert_eq!(status, StatusCode::OK);
        let id = parse_json(&body)["request"].as_str().unwrap().to_owned();
        let binding = session_cookie(&headers);
        let invited = PENDING_ORG_INVITE.email;
        fresh
            .get()
            .await?
            .add_user("invitee", invited, "test invitee password")
            .await?;
        for email in [BOB.email, invited] {
            let session = fresh
                .get()
                .await?
                .create_session(email, SESSION_TTL)
                .await?;
            let cookie = format!("session={session}; {binding}");
            let result = verify_for_action(&harness, &fresh, email, &id, &cookie).await?;
            assert_eq!(result["matched_session"], true);
            if email == invited {
                assert_eq!(
                    result["next_step"],
                    format!("/accept-org-invite?request={id}")
                );
            } else {
                assert!(result["next_step"].is_null());
            }
        }
        fresh
            .get()
            .await?
            .get_org_invite(PENDING_ORG_INVITE.token)
            .await?;
        Ok(())
    })
    .await
}
