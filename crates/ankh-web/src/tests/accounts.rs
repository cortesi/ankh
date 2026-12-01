//! Router tests for account states: the device password login, the account
//! rules of the device routes, and suspension.

use std::{str, time::Duration};

use ankh_constants::{DEVICE_SESSION_LIMIT, DEVICE_SESSION_TTL, USER_LOGIN_RATE_PER_MINUTE};
use ankh_db::{AccountEvent, UserRef};
use axum::{Router, routing::get};
use chrono::Utc;

use super::*;
use crate::{DeviceBearerSession, errors};

/// Post a device login request and return its status and JSON body.
async fn device_login(
    harness: &TestAppHarness,
    email: &str,
    password: &str,
) -> (StatusCode, Value) {
    let response = harness
        .router()
        .oneshot(json_request(
            "/api/v1/device/login",
            &json!({
                "email": email,
                "password": password,
                "device_name": "Privacy Box",
                "platform": "macos"
            }),
            None,
        ))
        .await
        .expect("device login response");
    let (status, _headers, body) = read_response(response).await;
    (status, parse_json(&body))
}

/// Suspend a user directly in the database.
async fn suspend(fresh: &FreshDb, email: &str) -> ankh_db::Result<()> {
    let mut db = fresh.get().await?;
    db.suspend_user(UserRef::Email(email), Utc::now())
        .await
        .expect("suspend user");
    Ok(())
}

/// Return the PKCE authorize URI used by these tests.
fn authorize_uri() -> String {
    format!(
        "/api/v1/device/authorize?code_challenge={TEST_DEVICE_CHALLENGE}&\
         state=state-123&redirect_port=41012&device_name=Desktop&platform=macos"
    )
}

/// Authorize a device in the browser as Alice, exchange the code, and return
/// the status and JSON body of the exchange.
async fn exchange_device_code(harness: &TestAppHarness) -> (StatusCode, Value) {
    let cookie = login_cookie(harness).await;
    let response = harness
        .router()
        .oneshot(empty_request(Method::GET, &authorize_uri(), Some(&cookie)))
        .await
        .expect("authorize response");
    let (status, headers, _body) = read_response(response).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = headers
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("redirect location");
    let code = query_value(location, "code");
    let response = harness
        .router()
        .oneshot(json_request(
            "/api/v1/device/token",
            &json!({ "code": code, "code_verifier": TEST_DEVICE_VERIFIER }),
            None,
        ))
        .await
        .expect("token response");
    let (status, _headers, body) = read_response(response).await;
    (status, parse_json(&body))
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

/// Proves the default config refuses a device sign-in at the session limit,
/// on the password login and on the code exchange.
#[tokio::test(flavor = "current_thread")]
async fn device_sign_ins_stop_at_the_default_session_limit() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        fill_device_sessions(&fresh, DEVICE_SESSION_LIMIT).await?;

        let (status, body) = device_login(&harness, ALICE.email, ALICE.password).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
        let (status, body) = exchange_device_code(&harness).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
        Ok(())
    })
    .await
}

/// Proves minting a browser device session returns 400 (not 500) when the user
/// is already at the configured device session limit.
#[tokio::test(flavor = "current_thread")]
async fn browser_device_session_returns_bad_request_at_session_limit() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        fill_device_sessions(&fresh, DEVICE_SESSION_LIMIT).await?;
        let cookie = login_cookie(&harness).await;
        let response = harness
            .router()
            .oneshot(empty_request(
                Method::POST,
                "/api/v1/device-sessions",
                Some(&cookie),
            ))
            .await
            .expect("browser device session response");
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
/// default limit, on the password login and on the code exchange.
#[tokio::test(flavor = "current_thread")]
async fn device_sign_ins_have_no_limit_when_configured_off() -> ankh_db::Result<()> {
    with_session_limit_harness(None, |harness, fresh| async move {
        fill_device_sessions(&fresh, DEVICE_SESSION_LIMIT).await?;

        let (status, body) = device_login(&harness, ALICE.email, ALICE.password).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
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
            usize::try_from(DEVICE_SESSION_LIMIT).expect("fits") + 2
        );
        Ok(())
    })
    .await
}

/// Proves an active account gets a normal, listable device session.
#[tokio::test(flavor = "current_thread")]
async fn device_login_returns_a_device_session() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let (status, body) = device_login(&harness, "Alice@Example.com", ALICE.password).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(body["account"]["email"], json!(ALICE.email));
        let token = body["token"].as_str().expect("token");
        let session_id = body["session_id"].as_str().expect("session id");

        let db = fresh.get().await?;
        let session = db.validate_device_session(token).await?;
        assert_eq!(session.id.to_string(), session_id);
        assert_eq!(session.device_name, "Privacy Box");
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

/// Proves each inactive state gets 403 with its state, after the password
/// check.
#[tokio::test(flavor = "current_thread")]
async fn device_login_refuses_inactive_accounts_by_state() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let (status, body) = device_login(&harness, BOB.email, BOB.password).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["state"], json!("unverified"));
        assert!(body["message"].as_str().is_some_and(|m| !m.is_empty()));

        // A wrong password does not reveal the state.
        let (status, _body) = device_login(&harness, BOB.email, "wrong-password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        fresh
            .get()
            .await?
            .set_user_waitlisted(BOB.email, true)
            .await?;
        let (status, body) = device_login(&harness, BOB.email, BOB.password).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["state"], json!("waitlisted"));

        suspend(&fresh, ALICE.email).await?;
        let (status, body) = device_login(&harness, ALICE.email, ALICE.password).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["state"], json!("suspended"));
        Ok(())
    })
    .await
}

/// Proves an unknown email and a wrong password get the same 401.
#[tokio::test(flavor = "current_thread")]
async fn device_login_hides_which_credential_is_wrong() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, _fresh| async move {
        let unknown = device_login(&harness, "ghost@example.com", ALICE.password).await;
        let wrong = device_login(&harness, ALICE.email, "wrong-password").await;
        assert_eq!(unknown.0, StatusCode::UNAUTHORIZED);
        assert_eq!(unknown, wrong);
        Ok(())
    })
    .await
}

/// Proves the device login shares the per-email login rate limit.
#[tokio::test(flavor = "current_thread")]
async fn device_login_is_rate_limited() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, _fresh| async move {
        for _ in 0..USER_LOGIN_RATE_PER_MINUTE {
            let (status, _body) = device_login(&harness, "ghost@example.com", "nope").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, _body) = device_login(&harness, "ghost@example.com", "nope").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        Ok(())
    })
    .await
}

/// Proves the browser authorize route refuses an unverified account with the
/// refusal body.
#[tokio::test(flavor = "current_thread")]
async fn device_authorize_refuses_unverified_account() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, _fresh| async move {
        let response = harness
            .router()
            .oneshot(json_request(
                "/api/v1/auth/login",
                &json!({ "email": BOB.email, "password": BOB.password }),
                None,
            ))
            .await
            .expect("login response");
        let (status, headers, _body) = read_response(response).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "an unverified user signs in to the web"
        );
        let cookie = session_cookie(&headers);

        let response = harness
            .router()
            .oneshot(empty_request(Method::GET, &authorize_uri(), Some(&cookie)))
            .await
            .expect("authorize response");
        let (status, _headers, body) = read_response(response).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parse_json(&body)["state"], json!("unverified"));
        Ok(())
    })
    .await
}

/// Proves the token exchange refuses an account suspended after the browser
/// authorized the device.
#[tokio::test(flavor = "current_thread")]
async fn device_token_refuses_account_suspended_after_authorize() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let cookie = login_cookie(&harness).await;
        let response = harness
            .router()
            .oneshot(empty_request(Method::GET, &authorize_uri(), Some(&cookie)))
            .await
            .expect("authorize response");
        let (status, headers, _body) = read_response(response).await;
        assert_eq!(status, StatusCode::FOUND);
        let location = headers
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .expect("redirect location");
        let code = query_value(location, "code");

        suspend(&fresh, ALICE.email).await?;
        let response = harness
            .router()
            .oneshot(json_request(
                "/api/v1/device/token",
                &json!({ "code": code, "code_verifier": TEST_DEVICE_VERIFIER }),
                None,
            ))
            .await
            .expect("token response");
        let (status, _headers, body) = read_response(response).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parse_json(&body)["state"], json!("suspended"));
        Ok(())
    })
    .await
}

/// Proves web login and `RequireActiveUser` refuse a suspended account, even
/// with a session made after the suspension.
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

        let token = fresh
            .get()
            .await?
            .create_session(ALICE.email, SESSION_TTL)
            .await?;
        let cookie = format!("session={token}");
        let response = harness
            .router()
            .oneshot(empty_request(Method::GET, "/api/v1/orgs", Some(&cookie)))
            .await
            .expect("orgs response");
        let (status, _headers, body) = read_response(response).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            parse_json(&body)["error"]["message"],
            json!(errors::SUSPENDED)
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
        let created = fresh
            .get()
            .await?
            .create_device_session(alice.id, "Laptop", &DevicePlatform::Macos, SESSION_TTL)
            .await?;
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
        let release = || {
            let router = harness.router();
            let admin = admin.clone();
            async move {
                let response = router
                    .oneshot(json_bearer_request(
                        Method::POST,
                        "/admin/v1/users/release",
                        &json!({ "email": BOB.email }),
                        &admin,
                    ))
                    .await
                    .expect("admin response");
                let (status, _headers, body) = read_response(response).await;
                (status, parse_json(&body))
            }
        };

        let (status, body) = release().await;
        assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
        assert_eq!(
            body["error"]["message"],
            json!("account is not verified yet")
        );
        assert!(fresh.get().await?.is_user_waitlisted(BOB.email).await?);

        fresh.get().await?.mark_email_verified(BOB.email).await?;
        let (status, body) = release().await;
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
        let (status, _body) =
            post("/admin/v1/users/release", json!({ "email": ALICE.email })).await;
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
        let (status, first) = device_login(&harness, ALICE.email, ALICE.password).await;
        assert_eq!(status, StatusCode::OK, "body: {first}");
        let (status, second) = device_login(&harness, ALICE.email, ALICE.password).await;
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
