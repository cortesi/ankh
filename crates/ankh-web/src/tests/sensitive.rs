//! Exercise account controls through the browser router and a real database.

use std::{
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU32,
};

use ankh_testdata::{ALICE_SESSION_TOKEN, BOB_SESSION_TOKEN};
use ankh_types::SignupQuestion;

use super::*;
use crate::auth::RateLimiters;

/// Send the displayed identity separately from the browser cookie.
async fn send(
    harness: &TestAppHarness,
    mut request: Request<Body>,
    displayed: UserId,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    request.headers_mut().insert(
        "x-ankh-user",
        displayed.to_string().parse().expect("user id"),
    );
    read_response(
        harness
            .router()
            .oneshot(request)
            .await
            .expect("router response"),
    )
    .await
}

/// Return the live sessions visible to the browser.
async fn sessions(harness: &TestAppHarness, cookie: &str) -> Vec<Value> {
    let request = empty_request(Method::GET, "/api/v1/sessions", Some(cookie));
    let response = harness
        .router()
        .oneshot(request)
        .await
        .expect("session list");
    let (status, headers, body) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    let page = parse_json(&body);
    assert_eq!(page["next_cursor"], Value::Null);
    page["sessions"].as_array().expect("session array").clone()
}

/// Owners see public metadata only. A guessed ID cannot revoke another account.
#[tokio::test]
async fn browser_sessions_stay_with_their_owner() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let cookie = login_cookie(&harness).await;
        let db = fresh.get().await?;
        let alice = db.get_session(ALICE_SESSION_TOKEN).await?;
        let bob = db.get_session(BOB_SESSION_TOKEN).await?;
        drop(db);
        let config = AnkhWebConfig {
            signup_question: Some(SignupQuestion {
                key: "interests".into(),
                prompt: "What interests you?".into(),
                help: None,
                limit: 500,
                required: false,
            }),
            ..AnkhWebConfig::default()
        };
        let scoped = TestAppHarness::new(test_state_with_config(fresh.pool().clone(), config));
        for path in [
            "/api/v1/sessions",
            "/api/v1/device-sessions",
            "/api/v1/auth/signup-answer",
        ] {
            let stale_page = empty_request(Method::GET, path, Some(&cookie));
            let (status, _, body) = send(&scoped, stale_page, bob.user_id).await;
            assert_eq!(status, StatusCode::CONFLICT, "{path}");
            assert_eq!(parse_json(&body)["error"]["code"], "account_changed");
        }
        let listed = sessions(&harness, &cookie).await;
        assert_eq!(listed.len(), 2);
        assert_eq!(
            listed.iter().filter(|row| row["current"] == true).count(),
            1
        );
        for row in &listed {
            assert_eq!(row.as_object().expect("session").len(), 5);
            for key in ["id", "created_at", "last_used_at", "expires_at"] {
                assert!(row[key].is_string());
            }
            assert_ne!(row["id"], ALICE_SESSION_TOKEN);
            assert_ne!(row["id"], json!(bob.id));
            assert_eq!(row["current"], row["id"] != json!(alice.id));
        }

        let revoke = |id| {
            empty_request(
                Method::DELETE,
                &format!("/api/v1/sessions/{id}"),
                Some(&cookie),
            )
        };
        let missing_id = harness
            .router()
            .oneshot(revoke(alice.id))
            .await
            .expect("missing identity");
        assert_eq!(missing_id.status(), StatusCode::CONFLICT);
        let (status, _, body) = send(&harness, revoke(alice.id), bob.user_id).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(parse_json(&body)["error"]["code"], "account_changed");
        let (status, _, _) = send(&harness, revoke(bob.id), alice.user_id).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        fresh.get().await?.get_session(BOB_SESSION_TOKEN).await?;

        let (status, headers, _) = send(&harness, revoke(alice.id), alice.user_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(!headers.contains_key(SET_COOKIE));
        let remaining = sessions(&harness, &cookie).await;
        assert_eq!(remaining.len(), 1);
        let current =
            serde_json::from_value(remaining[0]["id"].clone()).expect("public session id");
        let (status, headers, _) = send(&harness, revoke(current), alice.user_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(session_cookie(&headers).ends_with('='));
        Ok(())
    })
    .await
}

/// A legacy cookie must get fresh proof. Each password operation replaces the
/// cookie.
#[tokio::test]
async fn password_proof_rotates_the_cookie_and_unlocks_global_revocation() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let old = format!("session={ALICE_SESSION_TOKEN}");
        let id = fresh
            .get()
            .await?
            .get_session(ALICE_SESSION_TOKEN)
            .await?
            .user_id;
        let other = login_cookie(&harness).await;
        let everywhere =
            |cookie: &str| json_request("/api/v1/auth/logout-everywhere", &json!({}), Some(cookie));
        let (status, headers, body) = send(&harness, everywhere(&old), id).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parse_json(&body)["error"]["code"], "reauth_required");
        assert!(!headers.contains_key(SET_COOKIE));

        let proof = json_request(
            "/api/v1/auth/reauthenticate",
            &json!({"password": ALICE.password}),
            Some(&old),
        );
        let (status, headers, _) = send(&harness, proof, id).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let fresh_cookie = session_cookie(&headers);
        assert_ne!(fresh_cookie, old);
        assert_eq!(
            send(&harness, everywhere(&old), id).await.0,
            StatusCode::UNAUTHORIZED
        );

        let change = json_request(
            "/api/v1/auth/change-password",
            &json!({"new_password": "fennel compass silver 386"}),
            Some(&fresh_cookie),
        );
        let (status, headers, _) = send(&harness, change, id).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let replacement = session_cookie(&headers);
        assert_ne!(replacement, fresh_cookie);
        for invalid in [other, fresh_cookie] {
            assert_eq!(
                send(&harness, everywhere(&invalid), id).await.0,
                StatusCode::UNAUTHORIZED
            );
        }
        let (status, headers, _) = send(&harness, everywhere(&replacement), id).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(session_cookie(&headers).ends_with('='));
        assert_eq!(
            send(&harness, everywhere(&replacement), id).await.0,
            StatusCode::UNAUTHORIZED
        );
        Ok(())
    })
    .await
}

/// Neither a request nor an invalid confirmation changes the contact address.
#[tokio::test]
async fn email_change_waits_for_confirmation_and_preserves_the_cookie() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let cookie = login_cookie(&harness).await;
        let id = fresh.get().await?.get_user_by_email(ALICE.email).await?.id;
        let change = json_request(
            "/api/v1/auth/change-email",
            &json!({"email": "another@example.com"}),
            Some(&cookie),
        );
        let (status, headers, _) = send(&harness, change, id).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(!headers.contains_key(SET_COOKIE));
        let confirm = json_request(
            "/api/v1/auth/confirm-email-change",
            &json!({"token": "invalid"}),
            None,
        );
        let response = harness
            .router()
            .oneshot(confirm)
            .await
            .expect("confirmation");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!response.headers().contains_key(SET_COOKIE));
        assert_eq!(
            fresh.get().await?.get_user_by_email(ALICE.email).await?.id,
            id
        );
        assert!(!sessions(&harness, &cookie).await.is_empty());
        Ok(())
    })
    .await
}

/// Disabling closure blocks both operations. With a policy, ownership still
/// blocks deletion.
#[tokio::test]
async fn closure_requires_retention_terms_and_resolved_ownership() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let cookie = login_cookie(&harness).await;
        let id = fresh.get().await?.get_user_by_email(ALICE.email).await?.id;
        let closure = |method| empty_request(method, "/api/v1/account/closure", Some(&cookie));
        for method in [Method::GET, Method::DELETE] {
            assert_eq!(
                send(&harness, closure(method), id).await.0,
                StatusCode::NOT_FOUND
            );
        }

        let terms = "Keep invoices for seven years.";
        let config = AnkhWebConfig {
            closure_retention: Some(terms.to_owned()),
            ..harness.state().config().clone()
        };
        let enabled = TestAppHarness::new(test_state_with_config(fresh.pool().clone(), config));
        let (status, _, body) = send(&enabled, closure(Method::GET), id).await;
        assert_eq!(status, StatusCode::OK);
        let preview = parse_json(&body);
        assert_eq!(preview["retention"], terms);
        assert_eq!(preview["owned_organizations"], json!([DEFAULT_ORG.name]));
        let (status, headers, _) = send(&enabled, closure(Method::DELETE), id).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(!headers.contains_key(SET_COOKIE));
        assert_eq!(
            fresh.get().await?.get_user_by_email(ALICE.email).await?.id,
            id
        );
        Ok(())
    })
    .await
}

/// An unverified member can close their own account after a fresh sign-in.
#[tokio::test]
async fn closure_clears_the_cookie_and_removes_only_the_signed_in_account() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let config = AnkhWebConfig {
            closure_retention: Some("Keep invoices for seven years.".to_owned()),
            ..AnkhWebConfig::default()
        };
        let harness = TestAppHarness::new(test_state_with_config(fresh.pool().clone(), config));
        let bob = fresh.get().await?.get_session(BOB_SESSION_TOKEN).await?;
        let close =
            |cookie: &str| empty_request(Method::DELETE, "/api/v1/account/closure", Some(cookie));
        let old = format!("session={BOB_SESSION_TOKEN}");
        let (status, _, body) = send(&harness, close(&old), bob.user_id).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parse_json(&body)["error"]["code"], "reauth_required");

        let login = json_request(
            "/api/v1/auth/login",
            &json!({"email": BOB.email, "password": BOB.password}),
            None,
        );
        let response = harness.router().oneshot(login).await.expect("sign in");
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = session_cookie(response.headers());
        let (status, headers, _) = send(&harness, close(&cookie), bob.user_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(session_cookie(&headers).ends_with('='));
        let db = fresh.get().await?;
        assert!(matches!(
            db.get_user_by_email(BOB.email).await,
            Err(ankh_db::Error::UserMissing(_))
        ));
        db.get_session(ALICE_SESSION_TOKEN).await?;
        Ok(())
    })
    .await
}

/// Older workers cannot process recovery notices during mixed service.
#[tokio::test]
async fn recovery_setup_waits_for_provider_activation() -> ankh_db::Result<()> {
    with_seeded_harness(|base, fresh| async move {
        let fixture = ankh_core::provider_adapter::fixtures::Fixture::start().await;
        let harness = TestAppHarness::new(
            base.state()
                .clone()
                .with_provider_fixture(&fixture, "github"),
        );
        let browser = login_cookie(&harness).await;
        let user = fresh.get().await?.get_user_by_email(ALICE.email).await?.id;
        let prepare = || {
            json_request(
                "/api/v1/me/recovery-codes/prepare",
                &json!({}),
                Some(&browser),
            )
        };
        assert_eq!(
            send(&harness, prepare(), user).await.0,
            StatusCode::FORBIDDEN
        );
        fresh
            .pool()
            .get()
            .await?
            .client()
            .execute(
                "UPDATE provider_controls SET sign_in=true WHERE provider='github'",
                &[],
            )
            .await?;
        assert_eq!(send(&harness, prepare(), user).await.0, StatusCode::OK);
        Ok(())
    })
    .await
}

/// Prove the complete recovery boundary, including the restricted ticket
/// cookie and the old browser's loss of access.
#[tokio::test]
async fn browser_recovery_requires_acknowledgment_and_a_matching_ticket() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let browser = login_cookie(&harness).await;
        let user = fresh.get().await?.get_user_by_email(ALICE.email).await?.id;
        let prepare = json_request(
            "/api/v1/me/recovery-codes/prepare",
            &json!({}),
            Some(&browser),
        );
        let (status, headers, body) = send(&harness, prepare, user).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[CACHE_CONTROL], "no-store");
        let prepared = parse_json(&body);
        let code = &prepared["codes"][0];
        assert!(code.is_string());
        let confirm = |acknowledged| {
            json_request(
                "/api/v1/me/recovery-codes/confirm",
                &json!({"set_id": prepared["set_id"], "acknowledged":acknowledged}),
                Some(&browser),
            )
        };
        assert_eq!(
            send(&harness, confirm(false), user).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(&harness, confirm(true), user).await.0,
            StatusCode::NO_CONTENT
        );
        let start = json_request(
            "/api/v1/auth/recovery/start",
            &json!({"identifier":ALICE.email,"code":code}),
            None,
        );
        let (status, headers, body) = send(&harness, start, user).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let ticket = session_cookie(&headers);
        let started = parse_json(&body);
        let id = &started["recovery_id"];
        assert!(ticket.starts_with(&format!("session_recovery_{}=", id.as_str().unwrap())));
        assert!(started.get("ticket").is_none());
        assert!(started["codes"][0].is_string());
        assert_ne!(&started["codes"][0], code);
        let raw_cookie = headers[SET_COOKIE].to_str().unwrap();
        assert!(raw_cookie.contains("HttpOnly") && raw_cookie.contains("Max-Age=600"));
        let methods =
            |cookie: &str| empty_request(Method::GET, "/api/v1/me/sign-in-methods", Some(cookie));
        assert_eq!(
            send(&harness, methods(&ticket), user).await.0,
            StatusCode::UNAUTHORIZED
        );
        let complete = |cookie: &str, acknowledged| {
            json_request(
                "/api/v1/auth/recovery/complete",
                &json!({
                    "recovery_id": id,
                    "password": "fennel compass silver 386",
                    "disconnect": [],
                    "acknowledged": acknowledged
                }),
                Some(cookie),
            )
        };
        assert_eq!(
            send(&harness, complete(&browser, true), user).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(&harness, complete(&ticket, false), user).await.0,
            StatusCode::BAD_REQUEST
        );
        let (status, headers, _) = send(&harness, complete(&ticket, true), user).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(headers.get_all(SET_COOKIE).iter().count(), 2);
        let restored = session_cookie(&headers);
        assert_eq!(
            send(&harness, complete(&ticket, true), user).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(&harness, methods(&browser), user).await.0,
            StatusCode::UNAUTHORIZED
        );
        let (status, _, body) = send(&harness, methods(&restored), user).await;
        assert_eq!(status, StatusCode::OK);
        let methods = parse_json(&body);
        assert_eq!(methods["password"], true);
        assert_eq!(methods["password_removal"], false);
        assert_eq!(
            methods["recovery_codes"],
            json!(started["codes"].as_array().unwrap().len())
        );
        Ok(())
    })
    .await
}

/// Unknown addresses and bad codes give the same public response.
#[tokio::test]
async fn recovery_failures_do_not_identify_registered_contacts() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, _| async move {
        let mut prior = None;
        for identifier in [ALICE.email, "nobody-in-fixtures@example.org"] {
            let request = json_request(
                "/api/v1/auth/recovery/start",
                &json!({"identifier":identifier,"code":"invalid"}),
                None,
            );
            let response = harness.router().oneshot(request).await.unwrap();
            let (status, headers, body) = read_response(response).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(!headers.contains_key(SET_COOKIE));
            let error = parse_json(&body)["error"].clone();
            if let Some(previous) = prior {
                assert_eq!(error, previous);
            }
            prior = Some(error);
        }
        Ok(())
    })
    .await
}

/// Even a fresh password proof cannot silently override a malformed request.
#[tokio::test]
async fn revoke_rejects_ambiguous_proofs() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let browser = login_cookie(&harness).await;
        let user = fresh.get().await?.get_user_by_email(ALICE.email).await?.id;
        for name in ["x-ankh-recovery-code", "x-ankh-provider-proof"] {
            let mut req =
                json_request("/api/v1/auth/logout-everywhere", &json!({}), Some(&browser));
            req.headers_mut()
                .append("x-ankh-recovery-code", "code".parse().unwrap());
            req.headers_mut().append(name, "another".parse().unwrap());
            let (status, headers, _) = send(&harness, req, user).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(!headers.contains_key(SET_COOKIE));
        }
        assert!(!sessions(&harness, &browser).await.is_empty());
        Ok(())
    })
    .await
}

/// Recovery quotas apply across identifiers and across source addresses
/// without using up the ordinary login budget.
#[test]
fn recovery_rate_limits_are_independent() {
    let one = NonZeroU32::new(1).unwrap();
    let limits = RateLimiters::new(&RateLimitConfig {
        user_login_per_minute: one,
        device_auth_exchange_per_minute: one,
        ..RateLimitConfig::default()
    });
    let addr = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(limits.check_recovery(ALICE.email, addr).is_ok());
    assert!(limits.check_recovery("other@example.org", addr).is_err());
    assert!(limits.check_recovery(ALICE.email, None).is_err());
    assert!(limits.check_login(ALICE.email).is_ok());
}
