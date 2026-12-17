//! Router tests for accounts without a password: the admin creates them and
//! issues their device sessions, and a password never signs them in.

use ankh_constants::DEVICE_SESSION_TTL;
use chrono::{DateTime, Utc};

use super::*;
use crate::AdminAuditResult;

/// Email address of the account without a password.
const TESTER_EMAIL: &str = "tester@example.com";
/// Username of the account without a password.
const TESTER_USERNAME: &str = "tester";

/// Send an admin JSON POST, and return its status and JSON body.
async fn admin_post(
    harness: &TestAppHarness,
    uri: &str,
    body: &Value,
    token: &str,
) -> (StatusCode, Value) {
    let response = harness
        .router()
        .oneshot(json_bearer_request(Method::POST, uri, body, token))
        .await
        .expect("admin response");
    let (status, _headers, body) = read_response(response).await;
    (status, parse_json(&body))
}

/// Create the account without a password through the admin route.
async fn create_tester(harness: &TestAppHarness, token: &str) -> (StatusCode, Value) {
    admin_post(
        harness,
        "/admin/v1/users",
        &json!({ "email": TESTER_EMAIL, "username": TESTER_USERNAME }),
        token,
    )
    .await
}

/// Issue a device session to `user_id` through the admin route.
async fn issue_session(
    harness: &TestAppHarness,
    token: &str,
    user_id: &str,
) -> (StatusCode, Value) {
    admin_post(
        harness,
        "/admin/v1/device-sessions",
        &json!({ "user_id": user_id, "device_name": "Test Rig", "platform": "macos" }),
        token,
    )
    .await
}

/// Proves the admin creates an active, verified account without a password
/// while the waitlist is on, a password login for it is a 401, and a second
/// create conflicts.
#[tokio::test(flavor = "current_thread")]
async fn admin_creates_an_active_account_without_a_password() -> ankh_db::Result<()> {
    with_recording_admin_harness(|harness, fresh, audit, _hooks| async move {
        let token = admin_token(&harness).await;
        fresh.get().await?.set_waitlist_enabled(true).await?;

        let (status, body) = admin_post(
            &harness,
            "/admin/v1/users",
            &json!({ "email": format!("  {}  ", TESTER_EMAIL.to_uppercase()), "username": TESTER_USERNAME }),
            &token,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "body: {body}");
        assert_eq!(body["email"], json!(TESTER_EMAIL));
        assert_eq!(body["username"], json!(TESTER_USERNAME));
        assert_eq!(body["state"], json!("active"));
        assert!(body["verified_at"].is_string(), "body: {body}");

        let tester = {
            let db = fresh.get().await?;
            let tester = db.get_user_by_email(TESTER_EMAIL).await?;
            assert!(db.password_locked(tester.id).await?);
            assert!(tester.state.inactive_state().is_none());
            tester
        };
        assert_eq!(body["id"], json!(tester.id.to_string()));
        assert_eq!(body["namespace_id"], json!(tester.namespace_id.to_string()));

        let response = harness
            .router()
            .oneshot(empty_bearer_request(
                Method::GET,
                format!("/admin/v1/users/{}", tester.id).as_str(),
                &token,
            ))
            .await
            .expect("get user response");
        let (status, _headers, detail) = read_response(response).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            parse_json(&detail)["namespace_id"],
            json!(tester.namespace_id.to_string())
        );

        for password in ["", "!", ALICE.password] {
            let response = harness
                .router()
                .oneshot(json_request(
                    "/api/v1/auth/login",
                    &json!({ "email": TESTER_EMAIL, "password": password }),
                    None,
                ))
                .await
                .expect("login response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{password:?}");
        }

        let (status, body) = create_tester(&harness, &token).await;
        assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
        let (status, body) = admin_post(
            &harness,
            "/admin/v1/users",
            &json!({ "email": "other@example.com", "username": TESTER_USERNAME }),
            &token,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
        let (status, body) = admin_post(
            &harness,
            "/admin/v1/users",
            &json!({ "email": "not-an-email", "username": "someone" }),
            &token,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");

        let records = audit.take_records();
        let creates = records
            .iter()
            .filter(|event| event.action == "user.create")
            .map(|event| (event.target_id.as_str(), event.result))
            .collect::<Vec<_>>();
        assert_eq!(
            creates,
            vec![
                (tester.id.to_string().as_str(), AdminAuditResult::Success),
                ("unassigned", AdminAuditResult::Failure),
                ("unassigned", AdminAuditResult::Failure),
                ("unassigned", AdminAuditResult::Failure),
            ]
        );
        Ok(())
    })
    .await
}

/// Proves the admin issues a valid device session to an account without a
/// password, and refuses a password account, an inactive account, and an
/// unknown user.
#[tokio::test(flavor = "current_thread")]
async fn admin_issues_device_sessions_only_without_a_password() -> ankh_db::Result<()> {
    with_recording_admin_harness(|harness, fresh, audit, _hooks| async move {
        let token = admin_token(&harness).await;
        let (status, body) = create_tester(&harness, &token).await;
        assert_eq!(status, StatusCode::CREATED, "body: {body}");
        let tester_id = body["id"].as_str().expect("user id").to_owned();

        let before = Utc::now();
        let (status, body) = issue_session(&harness, &token, &tester_id).await;
        assert_eq!(status, StatusCode::CREATED, "body: {body}");
        let bearer = body["token"].as_str().expect("device token");
        let expires_at: DateTime<Utc> =
            serde_json::from_value(body["expires_at"].clone()).expect("expiry time");
        let ttl = chrono::Duration::from_std(DEVICE_SESSION_TTL).expect("ttl fits chrono");
        assert!(expires_at >= before + ttl);
        let session = fresh.get().await?.validate_device_session(bearer).await?;
        assert_eq!(session.user_id.to_string(), tester_id);
        assert_eq!(body["id"], json!(session.id.to_string()));
        assert_eq!(session.device_name, "Test Rig");
        assert_eq!(session.platform, DevicePlatform::Macos);

        let alice_id = fresh
            .get()
            .await?
            .get_user_by_email(ALICE.email)
            .await?
            .id
            .to_string();
        let (status, body) = issue_session(&harness, &token, &alice_id).await;
        assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("operator test account")),
            "body: {body}"
        );
        assert!(
            fresh
                .get()
                .await?
                .list_device_sessions_for_user(alice_id.parse::<UserId>().expect("user id"))
                .await?
                .is_empty()
        );

        let (status, body) = issue_session(&harness, &token, &Uuid::nil().to_string()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "body: {body}");

        fresh
            .get()
            .await?
            .suspend_user(UserRef::Email(TESTER_EMAIL), Utc::now())
            .await
            .expect("suspend tester");
        let (status, body) = issue_session(&harness, &token, &tester_id).await;
        assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
        assert_eq!(body["error"]["message"], json!("account is suspended"));

        let events = audit.take_events();
        assert_recorded(&events, "device_session.create:user:success");
        assert_recorded(&events, "device_session.create:user:failure");
        Ok(())
    })
    .await
}

/// Proves both routes refuse a request without a valid sysadmin token.
#[tokio::test(flavor = "current_thread")]
async fn create_routes_require_a_sysadmin() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let alice_id = fresh
            .get()
            .await?
            .get_user_by_email(ALICE.email)
            .await?
            .id
            .to_string();
        let requests = [
            (
                "/admin/v1/users",
                json!({ "email": TESTER_EMAIL, "username": TESTER_USERNAME }),
            ),
            (
                "/admin/v1/device-sessions",
                json!({ "user_id": alice_id, "device_name": "Rig", "platform": "macos" }),
            ),
        ];
        for (uri, body) in requests {
            let response = harness
                .router()
                .oneshot(json_request(uri, &body, None))
                .await
                .expect("anonymous response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
            let (status, _body) = admin_post(&harness, uri, &body, "not-a-token").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
        }
        assert!(
            fresh
                .get()
                .await?
                .get_user_by_email(TESTER_EMAIL)
                .await
                .is_err()
        );
        Ok(())
    })
    .await
}
