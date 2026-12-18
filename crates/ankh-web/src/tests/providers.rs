//! Exercise both loopback identity providers through the mounted HTTP router.

use ankh_core::provider_adapter::fixtures::Fixture;
use axum::http::header::{HOST, REFERRER_POLICY};
use reqwest::{Client, redirect::Policy};

use super::*;

const HOST_NAME: &str = "127.0.0.1:52700";

async fn post(
    app: &TestAppHarness,
    path: &str,
    data: Value,
    cookie: Option<&str>,
) -> (HeaderMap, Value) {
    let request = json_request(&format!("/api/v1/auth/providers/{path}"), &data, cookie);
    let (status, headers, body) = read_response(app.router().oneshot(request).await.unwrap()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{path}: {}",
        String::from_utf8_lossy(&body)
    );
    (headers, parse_json(&body))
}

async fn redirect(app: &TestAppHarness, provider: &str, intent: &str) -> (String, String) {
    let (headers, body) = post(
        app,
        &format!("{provider}/start"),
        json!({"intent":intent,"destination":"/"}),
        None,
    )
    .await;
    assert!(
        headers[SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("HttpOnly; SameSite=Lax")
    );
    let binding = session_cookie(&headers);
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .build()
        .unwrap();
    let response = client
        .get(body["authorize_url"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let url = Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap();
    assert_eq!(
        url.path(),
        format!("/api/v1/auth/providers/{provider}/callback")
    );
    (binding, format!("{}?{}", url.path(), url.query().unwrap()))
}

async fn callback(
    app: &TestAppHarness,
    host: &str,
    path: &str,
    cookie: Option<&str>,
) -> (StatusCode, HeaderMap) {
    let mut request = empty_request(Method::GET, path, cookie);
    request.headers_mut().insert(HOST, host.parse().unwrap());
    let (status, headers, _) = read_response(app.router().oneshot(request).await.unwrap()).await;
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(headers[REFERRER_POLICY], "no-referrer");
    if let Some(value) = headers.get(LOCATION) {
        let location = value.to_str().unwrap();
        assert!(!location.contains("code=") && !location.contains("state="));
    }
    (status, headers)
}

async fn exercise(provider: &str) -> ankh_db::Result<()> {
    with_mail_harness(|base, fresh, mailer| browser_flow(provider, base, fresh, mailer)).await
}

async fn browser_flow(
    provider: &str,
    base: TestAppHarness,
    fresh: FreshDb,
    mailer: RecordingMailer,
) -> ankh_db::Result<()> {
    let fixture = Fixture::start().await;
    let state = base
        .state()
        .clone()
        .with_provider_fixture(&fixture, provider);
    let app = TestAppHarness::new(state);
    let db = fresh.pool().get().await?;
    db.client()
        .execute(
            "UPDATE provider_controls SET sign_in=true,link=true,signup=true WHERE provider=$1",
            &[&provider],
        )
        .await?;
    drop(db);
    let signup_cookie = register(&app, provider, mailer).await?;
    fixture.set_user("12345", Some("changed@example.com"), "renamed");
    returning_login(&app, provider, signup_cookie).await;
    Ok(())
}

async fn register(
    app: &TestAppHarness,
    provider: &str,
    mailer: RecordingMailer,
) -> ankh_db::Result<String> {
    let (key, url) = redirect(app, provider, "signup").await;
    let cookie = Some(key.as_str());
    assert_eq!(
        callback(app, "www.example.com", &url, cookie).await.0,
        StatusCode::BAD_REQUEST
    );
    for (path, binding) in [(&format!("{url}&code=second"), cookie), (&url, None)] {
        assert_eq!(
            callback(app, HOST_NAME, path, binding).await.1[LOCATION],
            "/login?provider_error=failed"
        );
    }
    let (status, headers) = callback(app, HOST_NAME, &url, cookie).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(!headers.contains_key(SET_COOKIE));
    let location = headers[LOCATION].to_str().unwrap();
    let id = location
        .strip_prefix("/login?provider_flow=")
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    assert_eq!(
        callback(app, HOST_NAME, &url, cookie).await.1[LOCATION],
        "/login?provider_error=failed"
    );
    let (_, details) = post(app, "pending", json!({"id":id}), cookie).await;
    assert_eq!(details["intent"], "signup");
    verify_contact(app, provider, id, cookie, mailer).await?;
    let input = json!({
        "id":id, "provider":provider, "intent":"signup",
        "username":"newperson", "acknowledged":true
    });
    let (headers, _) = post(app, "complete", input, cookie).await;
    Ok(session_cookie(&headers))
}

async fn verify_contact(
    app: &TestAppHarness,
    provider: &str,
    id: &str,
    cookie: Option<&str>,
    mailer: RecordingMailer,
) -> ankh_db::Result<()> {
    let (headers, _) = post(
        app,
        "contact",
        json!({"id":id,"provider":provider,"email":"newperson@example.com"}),
        cookie,
    )
    .await;
    assert!(!headers.contains_key(SET_COOKIE));
    assert!(app.state().run_mail_once().await?);
    let messages = mailer.take_sent();
    let token = messages[0]
        .text_body
        .split_once("#provider_verify=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap();
    let proof = json!({"id":id,"provider":provider,"token":token});
    let other = json_request("/api/v1/auth/providers/verify", &proof, None);
    assert_eq!(
        app.router().oneshot(other).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let (headers, codes) = post(app, "verify", proof, cookie).await;
    assert!(!headers.contains_key(SET_COOKIE));
    assert!(!codes["codes"].as_array().unwrap().is_empty());
    Ok(())
}

async fn returning_login(app: &TestAppHarness, provider: &str, signup_cookie: String) {
    let (key, path) = redirect(app, provider, "login").await;
    let (_, headers) = callback(app, HOST_NAME, &path, Some(&key)).await;
    assert_eq!(headers[LOCATION], "/");
    let login_cookie = session_cookie(&headers);
    assert_ne!(signup_cookie, login_cookie);
    let mut sessions = Vec::new();
    for cookie in [signup_cookie, login_cookie] {
        let request = empty_request(Method::GET, "/api/v1/auth/me", Some(&cookie));
        let (_, _, body) = read_response(app.router().oneshot(request).await.unwrap()).await;
        let me = parse_json(&body);
        assert_eq!(me["user"]["email"], "newperson@example.com");
        sessions.push(me["user"].clone());
    }
    assert_eq!(sessions[0], sessions[1]);
    let (key, path) = redirect(app, provider, "login").await;
    let state = path
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let denied =
        format!("/api/v1/auth/providers/{provider}/callback?state={state}&error=access_denied");
    for target in [&denied, &path] {
        assert_eq!(
            callback(app, HOST_NAME, target, Some(&key)).await.1[LOCATION],
            "/login?provider_error=failed"
        );
    }
}

#[test]
fn google_browser_signup_and_return() -> ankh_db::Result<()> {
    block_on(exercise("google"))
}

#[test]
fn github_browser_signup_and_return() -> ankh_db::Result<()> {
    block_on(exercise("github"))
}

#[tokio::test]
async fn provider_registration_rejects_port_drift_and_missing_credentials() -> ankh_db::Result<()> {
    with_seeded_harness(|app, fresh| async move {
        let pool = fresh.pool();
        let build = |builder: crate::AnkhBuilder| {
            builder
                .development()
                .build(pool.clone(), app.state().mail().clone())
        };
        let registered =
            || crate::Ankh::builder("test").provider("google", "fixture", "credential");
        assert!(matches!(
            build(registered().provider_origin("http://127.0.0.1:52800")).await,
            Err(crate::BuildError::Setting("provider origin"))
        ));
        pool.get()
            .await?
            .client()
            .execute(
                "UPDATE provider_controls SET sign_in=true WHERE provider='google'",
                &[],
            )
            .await?;
        assert!(matches!(
            build(crate::Ankh::builder("test")).await,
            Err(crate::BuildError::Setting(
                "missing enabled provider client"
            ))
        ));
        assert!(
            build(registered().provider_origin("http://127.0.0.1:52700"))
                .await
                .is_ok()
        );
        Ok(())
    })
    .await
}
