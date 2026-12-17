//! Cross-layer smoke test for the demo stack: real router + DB + dev mailer.

#[cfg(test)]
mod tests {
    //! Drives the merged public/admin router in-process (via `tower`'s
    //! `oneshot`) against a fresh database, asserting the demo-specific
    //! wiring: HTTP-friendly (non-`Secure`) session cookies
    //! and a [`ankh_mail::DevMailer`] that persists captured mail to disk. The
    //! admin login exercises the admin router that `ankh-cli` targets over
    //! HTTP.

    use std::{fs, path::Path};

    use ankh_db::{Result as DbResult, test_support::with_fresh_db};
    use ankh_demo::{MAIL_OUT_DIR, build_app};
    use ankh_mail::read_all_dev_mail;
    use ankh_testdata::{
        ADMIN, ALICE, ALICE_SESSION_TOKEN, BOB, BOB_SESSION_TOKEN, SESSION_TTL, seed_identities,
    };
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use serde_json::{Value, json};
    use tower::ServiceExt;

    /// Build a JSON request for the in-process router.
    fn json_request(method: Method, uri: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::ORIGIN, "http://127.0.0.1:8080")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("build request")
    }

    #[tokio::test(flavor = "current_thread")]
    async fn demo_stack_serves_auth_admin_and_dev_mail() -> DbResult<()> {
        let mail_dir = tempfile::tempdir().expect("mail tempdir");
        let mail_path = mail_dir.path().to_path_buf();

        with_fresh_db(seed_identities, |fresh| async move {
            let (app, state) = build_app(
                fresh.pool().clone(),
                "http://127.0.0.1:8080",
                mail_path.clone(),
                ankh_web::UpdatesConfig::from_env(),
            )
            .await
            .expect("build demo app");

            // Public login as the seeded verified user succeeds and sets a
            // non-Secure cookie, proving the demo's HTTP-localhost
            // cookie configuration.
            let login = app
                .clone()
                .oneshot(json_request(
                    Method::POST,
                    "/api/v1/auth/login",
                    &format!(
                        r#"{{"email":"{}","password":"{}"}}"#,
                        ALICE.email, ALICE.password
                    ),
                ))
                .await
                .expect("login response");
            assert_eq!(login.status(), StatusCode::OK);
            let cookie = login
                .headers()
                .get(header::SET_COOKIE)
                .and_then(|value| value.to_str().ok())
                .expect("session cookie");
            assert!(
                !cookie.contains("Secure"),
                "demo cookies must omit Secure for HTTP localhost: {cookie}"
            );

            // A password-reset request renders and sends mail through the
            // DevMailer, which persists it to the configured
            // directory.
            let forgot = app
                .clone()
                .oneshot(json_request(
                    Method::POST,
                    "/api/v1/auth/forgot-password",
                    &format!(r#"{{"email":"{}"}}"#, ALICE.email),
                ))
                .await
                .expect("forgot-password response");
            assert_eq!(forgot.status(), StatusCode::OK);

            assert!(state.run_mail_once().await?);
            let mail = read_all_dev_mail(&mail_path).expect("read dev mail");
            assert!(
                mail.iter().any(|email| email.to == ALICE.email),
                "expected a captured reset email addressed to {}",
                ALICE.email
            );

            // The admin router (the surface ankh-cli drives over HTTP)
            // authenticates the seeded sysadmin and returns a
            // token.
            let admin_login = app
                .clone()
                .oneshot(json_request(
                    Method::POST,
                    "/admin/v1/auth/login",
                    &format!(
                        r#"{{"email":"{}","password":"{}"}}"#,
                        ADMIN.email, ADMIN.password
                    ),
                ))
                .await
                .expect("admin login response");
            assert_eq!(admin_login.status(), StatusCode::OK);
            let body = to_bytes(admin_login.into_body(), usize::MAX)
                .await
                .expect("admin login body");
            assert!(
                String::from_utf8_lossy(&body).contains("token"),
                "admin login should return a token"
            );

            state.drain_updates().await;
            Ok(())
        })
        .await
    }

    const ORIGIN: &str = "https://demo.example.test";

    async fn json_response(app: &Router, request: Request<Body>) -> Value {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        serde_json::from_slice(&body).unwrap()
    }

    async fn admin(app: &Router, token: &str, path: &str, body: Value) -> Value {
        let method = if path == "mode" {
            Method::PUT
        } else {
            Method::POST
        };
        let mut request = json_request(
            method,
            &format!("/admin/v1/updates/{path}"),
            &body.to_string(),
        );
        request
            .headers_mut()
            .insert("X-Confirm-Host", "demo.example.test".parse().unwrap());
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        json_response(app, request).await
    }

    async fn choices(app: &Router, token: &str) -> [bool; 2] {
        let request = Request::get("/api/v1/me/email-topics")
            .header(header::COOKIE, format!("session={token}"))
            .body(Body::empty())
            .unwrap();
        let data = json_response(app, request).await;
        let topics = data["topics"].as_array().unwrap();
        assert_eq!(topics.len(), 2);
        assert_eq!(topics[0]["key"], "app-updates");
        assert_eq!(topics[1]["key"], "demo-news");
        [
            topics[0]["membership"]["state"] == "active",
            topics[1]["membership"]["state"] == "active",
        ]
    }

    /// Dispatch only to the demo's disk mailer. Only the operator is subscribed
    /// to this release.
    async fn release(app: &Router, token: &str, owner: Value) {
        admin(
            app,
            token,
            "mode",
            json!({"mode":"live","revision":0,"confirm":"demo.example.test"}),
        )
        .await;
        let draft = admin(
            app,
            token,
            "releases/preview",
            json!({
                "topic":"app-updates","key":"one","subject":"First release","body":"Demo changelog"
            }),
        )
        .await;
        assert_eq!(draft["audience_size"], 1);
        let path = format!("releases/{}", draft["id"].as_str().unwrap());
        let review = admin(
            app,
            token,
            &format!("{path}/dry-run"),
            json!({"operation":"send","confirm":"one","only_user":owner}),
        )
        .await;
        assert_eq!(review["recipients"][0]["user_id"], owner);
        assert_eq!(review["recipients"][0]["address"], BOB.email);
        assert_eq!(review["recipients"].as_array().unwrap().len(), 1);
        let confirm = admin(
            app,
            token,
            &format!("{path}/confirm"),
            json!({"confirm":"one","review":review["review"],"only_user":owner}),
        )
        .await;
        let step = admin(
            app,
            token,
            &format!("{path}/step"),
            json!({"confirm":"one","revision":confirm["revision"],"review":review["review"],"only_user":owner}),
        )
        .await;
        assert_eq!(step["submitted"], true);
    }

    /// Confirm that the disk capture and both bodies point to the same route.
    fn unsubscribe_path(mail: &Path) -> String {
        let captured = read_all_dev_mail(mail).unwrap();
        assert_eq!(captured.len(), 1);
        let message = &captured[0];
        assert_eq!(message.to, BOB.email);
        assert_eq!(message.subject, "First release");
        let url = message
            .text_body
            .lines()
            .find_map(|line| line.strip_prefix("Unsubscribe from App updates: "))
            .unwrap();
        assert!(message.html_body.as_ref().unwrap().contains(url));
        let path = url.strip_prefix(ORIGIN).unwrap();
        assert!(path.starts_with("/api/v1/email/unsubscribe/"));
        path.to_owned()
    }

    async fn check_resets(app: &Router, mail: &Path, state: &ankh_web::AnkhWebState) {
        for email in [ALICE.email, BOB.email] {
            let mut request = json_request(
                Method::POST,
                "/api/v1/auth/forgot-password",
                &json!({"email":email}).to_string(),
            );
            request
                .headers_mut()
                .insert(header::ORIGIN, ORIGIN.parse().unwrap());
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::OK
            );
            assert!(state.run_mail_once().await.unwrap());
        }
        let captured = read_all_dev_mail(mail).unwrap();
        assert_eq!(captured.len(), 3);
        for address in [ALICE.email, BOB.email] {
            let reset = captured
                .iter()
                .find(|m| m.to == address && m.subject == "Reset your Ankh Demo password")
                .unwrap();
            let link = reset
                .text_body
                .lines()
                .find(|line| line.starts_with("https://demo.example.test/reset-password?token="))
                .unwrap();
            assert!(reset.html_body.as_ref().unwrap().contains(link));
        }
        for file in fs::read_dir(mail).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_some_and(|ext| ext == "txt") {
                let artifact = fs::read_to_string(path).unwrap();
                if artifact.contains("Subject: First release") {
                    assert!(artifact.contains(
                        "List-Unsubscribe: <https://demo.example.test/api/v1/email/unsubscribe/"
                    ));
                    assert!(artifact.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"));
                } else {
                    assert!(!artifact.contains("List-Unsubscribe"));
                    assert!(!artifact.contains("/email/unsubscribe/"));
                }
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unsubscribe_is_local_to_one_user_and_topic_and_preserves_reset_mail() -> DbResult<()> {
        let root = tempfile::tempdir().unwrap();
        let mail = root.path().join(MAIL_OUT_DIR);
        with_fresh_db(seed_identities, |fresh| async move {
            let db = fresh.get().await?;
            db.mark_email_verified(BOB.email).await?;
            db.client().batch_execute("INSERT INTO email_topics(key,label) VALUES ('app-updates','App updates'),('demo-news','Demo news')").await?;
            let alice = db.get_user_by_email(ALICE.email).await?.id.0;
            let bob = db.get_user_by_email(BOB.email).await?.id.0;
            let (token, _) = db
                .sysadmin_login(ADMIN.email, ADMIN.password, SESSION_TTL)
                .await?;
            drop(db);
            let mut updates = ankh_web::UpdatesConfig::from_env();
            updates.test_user_id = Some(bob);
            updates.max_attempts = 3;
            updates.min_interval_ms = 1;
            let (app, state) =
                build_app(fresh.pool().clone(), ORIGIN, mail.clone(), updates).await.unwrap();
            for (user_id,topic) in [(bob,"app-updates"),(alice,"demo-news"),(bob,"demo-news")] {
                    admin(
                        &app,
                        &token,
                        "subscribe",
                        json!({"topic":topic,"user_id":user_id}),
                    )
                    .await;
            }
            assert_eq!(choices(&app, BOB_SESSION_TOKEN).await, [true, true]);
            release(&app, &token,json!(bob)).await;
            let request = Request::post(unsubscribe_path(&mail))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("List-Unsubscribe=One-Click"))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(choices(&app, BOB_SESSION_TOKEN).await, [false, true]);
            assert_eq!(choices(&app, ALICE_SESSION_TOKEN).await, [false, true]);
            check_resets(&app, &mail,&state).await;
            state.drain_updates().await;
            Ok(())
        })
        .await
    }
}
