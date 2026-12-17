//! Exercise the shared router with a real database and captured delivery.

use std::sync::Arc;

use ankh_db::test_support::with_fresh_db;
use ankh_mail::{
    Email, MailBranding, MailCatalog, Mailer, NoopMailer, PublicBaseUrl, RecordingMailer,
    TopicEmail, TopicOutcome,
};
use ankh_testdata::{ADMIN, ALICE, BOB, SESSION_TTL, seed_identities};
use ankh_types::EmailTopic;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use serde_json::{Value, json};
use tokio::sync::Notify;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{AnkhWebConfig, AnkhWebState, FakeAuditSink, MailState, test_support::TestAppHarness};

/// An authenticated admin client that checks status before decoding each body.
struct Client {
    /// Mounted Ankh API.
    app: Router,
    /// Test-only sysadmin token.
    token: String,
}
impl Client {
    /// Send a JSON request and verify that no credential or digest leaked.
    async fn call(&self, path: &str, body: Value, status: u16) -> Value {
        let method = if body.is_null() {
            "GET"
        } else if path == "mode" {
            "PUT"
        } else {
            "POST"
        };
        let request = Request::builder()
            .method(method)
            .uri(format!("/admin/v1/updates/{path}"))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let actual = response.status();
        let data = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(data.to_vec()).unwrap();
        assert_eq!(actual, status, "{path}: {body}");
        assert!(!body.contains("unsubscribe_digest"));
        if !self.token.is_empty() {
            assert!(!body.contains(&self.token))
        }
        serde_json::from_str(&body).unwrap()
    }

    /// The operator is excluded from subscriber sends.
    async fn subscriptions(&self, operator: Uuid, subscriber: Uuid) {
        for user_id in [operator, subscriber] {
            self.call("subscribe", json!({"topic":"news","user_id":user_id}), 200)
                .await;
        }
        let query = self
            .call("users/lookup?history=true", json!({"email":BOB.email}), 200)
            .await;
        assert_eq!(query["choices"][0]["subscribed"], true);
        assert_eq!(query["items"][0]["source"], "direct-request");
        let topics = self.call("topics", Value::Null, 200).await;
        assert_eq!(topics["items"][0]["eligibility"]["eligible"], 1);
        let list = self
            .call("topics/news/subscribers?limit=1", Value::Null, 200)
            .await;
        let cursor = list["next_cursor"].as_str().unwrap();
        assert!(!list.to_string().contains(BOB.email));
        let next = self
            .call(
                &format!("topics/news/subscribers?limit=1&cursor={cursor}"),
                Value::Null,
                200,
            )
            .await;
        assert_ne!(list["items"][0]["user_id"], next["items"][0]["user_id"]);
        self.call(
            &format!("topics/news/subscribers?limit=1&eligible=yes&cursor={cursor}"),
            Value::Null,
            400,
        )
        .await;
        self.call(
            &format!("topics/news/subscribers?limit=1&eligible=true&cursor={cursor}"),
            Value::Null,
            400,
        )
        .await;
    }

    /// Replaying a test returns the original result even after discard.
    async fn replay(&self) -> String {
        let draft = self
            .call(
                "releases/preview",
                json!({"topic":"news","key":"two","subject":"News","body":"Version two"}),
                200,
            )
            .await;
        let path = format!("releases/{}", draft["id"].as_str().unwrap());
        let test = format!("{path}/test");
        let body = json!({"request":Uuid::new_v4()});
        let result = self.call(&test, body.clone(), 200).await;
        let report = self.call(&path, Value::Null, 200).await;
        assert_eq!(report["tests"]["accepted"], 1);
        assert_eq!(report["counts"]["frozen"], 1);
        self.call(&format!("{path}/discard"), json!({"confirm":"two"}), 200)
            .await;
        assert_eq!(result, self.call(&test, body, 200).await);
        test
    }

    /// The captured personal link works without an admin token or browser
    /// session.
    async fn unsubscribe_link(&self, mail: &Email) {
        let (_, suffix) = mail
            .text_body
            .split_once("/api/v1/email/unsubscribe/")
            .unwrap();
        let token = &suffix[..43];
        let request = Request::post(format!("/api/v1/email/unsubscribe/{token}"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from("List-Unsubscribe=One-Click"))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        assert!(response.status().is_success());
        let user = self
            .call("users/lookup?history=true", json!({"email":BOB.email}), 200)
            .await;
        assert_eq!(user["choices"][0]["subscribed"], false);
        assert_eq!(user["items"][1]["source"], "link");
        self.call(
            "subscribe",
            json!({"topic":"news","user_id":user["user_id"]}),
            409,
        )
        .await;
    }

    /// Confirm once, submit one message and verify all public reports.
    async fn send(&self) {
        let doctor = self.call("doctor", Value::Null, 200).await;
        assert_eq!(doctor["mode"], "off");
        let mode = json!({"mode":"live","revision":0,"confirm":"example.com"});
        self.call("mode", mode.clone(), 200).await;
        assert_eq!(
            self.call("mode", mode, 409).await["error"]["code"],
            "revision_conflict"
        );
        let draft = self
            .call(
                "releases/preview",
                json!({"topic":"news","key":"one","subject":"News","body":"Version one"}),
                200,
            )
            .await;
        assert_eq!(draft["audience_size"], 1);
        let id = draft["id"].as_str().unwrap();
        let path = format!("releases/{id}");
        let releases = self.call("releases?state=draft", Value::Null, 200).await;
        assert_eq!(releases["items"][0]["id"], id);
        let copy = self
            .call(&format!("{path}?part=text"), Value::Null, 200)
            .await;
        assert_eq!(copy["body"], draft["text"]);
        let confirm = self
            .call(&format!("{path}/confirm"), json!({"confirm":"one"}), 200)
            .await;
        let step = self
            .call(
                &format!("{path}/step"),
                json!({"confirm":"one","revision":confirm["revision"]}),
                200,
            )
            .await;
        assert_eq!(step["submitted"], true);
        let report = self.call(&path, Value::Null, 200).await;
        assert_eq!(report["state"], "complete");
        assert_eq!(report["counts"]["accepted"], 1);
        let recipients = self
            .call(&format!("{path}/recipients"), json!({}), 200)
            .await;
        let recipient = recipients["items"][0]["id"].as_str().unwrap();
        assert!(!recipients.to_string().contains(BOB.email));
        let attempts = self
            .call(
                &format!("recipients/{recipient}/attempts"),
                Value::Null,
                200,
            )
            .await;
        assert_eq!(attempts["items"][0]["outcome"], "accepted");
    }
}

#[tokio::test]
async fn admin_updates_router() {
    with_fresh_db(seed_identities, |fresh| async move {
        let db = fresh.pool().get().await?;
        db.mark_email_verified(BOB.email).await?;
        let operator = db.get_user_by_email(ALICE.email).await?.id.0;
        let subscriber = db.get_user_by_email(BOB.email).await?.id.0;
        let (token, _) = db
            .sysadmin_login(ADMIN.email, ADMIN.password, SESSION_TTL)
            .await?;
        drop(db);
        let config = configuration(operator);
        let mailer = RecordingMailer::new();
        let mail = MailState::new(
            mailer.clone(),
            MailCatalog::default(),
            MailBranding::new(
                "Ankh",
                PublicBaseUrl::new("https://example.com").unwrap(),
                "no-reply@example.com",
                "support@example.com",
            ),
        );
        let state = AnkhWebState::with_config(fresh.pool().clone(), mail, config);
        let app = TestAppHarness::new(state.clone()).router();
        let mut client = Client {
            app,
            token: String::new(),
        };
        client.call("doctor", Value::Null, 401).await;
        client.token = token;
        client.subscriptions(operator, subscriber).await;
        client.send().await;
        let delivery = mailer.take_sent();
        assert_eq!(delivery.len(), 1);
        let db = fresh.pool().get().await?;
        db.client()
            .execute("UPDATE email_dispatch_control SET next_claim_at=now()", &[])
            .await
            .unwrap();
        drop(db);
        let test = client.replay().await;
        assert_eq!(mailer.take_sent().len(), 1);
        client.unsubscribe_link(&delivery[0]).await;
        state.drain_updates().await;
        client
            .call(&test, json!({"request":Uuid::new_v4()}), 409)
            .await;
        let noop = MailState::new(
            NoopMailer,
            MailCatalog::default(),
            state.mail().branding().clone(),
        );
        let disabled = AnkhWebState::new(fresh.pool().clone(), noop);
        client.app = TestAppHarness::new(disabled).router();
        let doctor = client.call("doctor", Value::Null, 200).await;
        assert!(doctor["transport"].is_null());
        assert!(
            doctor["missing"]
                .as_array()
                .unwrap()
                .contains(&json!("transport"))
        );
        client
            .call(
                "mode",
                json!({"mode":"test","revision":1,"confirm":"example.com"}),
                409,
            )
            .await;
        client
            .call(
                "mode",
                json!({"mode":"off","revision":1,"confirm":"example.com"}),
                200,
            )
            .await;
        Ok(())
    })
    .await
    .unwrap();
}

/// Pause a provider response after it receives a committed claim.
#[derive(Clone, Default)]
struct Paused {
    /// Signal that the submission has started.
    started: Arc<Notify>,
    /// Allow the provider to acknowledge it.
    resume: Arc<Notify>,
}

impl Mailer for Paused {
    fn topic_transport(&self) -> Option<&'static str> {
        Some("recording")
    }
    async fn send(&self, _: &Email) -> ankh_mail::Result<()> {
        Ok(())
    }
    async fn send_topic(&self, _: &TopicEmail) -> TopicOutcome {
        self.started.notify_one();
        self.resume.notified().await;
        TopicOutcome::Accepted("receipt".to_owned())
    }
}

#[tokio::test]
async fn admin_updates_disconnect() {
    with_fresh_db(seed_identities, |fresh| async move {
        let db = fresh.pool().get().await?;
        let operator = db.get_user_by_email(ALICE.email).await?.id.0;
        let (token, _) = db
            .sysadmin_login(ADMIN.email, ADMIN.password, SESSION_TTL)
            .await?;
        drop(db);
        let paused = Paused::default();
        let audit = FakeAuditSink::new();
        let mail = MailState::new(
            paused.clone(),
            MailCatalog::default(),
            MailBranding::new(
                "Ankh",
                PublicBaseUrl::new("https://example.com").unwrap(),
                "no-reply@example.com",
                "support@example.com",
            ),
        );
        let state = AnkhWebState::with_config(fresh.pool().clone(), mail, configuration(operator))
            .with_admin_audit(Arc::new(audit.clone()));
        let client = Client {
            app: TestAppHarness::new(state.clone()).router(),
            token,
        };
        client
            .call("subscribe", json!({"topic":"news","user_id":operator}), 200)
            .await;
        client
            .call(
                "mode",
                json!({"mode":"test","revision":0,"confirm":"example.com"}),
                200,
            )
            .await;
        let draft = client
            .call(
                "releases/preview",
                json!({"topic":"news","key":"one","subject":"News","body":"Version one"}),
                200,
            )
            .await;
        let path = format!("releases/{}", draft["id"].as_str().unwrap());
        let test = format!("{path}/test");
        let request = client.call(&test, json!({"request":Uuid::new_v4()}), 200);
        tokio::select! {
        _ = paused.started.notified()=>{},
        result=request=>panic!("test finished before receipt: {result}")
        }
        paused.resume.notify_one();
        state.drain_updates().await;
        let report = client.call(&path, Value::Null, 200).await;
        assert_eq!(report["tests"]["accepted"], 1);
        let events = audit.take_records();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.action == "updates.test" && draft["id"] == event.target_id)
                .count(),
            1
        );
        Ok(())
    })
    .await
    .unwrap();
}

/// One active topic and a configured test user.
fn configuration(operator: Uuid) -> AnkhWebConfig {
    let mut config = AnkhWebConfig::default();
    config.updates.topics = vec![EmailTopic {
        key: "news".into(),
        label: "News".into(),
        description: "Email me".into(),
        consent_version: "1".into(),
    }];
    config.updates.test_user_id = Some(operator);
    config.updates.min_interval_ms = 1;
    config.updates.max_attempts = 2;
    config.updates.settings_path = "/settings".into();
    config
}
