//! Exercise the shared router with a real database and captured delivery.

use std::sync::Arc;

use ankh_db::{jobs, test_support::with_fresh_db};
use ankh_mail::{
    Email, MailBranding, MailCatalog, Mailer, NoopMailer, PublicBaseUrl, RecordingMailer,
    TopicEmail, TopicOutcome,
};
use ankh_testdata::{ADMIN, ALICE, BOB, SESSION_TTL, seed_identities};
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
        self.request(method, path, body, "example.com", status)
            .await
    }

    /// Send the specified method with an explicit target host.
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Value,
        host: &str,
        status: u16,
    ) -> Value {
        let request = Request::builder()
            .method(method)
            .uri(format!("/admin/v1/updates/{path}"))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .header("X-Confirm-Host", host)
            .body(if body.is_null() {
                Body::empty()
            } else {
                Body::from(body.to_string())
            })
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

    /// Edits update one permanent record. A no-op preserves the timestamp.
    async fn catalog(&self) {
        let create = json!({"key":"news","label":" News "});
        self.request("POST", "topics", create.clone(), "wrong.example", 400)
            .await;
        self.call("topics", json!({"key":"bad--key","label":"News"}), 400)
            .await;
        self.call("topics", json!({"key":"news","label":"News\nother"}), 400)
            .await;
        self.call(
            "topics",
            json!({"key":"news","label":"News","extra":true}),
            400,
        )
        .await;
        let item = self.call("topics", create.clone(), 200).await;
        assert_eq!(item["label"], "News");
        self.call("topics", create, 409).await;
        let page = self.call("topics?limit=1", Value::Null, 200).await;
        assert!(page["next_cursor"].is_string());
        self.call("topics/users", Value::Null, 200).await;
        self.request(
            "PATCH",
            "topics/users",
            json!({"label":"No"}),
            "example.com",
            409,
        )
        .await;
        self.request("DELETE", "topics/users", Value::Null, "example.com", 409)
            .await;
        self.call("topics/unknown", Value::Null, 404).await;
        let unchanged = self
            .request(
                "PATCH",
                "topics/news",
                json!({"label":"News"}),
                "example.com",
                200,
            )
            .await;
        assert_eq!(item["changed_at"], unchanged["changed_at"]);
        let edits = tokio::join!(
            self.request(
                "PATCH",
                "topics/news",
                json!({"label":"News A"}),
                "example.com",
                200
            ),
            self.request(
                "PATCH",
                "topics/news",
                json!({"label":"News B"}),
                "example.com",
                200
            )
        );
        assert_eq!(edits.0["label"], "News A");
        assert_eq!(edits.1["label"], "News B");
        self.request(
            "PATCH",
            "topics/news",
            json!({"label":"<News>"}),
            "example.com",
            200,
        )
        .await;
    }

    /// Count the operator like any other member and preserve opt-outs.
    async fn subscriptions(&self, operator: Uuid, subscriber: Uuid) {
        self.call(
            "subscribe",
            json!({"topic":"news","user_id":subscriber,"requested_on":"2024-01-01"}),
            400,
        )
        .await;
        self.call(
            "subscribe",
            json!({"topic":"users","user_id":subscriber}),
            409,
        )
        .await;
        for user_id in [operator, subscriber] {
            self.call("subscribe", json!({"topic":"news","user_id":user_id}), 200)
                .await;
        }
        let query = self
            .call(
                "users/lookup?topic=news&history=true",
                json!({"email":BOB.email}),
                200,
            )
            .await;
        assert_eq!(query["choices"][0]["subscribed"], true);
        assert_eq!(query["items"][0]["started_via"], "admin");
        let topic = self.call("topics/news", Value::Null, 200).await;
        assert_eq!(topic["eligible_count"], 2);
        assert_eq!(topic["active_count"], 2);
        let users = self
            .call("topics/users/subscribers", Value::Null, 200)
            .await;
        assert!(users["items"].as_array().unwrap().len() >= 2);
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

    /// End just one period, including after retirement.
    async fn leave(&self, user: Uuid) {
        let lookup = self
            .call("users/lookup?topic=news", json!({"id":user}), 200)
            .await;
        self.call("unsubscribe",json!({"user":{"id":user},"topic":"news","confirm":"news","subscription":lookup["choices"][0]["membership"]["id"]}),200).await;
    }

    /// Replaying a test returns the original result even after discard.
    async fn replay(&self) -> String {
        let draft = self
            .call(
                "releases/preview",
                json!({"topic":"users","test_only":true,"key":"two","subject":"News","body":"Version two"}),
                200,
            )
            .await;
        let path = format!("releases/{}", draft["id"].as_str().unwrap());
        let test = format!("{path}/test");
        let request = Uuid::new_v4();
        let dry = self
            .call(
                &format!("{path}/dry-run"),
                json!({"request":request,"operation":"test"}),
                200,
            )
            .await;
        assert_eq!(dry["audience_size"], 0);
        assert_eq!(dry["recipients"][0]["address"], ALICE.email);
        let body = json!({"request":request,"review":dry["review"]});
        let result = self.call(&test, body.clone(), 200).await;
        let report = self.call(&path, Value::Null, 200).await;
        assert_eq!(report["tests"]["accepted"], 1);
        assert_eq!(report["counts"], json!({}));
        let direct = self
            .call(&format!("{path}/recipients?tests=true"), json!({}), 200)
            .await;
        assert_eq!(direct["items"][0]["id"], result["recipient_id"]);
        assert!(direct["items"][0]["subscription_id"].is_null());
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
            .call(
                "users/lookup?topic=news&history=true",
                json!({"email":mail.to}),
                200,
            )
            .await;
        assert_eq!(user["choices"][0]["subscribed"], false);
        assert_eq!(user["items"][0]["ended_via"], "link");
        self.call(
            "subscribe",
            json!({"topic":"news","user_id":user["user_id"]}),
            409,
        )
        .await;
    }

    /// Show a frozen message and block metadata changes until work ends.
    async fn check_draft(&self, draft: &Value) {
        assert_eq!(draft["audience_size"], 2);
        assert!(draft["html"].as_str().unwrap().contains("&lt;News&gt;"));
        let topic = self.call("topics/news", Value::Null, 200).await;
        assert_eq!(topic["blocking_release_ids"][0], draft["id"]);
        self.request("DELETE", "topics/news", Value::Null, "example.com", 409)
            .await;
        self.request(
            "PATCH",
            "topics/news",
            json!({"label":"Too late"}),
            "example.com",
            409,
        )
        .await;
    }

    /// Keep links and admin opt-outs usable after retiring a key.
    async fn check_retirement(&self, delivery: &Email, operator: Uuid, subscriber: Uuid) {
        let retired = self
            .request("DELETE", "topics/news", Value::Null, "example.com", 200)
            .await;
        assert_eq!(retired["active_count"], 2);
        assert_eq!(retired["eligible_count"], 0);
        self.call("topics", json!({"key":"news","label":"News"}), 409)
            .await;
        self.unsubscribe_link(delivery).await;
        self.leave(if delivery.to == ALICE.email {
            subscriber
        } else {
            operator
        })
        .await;
        let active = self.call("topics", Value::Null, 200).await;
        assert!(
            active["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["key"] != "news")
        );
        let all = self.call("topics?all=true", Value::Null, 200).await;
        assert!(
            all["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["key"] == "news" && row["retired"] == true)
        );
    }

    /// Verify that the old mode revision cannot be reused.
    async fn enable_live(&self) {
        let doctor = self.call("doctor", Value::Null, 200).await;
        assert_eq!(doctor["mode"], "off");
        let mode = json!({"mode":"live","revision":0,"confirm":"example.com"});
        self.call("mode", mode.clone(), 200).await;
        assert_eq!(
            self.call("mode", mode, 409).await["error"]["code"],
            "revision_conflict"
        );
    }

    /// Confirm once, submit one message and verify all public reports.
    async fn send(&self, subscriber: Uuid) {
        self.enable_live().await;
        let draft = self
            .call(
                "releases/preview",
                json!({"topic":"news","key":"one","subject":"News","body":"Version one"}),
                200,
            )
            .await;
        self.check_draft(&draft).await;
        let id = draft["id"].as_str().unwrap();
        let path = format!("releases/{id}");
        let releases = self.call("releases?state=draft", Value::Null, 200).await;
        assert_eq!(releases["items"][0]["id"], id);
        let copy = self
            .call(&format!("{path}?part=text"), Value::Null, 200)
            .await;
        assert_eq!(copy["body"], draft["text"]);
        let dry_path = format!("{path}/dry-run");
        self.call(
            &dry_path,
            json!({"operation":"send","only_user":subscriber}),
            409,
        )
        .await;
        let dry = self.call(&dry_path, json!({"operation":"send"}), 200).await;
        assert_eq!(dry["count"], 2);
        self.call(&format!("{path}/confirm"), json!({"confirm":"one"}), 400)
            .await;
        self.call(
            &format!("{path}/confirm"),
            json!({"confirm":"one","review":"a".repeat(64)}),
            409,
        )
        .await;
        let confirm = self
            .call(
                &format!("{path}/confirm"),
                json!({"confirm":"one","review":dry["review"]}),
                200,
            )
            .await;
        let step = self
            .call(
                &format!("{path}/step"),
                json!({"confirm":"one","revision":confirm["revision"],"review":dry["review"]}),
                200,
            )
            .await;
        assert_eq!(step["submitted"], true);
        let report = self.call(&path, Value::Null, 200).await;
        assert_eq!(report["counts"]["pending"], 1);
        assert_eq!(report["counts"]["accepted"], 1);
        let recipients = self
            .call(&format!("{path}/recipients"), json!({}), 200)
            .await;
        let recipient = recipients["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["state"] == "accepted")
            .unwrap()["id"]
            .as_str()
            .unwrap();
        assert!(
            !recipients
                .to_string()
                .contains(dry["review"].as_str().unwrap())
        );
        self.call(&format!("{path}/cancel"), json!({"confirm":"one"}), 200)
            .await;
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
        client.catalog().await;
        client.subscriptions(operator, subscriber).await;
        client.send(subscriber).await;
        let delivery = mailer.take_sent();
        assert_eq!(delivery.len(), 1);
        let db = fresh.pool().get().await?;
        db.client()
            .execute("UPDATE email_dispatch_control SET next_claim_at=now()", &[])
            .await
            .unwrap();
        drop(db);
        let test = client.replay().await;
        let marked = mailer.take_sent();
        assert_eq!(marked.len(), 1);
        assert_eq!(marked[0].to, ALICE.email);
        assert!(marked[0].subject.starts_with("[TEST]"));
        assert!(!marked[0].text_body.contains("/api/v1/email/unsubscribe/"));
        client
            .check_retirement(&delivery[0], operator, subscriber)
            .await;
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
            .call("topics", json!({"key":"news","label":"News"}), 200)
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
        let request_id = Uuid::new_v4();
        let dry = client
            .call(
                &format!("{path}/dry-run"),
                json!({"operation":"test","request":request_id,"only_user":operator}),
                200,
            )
            .await;
        assert_eq!(dry["count"], 1);
        assert_eq!(dry["audience_size"], 0);
        let request = client.call(
            &test,
            json!({"request":request_id,"review":dry["review"],"only_user":operator}),
            200,
        );
        tokio::select! {
        _ = paused.started.notified()=>{},
        result=request=>panic!("test finished before receipt: {result}")
        }
        // Maintenance can commit during I/O. It blocks a different test ID
        // while the original claimant drains and records its acceptance.
        fresh
            .get()
            .await?
            .client()
            .execute("UPDATE worker_control SET paused=true", &[])
            .await?;
        client
            .call(
                &test,
                json!({"request":Uuid::new_v4(),"review":dry["review"],"only_user":operator}),
                503,
            )
            .await;
        assert_eq!(
            fresh
                .get()
                .await?
                .client()
                .query_one("SELECT count(*) FROM email_attempts", &[])
                .await?
                .get::<_, i64>(0),
            1
        );
        paused.resume.notify_one();
        state.drain_updates().await;
        let report = client.call(&path, Value::Null, 200).await;
        assert_eq!(report["tests"]["accepted"], 1);
        let events = audit.take_records();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.action == "updates.test" && draft["id"] == event.target_id)
                .map(|event| event.result.as_str())
                .collect::<Vec<_>>(),
            ["failure", "success"]
        );
        Ok(())
    })
    .await
    .unwrap();
}

/// One active topic and a configured test user.
fn configuration(operator: Uuid) -> AnkhWebConfig {
    let mut config = AnkhWebConfig::default();
    config.updates.test_user_id = Some(operator);
    config.updates.min_interval_ms = 1;
    config.updates.max_attempts = 2;
    config
}

/// Seed an independent optional audience so no fixture address can receive
/// a subscriber message.
async fn audience(db: &tokio_postgres::Client, count: i32) -> ankh_db::Result<()> {
    db.execute(
        "INSERT INTO email_topics(key,label) VALUES('batch','Batch')",
        &[],
    )
    .await?;
    db.execute("WITH names AS (
        INSERT INTO namespaces(name,kind) SELECT 'reader'||i,'user' FROM generate_series(1,$1::int) i
        RETURNING id,name), readers AS (
        INSERT INTO users(namespace_id,email,verified_at) SELECT id,name||'@example.com',now() FROM names
        RETURNING id,email)
        INSERT INTO email_subscriptions(user_id,topic,address,started_via)
        SELECT id,'batch',email,'user' FROM readers",&[&count]).await?;
    Ok(())
}

/// Confirm exactly the latest remaining selection.
async fn approve(client: &Client, path: &str, key: &str, count: usize) -> Value {
    let dry = client
        .call(&format!("{path}/dry-run"), json!({"operation":"send"}), 200)
        .await;
    assert_eq!(dry["count"], count);
    let confirm = client
        .call(
            &format!("{path}/confirm"),
            json!({"confirm":key,"review":dry["review"]}),
            200,
        )
        .await;
    json!({"confirm":key,"review":dry["review"],"revision":confirm["revision"]})
}

/// Advance the database pacing clock without sleeping.
async fn ready(db: &tokio_postgres::Client) -> ankh_db::Result<()> {
    db.execute(
        "UPDATE email_dispatch_control SET next_claim_at=clock_timestamp()",
        &[],
    )
    .await?;
    Ok(())
}

/// A full batch consumes one confirmation. A second interrupted batch
/// resumes only with a new review, excluding the committed acceptance.
#[tokio::test]
async fn paced_batch_reserves_recovery_and_resumes() {
    with_fresh_db(seed_identities, |fresh| async move {
        let db = fresh.get().await?;
        let operator = db.get_user_by_email(ALICE.email).await?.id.0;
        let (token, _) = db
            .sysadmin_login(ADMIN.email, ADMIN.password, SESSION_TTL)
            .await?;
        audience(db.client(), 500).await?;
        drop(db);
        let mailer = RecordingMailer::new();
        let mail = MailState::new(
            mailer.clone(),
            MailCatalog::shared(),
            MailBranding::new(
                "Ankh",
                PublicBaseUrl::new("https://example.com").unwrap(),
                "no-reply@example.com",
                "support@example.com",
            ),
        );
        let mut config = configuration(operator);
        config.updates.min_interval_ms = 60_000;
        let state = AnkhWebState::with_config(fresh.pool().clone(), mail, config);
        let client = Client {
            app: TestAppHarness::new(state.clone()).router(),
            token,
        };
        client.enable_live().await;
        let first = client
            .call(
                "releases/preview",
                json!({"topic":"batch","key":"first","subject":"Batch","body":"First"}),
                200,
            )
            .await;
        let path = format!("releases/{}", first["id"].as_str().unwrap());
        let step = approve(&client, &path, "first", 500).await;
        let endpoint = format!("{path}/step");
        for index in 0..500 {
            ready(fresh.get().await?.client()).await?;
            let result = client.call(&endpoint, step.clone(), 200).await;
            assert_eq!(result["submitted"], true);
            assert_eq!(result["outcome"], "accepted");
            assert_eq!(result["pending"], index < 499);
            if index == 0 {
                let wait = client.call(&endpoint, step.clone(), 200).await;
                assert_eq!(wait["pending"], true);
                assert_eq!(wait["submitted"], false);
                assert!(wait["wait_ms"].as_u64().unwrap() > 0);
                let mut db = fresh.get().await?;
                let tx = db.client_mut().transaction().await?;
                jobs::enqueue(&tx, jobs::Purpose::Reset, operator).await?;
                tx.commit().await?;
                drop(db);
                assert!(state.run_mail_once().await?);
            }
        }
        let delivery = mailer.take_sent();
        assert_eq!(delivery.len(), 501);
        assert_eq!(delivery.iter().filter(|m| m.to == ALICE.email).count(), 1);
        assert_eq!(
            fresh
                .get()
                .await?
                .client()
                .query_one(
                    "SELECT used FROM mail_budget WHERE bucket LIKE 'batch/%'",
                    &[]
                )
                .await?
                .get::<_, i32>(0),
            1
        );
        let second = client
            .call(
                "releases/preview",
                json!({"topic":"batch","key":"second","subject":"Batch","body":"Second"}),
                200,
            )
            .await;
        let path = format!("releases/{}", second["id"].as_str().unwrap());
        let endpoint = format!("{path}/step");
        let old = approve(&client, &path, "second", 500).await;
        ready(fresh.get().await?.client()).await?;
        client.call(&endpoint, old.clone(), 200).await;
        fresh
            .get()
            .await?
            .client()
            .execute("UPDATE worker_control SET paused=true", &[])
            .await?;
        client.call(&endpoint, old.clone(), 503).await;
        let report = client.call(&path, Value::Null, 200).await;
        assert_eq!(report["counts"]["accepted"], 1);
        assert_eq!(report["counts"]["pending"], 499);
        fresh
            .get()
            .await?
            .client()
            .execute("UPDATE worker_control SET paused=false", &[])
            .await?;
        ready(fresh.get().await?.client()).await?;
        let next = approve(&client, &path, "second", 499).await;
        assert_ne!(old["review"], next["review"]);
        client.call(&endpoint, old, 409).await;
        client.call(&endpoint, next, 200).await;
        let sent = mailer.take_sent();
        assert_eq!(sent.len(), 2);
        assert_ne!(sent[0].to, sent[1].to);
        Ok(())
    })
    .await
    .unwrap()
}
