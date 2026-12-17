//! The test stack of the routers of pinpoint: the Ankh and pinpoint routers on
//! a fresh Postgres database, with a
//! sender with a device session, and a sysadmin with a token.
//!
//! These run against the local Postgres (`cargo xtask db start`).

use std::{future::Future, time::Duration};

use ankh_db::{
    AnkhDbPool, DevicePlatform, Result, UserId, reports::test_support::with_fresh_db,
    test_support::FreshDbConfig,
};
use ankh_mail::{MailBranding, MailCatalog, PublicBaseUrl, RecordingMailer};
use ankh_web::{
    Ankh, MailState,
    reports::{BugReports, SubmitLimits},
};
use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use pinpoint_types::{
    Bundle,
    api::{BUNDLE_MEDIA_TYPE, submit_path},
};
use tower::ServiceExt as _;

/// The email of the sender.
pub const EMAIL: &str = "sender@example.com";

/// The email of the sysadmin.
const ADMIN_EMAIL: &str = "admin@example.com";

/// The routers and database of one test.
pub struct Stack {
    /// The Ankh and pinpoint routers with their state.
    pub router: Router,
    /// The pool of the test database.
    pub pool: AnkhDbPool,
    /// The account of the sender.
    pub user: UserId,
    /// The token of the device session of the sender.
    pub token: String,
    /// The bearer token of the sysadmin.
    pub admin_token: String,
}

/// An answer of the router.
pub struct Answer {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body.
    pub body: Vec<u8>,
}

impl Stack {
    /// Builds the stack on a fresh database, with a device session and a
    /// sysadmin token.
    async fn new(pool: AnkhDbPool, limits: SubmitLimits) -> Result<Self> {
        let mut db = pool.get().await?;
        db.add_user("sender", EMAIL, "password-1234").await?;
        let user = db.get_user_by_email(EMAIL).await?.id;
        let token = db
            .create_device_session(
                user,
                "test mac",
                &DevicePlatform::Macos,
                Duration::from_secs(3600),
            )
            .await?
            .token;
        db.add_sysadmin(ADMIN_EMAIL, "password-1234").await?;
        let (admin_token, _) = db
            .sysadmin_login(ADMIN_EMAIL, "password-1234", Duration::from_secs(3600))
            .await?;
        drop(db);
        let branding = MailBranding::new(
            "Pinpoint",
            PublicBaseUrl::new("http://127.0.0.1:52900").expect("valid base url"),
            "no-reply@example.com",
            "support@example.com",
        );
        let mail = MailState::new(RecordingMailer::new(), MailCatalog::default(), branding);
        let app = Ankh::builder("test")
            .development()
            .bug_reports(BugReports::new(limits))
            .build(pool.clone(), mail)
            .await
            .expect("report test server");
        let router = app.router.layer(Extension(app.state));
        Ok(Self {
            router,
            pool,
            user,
            token,
            admin_token,
        })
    }

    /// Sends a request, and returns the answer.
    pub async fn send(&self, request: Request<Body>) -> Answer {
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("the router answers");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read the body")
            .to_vec();
        Answer {
            status,
            headers,
            body,
        }
    }

    /// Submits encoded bytes under a report ID path, with the token of the
    /// stack.
    pub async fn put(&self, path: &str, bytes: Vec<u8>) -> (StatusCode, Vec<u8>) {
        let request = Request::put(path)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(header::CONTENT_TYPE, BUNDLE_MEDIA_TYPE)
            .body(Body::from(bytes))
            .expect("a valid request");
        let answer = self.send(request).await;
        (answer.status, answer.body)
    }

    /// Submits a bundle under its own report ID.
    pub async fn submit(&self, bundle: &Bundle) -> (StatusCode, Vec<u8>) {
        self.put(&submit_path(bundle.manifest().report_id), bundle.encode())
            .await
    }

    /// Sends an admin request with a bearer token, and an optional JSON
    /// body.
    pub async fn admin(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        json: Option<serde_json::Value>,
    ) -> Answer {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match json {
            Some(json) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        self.send(builder.body(body).expect("a valid request"))
            .await
    }

    /// Returns the count of stored bug reports.
    pub async fn report_count(&self) -> Result<i64> {
        let db = self.pool.get().await?;
        Ok(db
            .client()
            .query_one("SELECT count(*) FROM bug_reports", &[])
            .await?
            .get(0))
    }

    /// Count stored parts without reading their contents.
    pub async fn part_count(&self) -> Result<i64> {
        let db = self.pool.get().await?;
        Ok(db
            .client()
            .query_one("SELECT count(*) FROM bug_report_parts", &[])
            .await?
            .get(0))
    }
}

/// Runs a test on a fresh database with the pinpoint schema.
pub async fn run<F, Fut>(limits: SubmitLimits, test: F)
where
    F: FnOnce(Stack) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    with_fresh_db(
        FreshDbConfig::default(),
        |_| async { Ok(()) },
        |fresh| async move { test(Stack::new(fresh.pool().clone(), limits).await?).await },
    )
    .await
    .expect("the test database runs");
}
