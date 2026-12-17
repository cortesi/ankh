//! Validate the installed routes and authorization decisions from the same
//! definition.
use ankh_core::ProductChange;
use ankh_db::{UserRef, test_support::with_fresh_db};
use ankh_mail::{MailBranding, MailCatalog, PublicBaseUrl, RecordingMailer};
use ankh_testdata::{BOB_SESSION_TOKEN, DEFAULT_ORG, SESSION_TTL, seed_identities};
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request as HttpRequest},
    routing::get,
};
use serde_json::Value;
use tower::ServiceExt;

use super::*;
use crate::{RequireActiveUser, RequireReleasedUser, RequireSession};

const ORIGIN: &str = "http://127.0.0.1:52700";

fn mail() -> MailState {
    MailState::new(
        RecordingMailer::new(),
        MailCatalog::shared(),
        MailBranding::new(
            "Example",
            PublicBaseUrl::new(ORIGIN).unwrap(),
            "no-reply@example.test",
            "support@example.test",
        ),
    )
}

async fn request(app: &Router, method: Method, path: &str, session: &str) -> Response {
    app.clone()
        .oneshot(
            HttpRequest::builder()
                .method(method)
                .uri(path)
                .header("origin", ORIGIN)
                .header("cookie", format!("session={session}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn json(response: Response) -> Value {
    let body = to_bytes(response.into_body(), 16384).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn startup_rejects_invalid_product_definitions() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let build = |builder: AnkhBuilder| builder.build(fresh.pool().clone(), mail());
        assert!(matches!(
            build(Ankh::builder("demo")).await,
            Err(BuildError::Setting("production HTTPS and Secure cookie"))
        ));
        let mut config = AnkhWebConfig::default();
        config.cookie.session_cookie_name = "my session".to_owned();
        assert!(matches!(
            build(Ankh::builder("demo").development().config(config)).await,
            Err(BuildError::Setting("cookie name"))
        ));
        assert!(matches!(
            build(
                Ankh::builder("demo")
                    .development()
                    .adapter(DefaultAdapter, &[Kind::Edge])
            )
            .await,
            Err(BuildError::MissingHandler(Kind::Edge))
        ));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn capabilities_follow_installed_routes() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        for (organizations, manage, accept) in [
            (Organizations::Enabled, true, true),
            (Organizations::AcceptOnly, false, true),
            (Organizations::Disabled, false, false),
        ] {
            let Ankh { router, state } = Ankh::builder("example")
                .development()
                .config(AnkhWebConfig {
                    organizations,
                    product_release: true,
                    ..AnkhWebConfig::default()
                })
                .build(fresh.pool().clone(), mail())
                .await
                .unwrap();
            let app = router.layer(Extension(state));
            let public =
                json(request(&app, Method::GET, "/api/v1/auth/capabilities", "").await).await;
            assert_eq!(public["organizations"], manage);
            assert_eq!(public["org_invites"], accept);
            assert_eq!(public["reports"], false);
            assert!(public.get("product").is_none());
            assert!(public.get("release").is_none());
            for (method, path, expected) in [
                (Method::GET, "/api/v1/orgs", if manage { 401 } else { 404 }),
                (
                    Method::GET,
                    "/api/v1/org-invites/invalid",
                    if accept { 400 } else { 404 },
                ),
                (Method::GET, "/admin/v1/orgs/invalid/invites", 401),
                (
                    Method::POST,
                    "/admin/v1/orgs/invalid/invites",
                    if manage { 401 } else { 405 },
                ),
                (Method::POST, "/admin/v1/users/release", 405),
                (Method::GET, "/api/v1/auth/signup-answer", 404),
                (Method::POST, "/api/v1/device/login", 404),
                (Method::POST, "/api/v1/device-sessions", 405),
                (Method::GET, "/dev/assume/alice", 404),
            ] {
                assert_eq!(
                    request(&app, method, path, "").await.status().as_u16(),
                    expected,
                    "{organizations:?} {path}"
                );
            }
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn session_rules_cover_every_standing_and_suspension() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let Ankh { router, state } = Ankh::builder("example")
            .development()
            .build(fresh.pool().clone(), mail())
            .await
            .unwrap();
        let app = router
            .route("/signed", get(|_: RequireSession| async {}))
            .route("/released", get(|_: RequireReleasedUser| async {}))
            .route("/active", get(|_: RequireActiveUser| async {}))
            .layer(Extension(state))
            .layer(middleware::from_fn(crate::trace_request));
        for (name, verified, held) in [
            ("first", false, false),
            ("second", true, false),
            ("third", false, true),
            ("fourth", true, true),
        ] {
            let email = format!("{name}@example.test");
            let session = {
                let mut db = fresh.get().await?;
                db.add_user_without_password(name, &email).await?;
                if verified {
                    db.mark_email_verified(&email).await?;
                }
                if held {
                    db.set_user_waitlisted(&email, true).await?;
                }
                db.create_session(&email, SESSION_TTL).await?
            };
            let cases = [
                ("/signed", 200),
                ("/released", if held { 403 } else { 200 }),
                ("/active", if held || !verified { 403 } else { 200 }),
                ("/admin/v1/capabilities", 401),
            ];
            for (path, expected) in cases {
                let response = request(&app, Method::GET, path, &session).await;
                assert_eq!(response.status().as_u16(), expected, "{name} {path}");
                if expected == 403 {
                    let id = response.headers()["x-request-id"]
                        .to_str()
                        .unwrap()
                        .to_owned();
                    let body = json(response).await;
                    assert_eq!(body["request_id"], id);
                    assert!(body["refusal"]["state"].is_string());
                }
            }
            fresh
                .get()
                .await?
                .suspend_user(UserRef::Email(&email), chrono::Utc::now())
                .await
                .unwrap();
            for (path, _) in cases {
                assert_eq!(
                    request(&app, Method::GET, path, &session)
                        .await
                        .status()
                        .as_u16(),
                    401,
                    "{name} {path}"
                );
            }
        }
        Ok(())
    })
    .await
}

struct RejectRemoval;

#[async_trait::async_trait]
impl ProductAdapter for RejectRemoval {
    async fn apply(
        &self,
        _: &tokio_postgres::Transaction<'_>,
        change: ProductChange<'_>,
    ) -> Result<(), String> {
        assert!(matches!(change, ProductChange::MemberRemoved { .. }));
        Err("worker queue unavailable".to_owned())
    }
}

#[tokio::test]
async fn failed_product_cleanup_rolls_back_membership_removal() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let Ankh { state, .. } = Ankh::builder("example")
            .development()
            .adapter(RejectRemoval, &[])
            .build(fresh.pool().clone(), mail())
            .await
            .unwrap();
        let (session, org) = {
            let db = fresh.get().await?;
            (
                db.get_session(BOB_SESSION_TOKEN).await?,
                db.get_org_by_name(DEFAULT_ORG.name).await?.id,
            )
        };
        assert!(matches!(
            state
                .accounts()
                .remove_member(&session, org, session.user_id)
                .await,
            Err(ankh_core::Error::Product)
        ));
        fresh
            .get()
            .await?
            .get_org_member(org, session.user_id)
            .await?;
        Ok(())
    })
    .await
}
