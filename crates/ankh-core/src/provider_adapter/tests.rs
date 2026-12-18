//! Real redirects, exchanges, signing keys and provider profiles over loopback.

use std::collections::HashMap;

use reqwest::{Client, Url, header::LOCATION, redirect::Policy};

use super::{Adapter, AdapterError, fixtures::Fixture, new_verifier};

/// Loopback origin with a distinct local port.
const SITE: &str = "http://127.0.0.1:52700";

#[test]
fn registered_callbacks() {
    for origin in [
        SITE,
        "http://127.0.0.1:52800",
        "https://restlessmurmur.com",
        "https://verber.ai",
    ] {
        for provider in ["google", "github"] {
            let adapter = Adapter::new(provider, "fixture", "fixture", origin).unwrap();
            assert_eq!(
                adapter.callback(),
                format!("{origin}/api/v1/auth/providers/{provider}/callback")
            );
        }
    }
}

/// Follow one authorization step without visiting an external service.
async fn authorize(adapter: &Adapter, verifier: &str) -> String {
    let url = Url::parse(&adapter.authorize_url("state", verifier, "nonce")).unwrap();
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params["redirect_uri"], adapter.callback());
    assert!(!params.contains_key("client_secret"));
    assert!(!params.contains_key("code_verifier"));
    if adapter.provider() == "google" {
        assert_eq!(params["scope"], "openid email");
        assert_eq!(params["nonce"], "nonce");
    } else {
        assert!(!params.contains_key("scope"));
        assert!(!params.contains_key("nonce"));
    }
    let response = Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();
    let callback = Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap();
    let callback_params: HashMap<_, _> = callback.query_pairs().into_owned().collect();
    assert_eq!(callback_params["state"], "state");
    callback_params["code"].clone()
}

#[test]
fn reject_invalid_registration() {
    for origin in [
        "http://site.test",
        "https://site.test/callback",
        "https://example.com@site.test",
        "https://site.test?x=1",
    ] {
        assert!(Adapter::new("google", "id", "secret", origin).is_err());
    }
    assert!(Adapter::new("google", "", "secret", SITE).is_err());
    assert!(Adapter::new("github", "id", "", SITE).is_err());
    assert!(Adapter::new("unknown", "id", "secret", SITE).is_err());
}

#[tokio::test]
async fn real_exchanges_reject_wrong_verifier_client_and_replay() {
    let fixture = Fixture::start().await;
    for provider in ["google", "github"] {
        let adapter = fixture.adapter(provider, SITE);
        let verifier = new_verifier();
        let code = authorize(&adapter, &verifier).await;
        assert!(matches!(
            adapter.exchange(&code, &new_verifier(), "nonce").await,
            Err(AdapterError::Rejected)
        ));
        let code = authorize(&adapter, &verifier).await;
        let other = fixture.adapter(provider, SITE);
        assert!(matches!(
            other.exchange(&code, &verifier, "nonce").await,
            Err(AdapterError::Rejected)
        ));
        let code = authorize(&adapter, &verifier).await;
        let identity = adapter.exchange(&code, &verifier, "nonce").await.unwrap();
        assert_eq!(identity.authority, provider);
        assert_eq!(identity.subject, "12345");
        assert!(identity.email.is_none());
        assert!(matches!(
            adapter.exchange(&code, &verifier, "nonce").await,
            Err(AdapterError::Rejected)
        ));
    }
}

#[tokio::test]
async fn github_renames_and_hidden_email_preserve_numeric_identity() {
    let fixture = Fixture::start().await;
    let adapter = fixture.adapter("github", SITE);
    for (login, email) in [("first", Some("a@example.org")), ("second", None)] {
        fixture.set_user("91234567890123456", email, login);
        let verifier = new_verifier();
        let code = authorize(&adapter, &verifier).await;
        let identity = adapter.exchange(&code, &verifier, "nonce").await.unwrap();
        assert_eq!(identity.subject, "91234567890123456");
        assert_eq!(identity.username.as_deref(), Some(login));
        assert_eq!(identity.email.as_deref(), email);
    }
}

#[tokio::test]
async fn google_checks_nonce_and_follows_key_rotation() {
    let fixture = Fixture::start().await;
    let adapter = fixture.adapter("google", SITE);
    fixture.set_user("UserCase123", Some("hint@example.org"), "ignored");
    let verifier = new_verifier();
    let code = authorize(&adapter, &verifier).await;
    assert!(matches!(
        adapter.exchange(&code, &verifier, "other").await,
        Err(AdapterError::Rejected)
    ));
    for _ in 0..2 {
        let code = authorize(&adapter, &verifier).await;
        let identity = adapter.exchange(&code, &verifier, "nonce").await.unwrap();
        assert_eq!(identity.subject, "UserCase123");
        assert_eq!(identity.email.as_deref(), Some("hint@example.org"));
        assert!(identity.username.is_none());
        fixture.rotate();
    }
}
