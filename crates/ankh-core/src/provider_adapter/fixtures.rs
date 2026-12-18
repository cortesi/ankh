//! Loopback-only OAuth servers with ephemeral credentials for offline
//! integration tests.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der},
    rsa::{KeyPair, KeySize},
};
use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Redirect,
    routing::{get, post},
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, get_current_timestamp, jwk::Jwk};
use oauth2::{AuthUrl, PkceCodeChallenge, PkceCodeVerifier};
use pkcs8::PrivateKeyInfo;
use reqwest::Url;
use serde_json::{Value, json};
use tokio::{net::TcpListener, task::JoinHandle};
use uuid::Uuid;

use super::Adapter;

/// One isolated server per scenario. Dropping this handle stops both providers.
pub struct Fixture {
    /// Ephemeral loopback origin.
    origin: String,
    /// Shared callback registry and provider state.
    shared: Shared,
    /// Server lifetime.
    server: JoinHandle<()>,
}

/// Handlers hold the lock only during synchronous operations.
type Shared = Arc<Mutex<Server>>;

/// Ephemeral credentials, one-use codes and test identity.
struct Server {
    /// Per-adapter registration.
    clients: HashMap<String, (String, String)>,
    /// Authorization codes bound to their request and user.
    codes: HashMap<String, (Params, Value)>,
    /// Access tokens for one profile fetch.
    tokens: HashMap<String, Value>,
    /// Account to authorize on the next request.
    user: Value,
    /// Current RSA signing material.
    key: SigningKey,
}

/// Query and form fields in the simulated exchange.
type Params = HashMap<String, String>;

/// Ephemeral keypair. Never read or write private material on disk.
struct SigningKey {
    /// Private signing key.
    signing: EncodingKey,
    /// Public verification key.
    public: Jwk,
}

impl SigningKey {
    /// Build an isolated signing identity.
    fn generate() -> Self {
        let pair = KeyPair::generate(KeySize::Rsa2048).expect("test key generation");
        let der: Pkcs8V1Der<'_> = pair.as_der().expect("test key encoding");
        let info = PrivateKeyInfo::try_from(der.as_ref()).expect("PKCS#8 test key");
        let signing = EncodingKey::from_rsa_der(info.private_key);
        let mut public = Jwk::from_encoding_key(&signing, Algorithm::RS256).expect("test JWK");
        public.common.key_id = Some(Uuid::new_v4().to_string());
        Self { signing, public }
    }

    /// Sign the serialized fixture claims.
    fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid.clone_from(&self.public.common.key_id);
        encode(&header, claims, &self.signing).expect("test token signing")
    }
}

impl Fixture {
    /// Bind to an unused local port before returning.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local test fixture");
        let origin = format!("http://{}", listener.local_addr().expect("bound fixture"));
        let shared = Arc::new(Mutex::new(Server {
            clients: HashMap::new(),
            codes: HashMap::new(),
            tokens: HashMap::new(),
            user: json!({"sub":"12345","login":"tester","email":null}),
            key: SigningKey::generate(),
        }));
        let app = Router::new()
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/user", get(user))
            .route("/keys", get(keys))
            .with_state(shared.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("local fixture server");
        });
        Self {
            origin,
            shared,
            server,
        }
    }

    /// Register a fresh synthetic client. The redirect must point at a test
    /// site.
    pub fn adapter(&self, provider: &str, site: &str) -> Adapter {
        let id = Uuid::new_v4().to_string();
        let secret = Uuid::new_v4().to_string();
        let mut adapter = Adapter::new(provider, &id, &secret, site).expect("test configuration");
        adapter.oauth = adapter.oauth.set_auth_uri(
            AuthUrl::new(format!("{}/authorize", self.origin)).expect("fixture origin"),
        );
        adapter.token = format!("{}/token", self.origin);
        let path = if provider == "google" { "keys" } else { "user" };
        adapter.verification = format!("{}/{path}", self.origin);
        self.shared
            .lock()
            .expect("test state")
            .clients
            .insert(id, (secret, adapter.callback().to_owned()));
        adapter
    }

    /// Select a user before opening the authorization URL. GitHub needs a
    /// numeric ID.
    pub fn set_user(&self, subject: &str, email: Option<&str>, username: &str) {
        self.shared.lock().expect("test state").user =
            json!({"sub":subject, "email":email, "login":username});
    }

    /// Replace the current signing key and remove the old key from the
    /// published set.
    pub fn rotate(&self) {
        let key = SigningKey::generate();
        self.shared.lock().expect("test state").key = key;
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Simulate consent only for a previously registered callback.
async fn authorize(
    State(shared): State<Shared>,
    Query(query): Query<Params>,
) -> Result<Redirect, StatusCode> {
    let invalid = StatusCode::BAD_REQUEST;
    let mut server = shared.lock().expect("test state");
    let (_, redirect) = server
        .clients
        .get(query.get("client_id").ok_or(invalid)?)
        .ok_or(invalid)?;
    if query.get("redirect_uri") != Some(redirect)
        || query.get("code_challenge_method").map(String::as_str) != Some("S256")
        || query.get("response_type").map(String::as_str) != Some("code")
    {
        return Err(invalid);
    }
    let mut callback = Url::parse(redirect).map_err(|_| invalid)?;
    let code = Uuid::new_v4().to_string();
    callback
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", query.get("state").ok_or(invalid)?);
    let user = server.user.clone();
    server.codes.insert(code, (query, user));
    Ok(Redirect::to(callback.as_str()))
}

/// Verify client credentials, redirect and S256 verifier before issuing a
/// token.
async fn token(
    State(shared): State<Shared>,
    Form(form): Form<Params>,
) -> Result<Json<Value>, StatusCode> {
    let invalid = StatusCode::BAD_REQUEST;
    let mut server = shared.lock().expect("test state");
    let (query, user) = server
        .codes
        .remove(form.get("code").ok_or(invalid)?)
        .ok_or(invalid)?;
    let client = query.get("client_id").ok_or(invalid)?;
    let (secret, redirect) = server.clients.get(client).ok_or(invalid)?;
    let verifier = form.get("code_verifier").ok_or(invalid)?;
    if !(43..=128).contains(&verifier.len())
        || form.get("client_id") != Some(client)
        || form.get("client_secret") != Some(secret)
        || form.get("redirect_uri") != Some(redirect)
        || form.get("grant_type").map(String::as_str) != Some("authorization_code")
    {
        return Err(invalid);
    }
    let challenge =
        PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(verifier.clone()));
    if query.get("code_challenge").map(String::as_str) != Some(challenge.as_str()) {
        return Err(invalid);
    }
    if redirect.ends_with("/google/callback") {
        let claims = json!({"sub":user["sub"], "email":user["email"], "aud":client, "azp":client, "nonce":query.get("nonce"), "iss":"https://accounts.google.com", "exp":get_current_timestamp()+300});
        return Ok(Json(json!({"id_token":server.key.sign(&claims)})));
    }
    let access = Uuid::new_v4().to_string();
    server.tokens.insert(access.clone(), user);
    Ok(Json(
        json!({"access_token":access,"token_type":"bearer","scope":""}),
    ))
}

/// Publish only public RSA key components.
async fn keys(State(shared): State<Shared>) -> Json<Value> {
    Json(json!({"keys":[shared.lock().expect("test state").key.public]}))
}

/// Require the access token from this exchange to read the GitHub account.
async fn user(State(shared): State<Shared>, headers: HeaderMap) -> Result<Json<Value>, StatusCode> {
    let invalid = StatusCode::UNAUTHORIZED;
    let bearer = headers
        .get("authorization")
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.strip_prefix("Bearer "))
        .ok_or(invalid)?;
    let user = shared
        .lock()
        .expect("test state")
        .tokens
        .remove(bearer)
        .ok_or(invalid)?;
    let id = user["sub"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or(invalid)?;
    Ok(Json(
        json!({"id":id,"email":user["email"],"login":user["login"]}),
    ))
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{get_current_timestamp, jwk::JwkSet};
    use serde_json::json;

    use super::SigningKey;
    use crate::provider_adapter::Adapter;

    #[test]
    fn google_rejects_invalid_claims_and_wrong_signature() {
        let adapter = Adapter::new("google", "client", "secret", "https://example.org").unwrap();
        let key = SigningKey::generate();
        let keys = JwkSet {
            keys: vec![key.public.clone()],
        };
        let claims = json!({"iss":"accounts.google.com","aud":"client","sub":"subject","nonce":"expected","exp":get_current_timestamp()+300});
        assert!(
            adapter
                .verify_google(&key.sign(&claims), "expected", &keys)
                .is_ok()
        );
        for (field, value) in [
            ("iss", json!("invalid.example.org")),
            ("exp", json!(1)),
            ("aud", json!("other")),
            ("aud", json!(["client", "other"])),
            ("azp", json!("other")),
            ("nonce", json!("wrong")),
            ("sub", json!("")),
        ] {
            let mut invalid = claims.clone();
            invalid[field] = value;
            assert!(
                adapter
                    .verify_google(&key.sign(&invalid), "expected", &keys)
                    .is_err(),
                "{field}"
            );
        }
        let mut other = SigningKey::generate();
        other
            .public
            .common
            .key_id
            .clone_from(&key.public.common.key_id);
        assert!(
            adapter
                .verify_google(&other.sign(&claims), "expected", &keys)
                .is_err()
        );
    }
}
