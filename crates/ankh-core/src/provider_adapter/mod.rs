//! Server-side provider exchange. Only the durable identity and display hints
//! leave this module.

use std::time::Duration;

use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{JwkSet, KeyAlgorithm, PublicKeyUse},
};
use oauth2::{
    AuthUrl, ClientId, CsrfToken, EndpointSet, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    Scope, basic::BasicClient,
};
use reqwest::{Client, RequestBuilder, Url, header::ACCEPT, redirect::Policy};
use serde::{Deserialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::time::timeout;

#[cfg(any(test, feature = "provider-fixtures"))]
pub mod fixtures;
#[cfg(test)]
mod tests;

/// Errors never include request URLs, raw responses or credentials.
#[derive(Debug, Error)]
pub enum AdapterError {
    /// Invalid registration or callback origin.
    #[error("invalid provider registration")]
    Configuration,
    /// No usable response within the exchange deadline.
    #[error("provider unavailable")]
    Unavailable,
    /// The provider declined the request or the identity failed validation.
    #[error("provider verification failed")]
    Rejected,
}

/// A successful exchange. Treat optional profile fields only as suggestions.
pub(super) struct VerifiedIdentity {
    /// Stable authority independent of the client registration.
    pub(super) authority: String,
    /// Case-sensitive provider account identifier.
    pub(super) subject: String,
    /// Optional contact hint.
    pub(super) email: Option<String>,
    /// Optional username hint.
    pub(super) username: Option<String>,
}

/// A single registration. Endpoint selection is fixed independently of the user
/// agent.
#[derive(Clone)]
pub struct Adapter {
    /// The directory key shared across client rotations.
    provider: &'static str,
    /// Application ID used to bind pending requests.
    id: String,
    /// Confidential credential used only at the token endpoint.
    secret: String,
    /// Exact redirect URI.
    redirect: String,
    /// Authorization endpoint and OAuth client metadata.
    oauth: BasicClient<EndpointSet>,
    /// Token endpoint.
    token: String,
    /// JWKS or GitHub profile endpoint.
    verification: String,
    /// Redirects are disabled, including for bearer-authenticated requests.
    http: Client,
}

/// Generate the secret half of an S256 challenge for a single transaction.
pub(super) fn new_verifier() -> String {
    PkceCodeChallenge::new_random_sha256().1.secret().clone()
}

impl Adapter {
    /// Create a registration for an HTTPS origin or a local development origin.
    pub fn new(
        provider: &str,
        client_id: &str,
        client_secret: &str,
        origin: &str,
    ) -> Result<Self, AdapterError> {
        let (provider, authorize, token, verification) = match provider {
            "google" => (
                "google",
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
                "https://www.googleapis.com/oauth2/v3/certs",
            ),
            "github" => (
                "github",
                "https://github.com/login/oauth/authorize",
                "https://github.com/login/oauth/access_token",
                "https://api.github.com/user",
            ),
            _ => return Err(AdapterError::Configuration),
        };
        let url = Url::parse(origin).map_err(|_| AdapterError::Configuration)?;
        if url.origin().ascii_serialization() != origin.strip_suffix('/').unwrap_or(origin)
            || !(url.scheme() == "https"
                || url.scheme() == "http"
                    && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
            || [client_id, client_secret]
                .iter()
                .any(|value| value.is_empty() || value.contains(char::is_whitespace))
        {
            return Err(AdapterError::Configuration);
        }
        let redirect = format!(
            "{}/api/v1/auth/providers/{provider}/callback",
            url.origin().ascii_serialization()
        );
        let oauth = BasicClient::new(ClientId::new(client_id.to_owned()))
            .set_auth_uri(
                AuthUrl::new(authorize.to_owned()).map_err(|_| AdapterError::Configuration)?,
            )
            .set_redirect_uri(
                RedirectUrl::new(redirect.clone()).map_err(|_| AdapterError::Configuration)?,
            );
        let http = Client::builder()
            .user_agent("Ankh-Sign-In")
            .redirect(Policy::none())
            .timeout(Duration::from_secs(6))
            .build()
            .map_err(|_| AdapterError::Configuration)?;
        Ok(Self {
            provider,
            id: client_id.to_owned(),
            secret: client_secret.to_owned(),
            redirect,
            oauth,
            token: token.to_owned(),
            verification: verification.to_owned(),
            http,
        })
    }

    /// Canonical provider name.
    pub fn provider(&self) -> &'static str {
        self.provider
    }

    /// Registration ID to bind to pending requests.
    pub fn client_id(&self) -> &str {
        &self.id
    }

    /// Registered redirect URI.
    pub fn callback(&self) -> &str {
        &self.redirect
    }

    /// Build a redirect for an Ankh-generated state, PKCE verifier and nonce.
    pub(super) fn authorize_url(&self, state: &str, verifier: &str, nonce: &str) -> String {
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(
            verifier.to_owned(),
        ));
        let mut request = self
            .oauth
            .authorize_url(|| CsrfToken::new(state.to_owned()))
            .set_pkce_challenge(challenge);
        if self.provider == "google" {
            request = request
                .add_scope(Scope::new("openid".into()))
                .add_scope(Scope::new("email".into()))
                .add_extra_param("nonce", nonce);
        }
        request.url().0.to_string()
    }

    /// Exchange a consumed code with its stored verifier and nonce.
    pub(super) async fn exchange(
        &self,
        code: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<VerifiedIdentity, AdapterError> {
        if code.is_empty()
            || !(43..=128).contains(&verifier.len())
            || (self.provider == "google" && nonce.is_empty())
        {
            return Err(AdapterError::Rejected);
        }
        timeout(Duration::from_secs(10), async {
            let token = self.http.post(&self.token).form(&[
                ("grant_type", "authorization_code"),
                ("client_id", self.id.as_str()),
                ("client_secret", self.secret.as_str()),
                ("redirect_uri", self.callback()),
                ("code", code),
                ("code_verifier", verifier),
            ]);
            if self.provider == "google" {
                let response: GoogleToken = receive(token).await?;
                let keys: JwkSet = receive(self.http.get(&self.verification)).await?;
                self.verify_google(&response.id_token, nonce, &keys)
            } else {
                let response: GithubToken = receive(token).await?;
                if !response.scope.trim().is_empty()
                    || response.access_token.is_empty()
                    || !response.token_type.eq_ignore_ascii_case("bearer")
                {
                    return Err(AdapterError::Rejected);
                }
                let user: GithubUser = receive(
                    self.http
                        .get(&self.verification)
                        .bearer_auth(response.access_token),
                )
                .await?;
                if user.id == 0 {
                    return Err(AdapterError::Rejected);
                }
                Ok(VerifiedIdentity {
                    authority: self.provider.into(),
                    subject: user.id.to_string(),
                    email: user.email,
                    username: Some(user.login),
                })
            }
        })
        .await
        .map_err(|_| AdapterError::Unavailable)?
    }

    /// A web client has one audience. Reject tokens issued for multiple
    /// clients.
    fn verify_google(
        &self,
        token: &str,
        nonce: &str,
        keys: &JwkSet,
    ) -> Result<VerifiedIdentity, AdapterError> {
        let header = decode_header(token).map_err(|_| AdapterError::Rejected)?;
        let kid = header.kid.ok_or(AdapterError::Rejected)?;
        let jwk = keys.find(&kid).ok_or(AdapterError::Rejected)?;
        if kid.is_empty()
            || header.alg != Algorithm::RS256
            || !matches!(
                jwk.common.public_key_use,
                Some(PublicKeyUse::Signature) | None
            )
            || !matches!(jwk.common.key_algorithm, Some(KeyAlgorithm::RS256) | None)
        {
            return Err(AdapterError::Rejected);
        }
        let key = DecodingKey::from_jwk(jwk).map_err(|_| AdapterError::Rejected)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_required_spec_claims(&["exp", "aud", "iss", "sub"]);
        validation.set_audience(&[self.client_id()]);
        validation.set_issuer(&["accounts.google.com", "https://accounts.google.com"]);
        validation.leeway = 0;
        validation.validate_nbf = true;
        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(|_| AdapterError::Rejected)?
            .claims;
        if claims.nonce != nonce
            || claims.aud != self.id
            || claims.azp.as_ref().is_some_and(|id| id != &self.id)
            || claims.sub.trim().is_empty()
            || claims.sub.len() > 255
        {
            return Err(AdapterError::Rejected);
        }
        Ok(VerifiedIdentity {
            authority: self.provider.into(),
            subject: claims.sub,
            email: claims.email,
            username: None,
        })
    }
}

/// Bound each response even when the peer omits Content-Length.
async fn receive<T: DeserializeOwned>(request: RequestBuilder) -> Result<T, AdapterError> {
    let mut response = request
        .header(ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| AdapterError::Unavailable)?;
    if response.status().is_server_error() {
        return Err(AdapterError::Unavailable);
    }
    if !response.status().is_success() {
        return Err(AdapterError::Rejected);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| AdapterError::Unavailable)?
    {
        if body.len() + chunk.len() > 128 * 1024 {
            return Err(AdapterError::Rejected);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| AdapterError::Rejected)
}

/// Only the ID token is needed.
#[derive(Deserialize)]
struct GoogleToken {
    /// Signed user assertion.
    id_token: String,
}

/// Additional OpenID Connect checks beyond registered JWT claims.
#[derive(Deserialize)]
struct Claims {
    /// Single web client.
    aud: String,
    /// Authorized party, when present.
    azp: Option<String>,
    /// Exact browser challenge.
    nonce: String,
    /// Stable ID.
    sub: String,
    /// Optional editable contact suggestion.
    email: Option<String>,
}

/// GitHub token response for a dedicated login app.
#[derive(Deserialize)]
struct GithubToken {
    /// Short-lived in memory, only for GET /user.
    access_token: String,
    /// Must be bearer.
    token_type: String,
    /// Reject grants for other APIs.
    scope: String,
}

/// Public account data. A private email is absent or null.
#[derive(Deserialize)]
struct GithubUser {
    /// Durable numeric account key.
    id: u64,
    /// Untrusted username suggestion.
    login: String,
    /// Optional contact suggestion.
    email: Option<String>,
}
