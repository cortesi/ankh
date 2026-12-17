//! Browser authorization for native Ankh clients. Hosts own the browser and
//! secret store.

mod callback;
mod error;

use std::{
    net::TcpListener,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ankh_types::{
    DeviceAuthorizationRequest, DevicePlatform, DeviceTokenRequest, DeviceTokenResponse,
    ErrorEnvelope, InactiveState,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
pub use error::Error;
use reqwest::{StatusCode, Url, redirect, retry};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::{runtime, sync::oneshot};

/// A host must never send the bearer to another product, server or profile.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Binding {
    /// Record format. No implicit import of credentials from earlier
    /// applications.
    version: u8,
    /// Host application.
    product: String,
    /// Canonical URL origin.
    origin: String,
    /// Local profile or home.
    profile: String,
}

/// Private device credential. Keep it in the product's secret store.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    /// Stable identity for matching delayed session errors.
    pub session_id: String,
    /// Address confirmed by the server.
    pub email: String,
    /// Device bearer.
    pub token: String,
}

/// A versioned session in the host's store.
#[derive(Serialize, Deserialize)]
struct Record {
    /// Scope of this credential.
    #[serde(flatten)]
    binding: Binding,
    /// Secret payload.
    #[serde(flatten)]
    session: Session,
}

/// Operations for one server and local profile.
#[derive(Clone)]
pub struct Client {
    /// Scope of each saved session.
    binding: Binding,
    /// Redirects must never forward a verifier or bearer to another server.
    http: reqwest::Client,
}

impl Client {
    /// Set the product, absolute origin and local profile. Allow HTTP only on
    /// loopback.
    pub fn new(product: &str, origin: &str, profile: &str) -> Result<Self, Error> {
        let url = Url::parse(origin).map_err(|_| Error::Configuration)?;
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(url.scheme() == "https" || local && url.scheme() == "http")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || product.is_empty()
            || profile.is_empty()
        {
            return Err(Error::Configuration);
        }
        let http = reqwest::Client::builder()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| Error::Start)?;
        Ok(Self {
            binding: Binding {
                version: 2,
                product: product.to_owned(),
                origin: url.origin().ascii_serialization(),
                profile: profile.to_owned(),
            },
            http,
        })
    }

    /// Encode a private session for the host's store.
    pub fn record(&self, session: &Session) -> Result<String, Error> {
        serde_json::to_string(&Record {
            binding: self.binding.clone(),
            session: session.clone(),
        })
        .map_err(|_| Error::Invalid)
    }

    /// Recover a matching credential. Ignore legacy and foreign records.
    #[must_use]
    pub fn restore(&self, text: &str) -> Option<Session> {
        let Record { binding, session } = serde_json::from_str(text).ok()?;
        (binding == self.binding
            && !session.token.is_empty()
            && !session.session_id.is_empty()
            && !session.email.is_empty())
        .then_some(session)
    }

    /// Bind the listener before returning the URL to the host. Use one worker
    /// per attempt so closing the host's session runtime cannot interrupt an
    /// exchange in flight.
    pub fn start(&self, name: &str, platform: DevicePlatform) -> Result<Attempt, Error> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| Error::Start)?;
        listener.set_nonblocking(true).map_err(|_| Error::Start)?;
        let verifier = random()?;
        let input = DeviceAuthorizationRequest {
            code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            state: random()?,
            redirect_port: listener.local_addr().map_err(|_| Error::Start)?.port(),
            device_name: name.to_owned(),
            platform,
        };
        let mut url = Url::parse(&format!("{}/api/v1/device/authorize", self.binding.origin))
            .map_err(|_| Error::Configuration)?;
        // Reopening the browser must never extend the original deadline.
        let deadline = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Start)?
            + callback::APPROVAL;
        url.query_pairs_mut()
            .append_pair("deadline", &deadline.as_secs().to_string())
            .append_pair("code_challenge", &input.code_challenge)
            .append_pair("state", &input.state)
            .append_pair("redirect_port", &input.redirect_port.to_string())
            .append_pair("device_name", &input.device_name)
            .append_pair("platform", input.platform.as_str());
        let client = self.clone();
        let (sender, result) = oneshot::channel();
        let runtime = runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Error::Start)?;
        thread::Builder::new()
            .name("ankh-device".into())
            .spawn(move || {
                runtime.block_on(client.authorize(listener, input.state, verifier, sender));
            })
            .map_err(|_| Error::Start)?;
        Ok(Attempt { url, result })
    }

    /// Stop on cancellation before the exchange. Once the request leaves, wait
    /// for the result and revoke it unless the receiving account accepts it.
    async fn authorize(
        &self,
        listener: TcpListener,
        state: String,
        verifier: String,
        mut sender: oneshot::Sender<Result<Issued, Error>>,
    ) {
        let code = tokio::select! {
            biased;
            () = sender.closed() => return,
            result = callback::wait(listener, &state) => result,
        };
        let answer = match code {
            Ok(code) => {
                self.exchange(DeviceTokenRequest {
                    code,
                    code_verifier: verifier,
                })
                .await
            }
            Err(error) => Err(error),
        };
        match answer {
            Ok(session) => {
                let token = session.token.clone();
                let (accept, accepted) = oneshot::channel();
                if sender.send(Ok(Issued { session, accept })).is_err() || accepted.await.is_err() {
                    let _revoked = self.sign_out(&token).await;
                }
            }
            Err(error) => {
                let _sent = sender.send(Err(error));
            }
        }
    }

    /// Exchange only on the configured origin.
    async fn exchange(&self, body: DeviceTokenRequest) -> Result<Session, Error> {
        let response = self
            .http
            .post(format!("{}/api/v1/device/token", self.binding.origin))
            .json(&body)
            .send()
            .await
            .map_err(|_| Error::Network)?;
        let status = response.status();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            return Err(Error::Unavailable);
        }
        let bytes = response.bytes().await.map_err(|_| Error::Network)?;
        decode(status.as_u16(), &bytes)
    }

    /// Revoke a captured bearer even after the host has stopped its session
    /// worker.
    pub async fn sign_out(&self, token: &str) -> Result<(), Error> {
        let result = self
            .http
            .delete(format!("{}/api/v1/device/session", self.binding.origin))
            .timeout(Duration::from_secs(5))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| Error::Network)?;
        match result.status() {
            StatusCode::NO_CONTENT | StatusCode::UNAUTHORIZED => Ok(()),
            StatusCode::SERVICE_UNAVAILABLE => Err(Error::Unavailable),
            _ => Err(Error::Refused),
        }
    }
}

/// Decode an exchange response. Never display server-supplied messages or raw
/// bodies.
pub fn decode(status: u16, body: &[u8]) -> Result<Session, Error> {
    match status {
        503 => Err(Error::Unavailable),
        200..=299 => {
            let wire: DeviceTokenResponse =
                serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
            if wire.session_id.is_empty() || wire.account.email.is_empty() || wire.token.is_empty()
            {
                return Err(Error::Invalid);
            }
            Ok(Session {
                session_id: wire.session_id,
                email: wire.account.email,
                token: wire.token,
            })
        }
        429 => Err(Error::RateLimited),
        _ => {
            let response: ErrorEnvelope =
                serde_json::from_slice(body).map_err(|_| Error::Refused)?;
            Err(match response.refusal.map(|refusal| refusal.state) {
                Some(InactiveState::Unverified) => Error::Unverified,
                Some(InactiveState::Waitlisted) => Error::Waitlisted,
                Some(InactiveState::Suspended) => Error::Suspended,
                None if response.error.code == "device_limit" => Error::DeviceLimit,
                None => Error::Refused,
            })
        }
    }
}

/// A fresh PKCE verifier or state with 256 bits of entropy.
fn random() -> Result<String, Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::Start)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// A single sign-in. Dropping it or its completion future cancels the attempt.
pub struct Attempt {
    /// Reusable pending browser request.
    url: Url,
    /// Owned by the caller until cancellation or completion.
    result: oneshot::Receiver<Result<Issued, Error>>,
}

impl Attempt {
    /// Let the host open or reopen this request without logging the URL.
    pub fn open(&self, launch: impl FnOnce(&str) -> bool) -> Result<(), Error> {
        if launch(self.url.as_str()) {
            Ok(())
        } else {
            Err(Error::Browser)
        }
    }

    /// Cancel and discard any late response.
    pub fn cancel(self) {
        drop(self);
    }

    /// Wait for the browser and server. The host still has to accept the
    /// session.
    pub async fn complete(self) -> Result<Issued, Error> {
        self.result.await.map_err(|_| Error::Canceled)?
    }
}

/// The client revokes this session if it is discarded before acceptance.
pub struct Issued {
    /// Device credential for storage.
    session: Session,
    /// Acknowledgement to stop cleanup.
    accept: oneshot::Sender<()>,
}

impl Issued {
    /// Inspect a session before saving it.
    #[must_use]
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Transfer ownership to the host.
    #[must_use]
    pub fn accept(self) -> Session {
        let _sent = self.accept.send(());
        self.session
    }
}

#[cfg(test)]
mod tests;
