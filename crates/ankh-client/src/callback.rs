//! Receive exactly one matching browser redirect.

use std::{net, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Url;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::Error;

/// Include the request line and all headers in the limit.
const MAX_REQUEST: usize = 8192;
/// Bound one idle connection as well as the whole attempt.
const CONNECTION: Duration = Duration::from_secs(2);
/// A user may need to sign in and verify their account first.
pub const APPROVAL: Duration = Duration::from_secs(15 * 60);
/// Allow for clock skew and travel time back to the loopback listener.
const WAIT: Duration = Duration::from_secs(APPROVAL.as_secs() + 60);

/// Drop the listener on success, failure, cancellation or timeout.
pub async fn wait(listener: net::TcpListener, state: &str) -> Result<String, Error> {
    let listener = TcpListener::from_std(listener).map_err(|_| Error::Start)?;
    timeout(WAIT, async {
        loop {
            let (mut stream, _) = listener.accept().await.map_err(|_| Error::Network)?;
            if let Ok(Some(result)) = timeout(CONNECTION, receive(&mut stream, state)).await {
                return result;
            }
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Ignore unrelated requests, malformed callbacks and stale state after a
/// retry.
async fn receive(stream: &mut TcpStream, state: &str) -> Option<Result<String, Error>> {
    let mut bytes = [0; MAX_REQUEST];
    let mut used = 0;
    while !bytes[..used].windows(4).any(|w| w == b"\r\n\r\n") {
        let count = stream.read(&mut bytes[used..]).await.ok()?;
        if count == 0 {
            return None;
        }
        used += count;
    }
    let line = str::from_utf8(&bytes[..used]).ok()?.lines().next()?;
    let result = parse(line, state);
    let (status, body) = match &result {
        Some(Ok(_)) => (
            "200 OK",
            "Return to the app to finish signing in. You can close this window.",
        ),
        Some(Err(_)) => ("200 OK", "Sign-in canceled. You can close this window."),
        None => ("404 Not Found", ""),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _sent = stream.write_all(response.as_bytes()).await;
    result
}

/// Match the literal callback path. Permit no duplicate fields or ambiguous
/// targets.
fn parse(line: &str, state: &str) -> Option<Result<String, Error>> {
    let target = line.strip_prefix("GET ")?.strip_suffix(" HTTP/1.1")?;
    if !target.starts_with("/callback?") || target.contains('#') {
        return None;
    }
    let url = Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    let mut matched = false;
    let mut result = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "state" if !matched && value == state => matched = true,
            "code"
                if result.is_none()
                    && URL_SAFE_NO_PAD.decode(value.as_bytes()).ok()?.len() == 32 =>
            {
                result = Some(Ok(value.into_owned()))
            }
            "error" if result.is_none() && value == "access_denied" => {
                result = Some(Err(Error::Declined))
            }
            _ => return None,
        }
    }
    if matched { result } else { None }
}

#[cfg(test)]
mod tests {
    //! Callback limits without waiting on wall time.

    use std::net::TcpListener;

    use super::{Error, wait};

    /// A closed browser never sends the redirect.
    #[tokio::test(start_paused = true)]
    async fn a_missing_callback_expires_and_closes_the_port() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        assert_eq!(wait(listener, "state").await, Err(Error::Timeout));
        let _bound = TcpListener::bind(addr).unwrap();
    }
}
