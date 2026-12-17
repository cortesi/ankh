//! Exercise the native protocol against a private loopback server.

use std::collections::HashMap;

use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use super::*;

/// Test origin and native client.
async fn server() -> (TcpListener, Client) {
    let server = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let client = Client::new("player", &origin, "home").unwrap();
    (server, client)
}

/// Read one request without adding a server framework to the client crate.
async fn request(server: &TcpListener, route: &str) -> (TcpStream, String, Vec<u8>) {
    let (stream, _) = server.accept().await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert!(reader.read_line(&mut headers).await.unwrap() > 0);
    }
    assert!(headers.starts_with(route));
    let length = headers
        .to_lowercase()
        .lines()
        .find_map(|line| line.strip_prefix("content-length: ")?.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await.unwrap();
    (reader.into_inner(), headers, body)
}

/// Send a response and force the next operation onto a fresh connection.
async fn answer(mut stream: TcpStream, status: &str, body: &str) {
    let reply = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(reply.as_bytes()).await.unwrap();
}

/// The authorization server returns a fresh one-time code in the browser.
async fn callback(client: &Client) -> (Attempt, String, String) {
    let attempt = client.start("Player", DevicePlatform::Linux).unwrap();
    let url = &attempt.url;
    assert_eq!(url.path(), "/api/v1/device/authorize");
    let fields: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(fields["platform"], "linux");
    assert_eq!(fields["device_name"], "Player");
    let code = random().unwrap();
    let state = &fields["state"];
    let base = format!("http://127.0.0.1:{}", fields["redirect_port"]);
    for path in [
        "/favicon.ico".to_owned(),
        format!("/callback?state=x&code={code}"),
        format!("/callback?state={state}&state={state}&code={code}"),
        format!("/callback?state={state}&code=bad"),
        format!("/callback?state={state}&code={code}&error=access_denied"),
        format!("/callback?error=access_denied&code={code}&state={state}"),
        format!("/callback?state={state}&error=access_denied&error=access_denied"),
        format!("/callback?state={state}&error=unknown"),
        "/callback?state=x&error=access_denied".to_owned(),
    ] {
        assert_eq!(
            reqwest::get(format!("{base}{path}"))
                .await
                .unwrap()
                .status(),
            404
        );
    }
    let callback = format!("{base}/callback?state={state}&code={code}");
    let page = reqwest::get(&callback).await.unwrap();
    assert_eq!(page.status(), 200);
    assert!(!page.text().await.unwrap().contains(&code));
    (attempt, fields["code_challenge"].clone(), callback)
}

/// Complete the token exchange with a wire example.
async fn issue(server: &TcpListener, challenge: &str, callback: &str) -> TcpStream {
    let (stream, _, body) = request(server, "POST /api/v1/device/token ").await;
    let data: DeviceTokenRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(data.code_verifier.as_bytes())),
        challenge
    );
    assert!(callback.ends_with(&data.code));
    assert!(!callback.contains(&data.code_verifier));
    stream
}

/// An issued session from an active account.
fn session_body() -> String {
    json!({"token":"secret","session_id":"session","account":{"id":"person","username":"alice","state":"active","email":"alice@example.test"},"device_name":"Player","platform":"linux","expires_at":"2099-01-01T00:00:00Z"}).to_string()
}

/// The server gets only the original bearer.
async fn revoked(server: &TcpListener, status: &str) {
    let (stream, headers, _) = request(server, "DELETE /api/v1/device/session ").await;
    assert!(headers.contains("Bearer secret"));
    answer(stream, status, "").await;
}

/// The listener closes on the first matching callback and the host controls
/// persistence.
#[tokio::test]
async fn sign_in_restore_replay_and_sign_out() {
    let (server, client) = server().await;
    let (attempt, challenge, callback) = callback(&client).await;
    let stream = issue(&server, &challenge, &callback).await;
    assert!(reqwest::get(callback).await.is_err());
    answer(stream, "200 OK", &session_body()).await;
    let session = attempt.complete().await.unwrap().accept();
    let record = client.record(&session).unwrap();
    let restored = client.restore(&record).unwrap();
    assert_eq!(restored.email, "alice@example.test");
    assert_eq!(restored.session_id, "session");
    for status in ["204 No Content", "401 Unauthorized"] {
        let (result, ()) = tokio::join!(client.sign_out(&restored.token), revoked(&server, status));
        result.unwrap();
    }
}

/// A matching cancellation from the website closes the listener without
/// exchanging a grant. A local abort remains a separate outcome.
#[tokio::test]
async fn browser_cancellation_ends_the_attempt() {
    let (origin, client) = server().await;
    let attempt = client.start("Player", DevicePlatform::Linux).unwrap();
    let fields: HashMap<_, _> = attempt.url.query_pairs().into_owned().collect();
    let target = format!(
        "http://127.0.0.1:{}/callback?error=access_denied&state={}",
        fields["redirect_port"], fields["state"]
    );
    let response = reqwest::get(&target).await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.text().await.unwrap().contains("canceled"));
    let answer = timeout(Duration::from_secs(3), attempt.complete())
        .await
        .unwrap();
    assert_eq!(answer.err(), Some(Error::Declined));
    assert!(reqwest::get(target).await.is_err());
    assert!(
        timeout(Duration::from_millis(20), origin.accept())
            .await
            .is_err()
    );
}

/// A canceled exchange must not occupy a device slot, even after the caller is
/// gone.
#[tokio::test]
async fn cancellation_after_exchange_revokes_the_returned_bearer() {
    let (server, client) = server().await;
    let (attempt, challenge, callback) = callback(&client).await;
    let stream = issue(&server, &challenge, &callback).await;
    attempt.cancel();
    answer(stream, "200 OK", &session_body()).await;
    revoked(&server, "204 No Content").await;
}

/// Reopen reuses the proof. Retry starts a fresh attempt.
#[tokio::test]
async fn browser_failure_reopen_and_retry() {
    let (_, client) = server().await;
    let attempt = client.start("Box", DevicePlatform::Macos).unwrap();
    assert_eq!(attempt.open(|_| false), Err(Error::Browser));
    let fields: HashMap<_, _> = attempt.url.query_pairs().into_owned().collect();
    let deadline = fields["deadline"].parse::<u64>().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(deadline > now && deadline <= now + callback::APPROVAL.as_secs());
    let address = attempt.url.to_string();
    attempt.open(|url| url == address).unwrap();
    attempt.cancel();
    let next = client.start("Box", DevicePlatform::Macos).unwrap();
    next.open(|url| url != address).unwrap();
}

/// Reject legacy records, foreign profiles and cleartext remote origins.
#[test]
fn restore_checks_every_binding_and_ignores_legacy_records() {
    let origin = "https://example.test";
    let client = Client::new("box", origin, "home").unwrap();
    let record = client
        .record(&decode(200, session_body().as_bytes()).unwrap())
        .unwrap();
    for (from, to) in [
        ("box", "player"),
        ("example.test", "other.test"),
        ("home", "other"),
        ("\"version\":2", "\"version\":1"),
    ] {
        assert!(client.restore(&record.replace(from, to)).is_none());
    }
    assert!(
        client
            .restore(r#"{"email":"x","token":"secret","session_id":"old"}"#)
            .is_none()
    );
    assert_eq!(decode(503, b"maintenance").err(), Some(Error::Unavailable));
    for url in [
        "http://example.test",
        "https://name:pass@example.test",
        "https://example.test/path",
        "https://example.test#fragment",
    ] {
        assert!(Client::new("box", url, "home").is_err());
    }
}

/// Only the stable account state can reach the UI.
#[test]
fn refusal_suppresses_server_messages() {
    let body = json!({"request_id":"req","error":{"code":"inactive","message":"secret"},"refusal":{"state":"waitlisted","message":"secret"}}).to_string();
    assert_eq!(decode(403, body.as_bytes()).err(), Some(Error::Waitlisted));
    assert_eq!(
        decode(403, br#"{"state":"no_access","message":"secret"}"#).err(),
        Some(Error::Refused)
    );
}

/// Reject a grant that reached the host after its account window closed.
#[tokio::test]
async fn losing_the_host_before_storage_releases_the_slot() {
    let (server, client) = server().await;
    let (attempt, challenge, redirect) = callback(&client).await;
    let stream = issue(&server, &challenge, &redirect).await;
    answer(stream, "200 OK", &session_body()).await;
    let issued = attempt.complete().await.unwrap();
    assert_eq!(issued.session().email, "alice@example.test");
    drop(issued);
    revoked(&server, "204 No Content").await;
}

/// A redirect cannot move the proof or bearer onto a second origin.
#[tokio::test]
async fn redirect_cannot_forward_the_verifier() {
    let (server, client) = server().await;
    let (attempt, challenge, redirect) = callback(&client).await;
    let mut stream = issue(&server, &challenge, &redirect).await;
    stream.write_all(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:1/secret\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    assert_eq!(attempt.complete().await.err(), Some(Error::Refused));
}
