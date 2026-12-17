//! The HTTP transport of the uploads, on a thread for each upload.

use std::{
    sync::mpsc::{self, Receiver, Sender},
    thread,
};

use pinpoint_types::{
    ReportId,
    api::{BUNDLE_MEDIA_TYPE, RefusalCode, SubmitReceipt, SubmitRefusal, submit_path},
};
use ureq::{
    Agent,
    http::{Response, StatusCode},
};

use crate::outbox::{Transport, Upload, UploadOutcome};

/// The HTTP transport: it sends each upload to the submit endpoint of the
/// server on a thread of its own, and returns the outcome through a channel.
///
/// The transport asks the window for a repaint when an upload ends, so that
/// the next frame of the host polls the outcome.
#[derive(Debug)]
pub struct HttpTransport {
    /// The origin of the server, such as `https://verber.ai`.
    base_url: String,
    /// The HTTP agent. Its clones share the connection pool.
    agent: Agent,
    /// The sender of the outcomes, which each upload thread clones.
    sender: Sender<(ReportId, UploadOutcome)>,
    /// The receiver of the outcomes.
    receiver: Receiver<(ReportId, UploadOutcome)>,
    /// The window to repaint when an upload ends.
    repaint: Option<egui::Context>,
}

impl HttpTransport {
    /// Makes a transport for the server at `base_url`. When `repaint` is
    /// given, the transport repaints it after each upload.
    pub fn new(base_url: impl Into<String>, repaint: Option<egui::Context>) -> Self {
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .new_agent();
        let (sender, receiver) = mpsc::channel();
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            agent,
            sender,
            receiver,
            repaint,
        }
    }
}

impl Transport for HttpTransport {
    fn start(&mut self, upload: Upload) {
        let url = format!("{}{}", self.base_url, submit_path(upload.report_id));
        let agent = self.agent.clone();
        let sender = self.sender.clone();
        let repaint = self.repaint.clone();
        thread::spawn(move || {
            let outcome = send(&agent, &url, &upload);
            // The receiver is gone when the host dropped the transport. The
            // server keeps the bug report, and the next start of the host
            // uploads it again under the same report ID.
            drop(sender.send((upload.report_id, outcome)));
            if let Some(repaint) = repaint {
                repaint.request_repaint();
            }
        });
    }

    fn poll(&mut self) -> Option<(ReportId, UploadOutcome)> {
        self.receiver.try_recv().ok()
    }
}

/// Sends one upload, and returns its outcome.
fn send(agent: &Agent, url: &str, upload: &Upload) -> UploadOutcome {
    let response = agent
        .put(url)
        .header("authorization", format!("Bearer {}", upload.token))
        .header("content-type", BUNDLE_MEDIA_TYPE)
        .send(upload.bytes.as_slice());
    match response {
        Ok(response) => outcome(response),
        Err(error) => UploadOutcome::Unreachable(error.to_string()),
    }
}

/// Reads the outcome of a response of the submit endpoint.
fn outcome(mut response: Response<ureq::Body>) -> UploadOutcome {
    let status = response.status();
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        return UploadOutcome::Refused(SubmitRefusal {
            code: RefusalCode::TooLarge,
            message: "The server refused the report size.".into(),
        });
    }
    let body = response.body_mut().read_to_vec().unwrap_or_default();
    if status == StatusCode::UNAUTHORIZED {
        return UploadOutcome::Unauthorized;
    }
    if status.is_success() {
        return serde_json::from_slice::<SubmitReceipt>(&body).map_or_else(
            |error| UploadOutcome::Unreachable(format!("the receipt is not valid: {error}")),
            UploadOutcome::Received,
        );
    }
    match serde_json::from_slice::<SubmitRefusal>(&body) {
        Ok(refusal) if status.is_client_error() => UploadOutcome::Refused(refusal),
        _ => UploadOutcome::Unreachable(format!("the server answered {status}")),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
    };

    use uuid::Uuid;

    use super::*;

    /// Serves one request on a local port with a fixed answer, and returns the
    /// base URL and the thread that returns the request head.
    fn serve(status: &'static str, body: &'static str) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut head = String::new();
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
                head.push_str(&line);
            }
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes).unwrap();
            let mut stream = stream;
            write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            head
        });
        (base, server)
    }

    /// Returns an upload of report 1.
    fn upload() -> Upload {
        Upload {
            report_id: ReportId::from_uuid(Uuid::from_u128(1)),
            token: "secret".into(),
            bytes: b"bundle".to_vec(),
        }
    }

    #[test]
    fn a_receipt_a_refusal_and_a_401_map_to_outcomes() {
        let receipt = r#"{"report_id":"00000000-0000-0000-0000-000000000001","received_at":"2026-12-01T00:00:00Z","manifest_sha256":"aa"}"#;
        let (base, server) = serve("201 Created", receipt);
        let url = format!("{base}{}", submit_path(upload().report_id));
        let agent = HttpTransport::new(base, None).agent;
        let UploadOutcome::Received(got) = send(&agent, &url, &upload()) else {
            panic!("expected a receipt");
        };
        assert_eq!(got.manifest_sha256, "aa");
        let head = server.join().unwrap();
        assert!(head.starts_with("PUT /api/v1/bug-reports/00000000-0000-0000-0000-000000000001 "));
        assert!(
            head.to_ascii_lowercase()
                .contains("authorization: bearer secret")
        );

        let (base, _server) = serve(
            "422 Unprocessable Entity",
            r#"{"code":"part_mismatch","message":"no"}"#,
        );
        let url = format!("{base}{}", submit_path(upload().report_id));
        assert!(matches!(
            send(&agent, &url, &upload()),
            UploadOutcome::Refused(SubmitRefusal { .. })
        ));
        let (base, _server) = serve("413 Payload Too Large", "proxy error");
        let url = format!("{}{}", base, submit_path(upload().report_id));
        assert!(matches!(
            send(&agent, &url, &upload()),
            UploadOutcome::Refused(SubmitRefusal {
                code: RefusalCode::TooLarge,
                ..
            })
        ));
        let (base, _server) = serve("401 Unauthorized", "{}");
        let url = format!("{base}{}", submit_path(upload().report_id));
        assert_eq!(send(&agent, &url, &upload()), UploadOutcome::Unauthorized);
    }

    #[test]
    fn a_closed_port_is_unreachable() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let mut transport = HttpTransport::new(base, None);
        transport.start(upload());
        let (report_id, outcome) = transport.receiver.recv().unwrap();
        assert_eq!(report_id, upload().report_id);
        assert!(matches!(outcome, UploadOutcome::Unreachable(_)));
    }
}
