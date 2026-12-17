#![warn(missing_docs)]
//! Amazon SES delivery for Ankh mail.
//!
//! [`SesMailer`] sends each [`Email`] through the SES v2 `SendEmail` operation.
//! It takes AWS credentials from the default provider chain: the environment,
//! the shared config files, or the container credentials of an ECS task role.

use std::time::Duration;

use ankh_mail::{Email, Error, Mailer, Result, TopicEmail, TopicOutcome};
use aws_config::{BehaviorVersion, SdkConfig};
use aws_sdk_sesv2::{
    Client,
    config::{Region, retry::RetryConfig, timeout::TimeoutConfig},
    error::DisplayErrorContext,
    operation::send_email::SendEmailError,
    types::{Body, Content, Destination, EmailContent, Message, MessageHeader},
};

/// The charset of each subject and body that SES receives.
const CHARSET: &str = "UTF-8";

/// Settings of the SES client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SesConfig {
    /// AWS region of the SES identity, such as `us-east-1`.
    pub region: String,
    /// Endpoint that replaces the regional SES endpoint, such as a local fake
    /// SES.
    pub endpoint_url: Option<String>,
}

impl SesConfig {
    /// Settings for the regional SES endpoint of `region`.
    pub fn new(region: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            endpoint_url: None,
        }
    }
}

/// Mail backend that sends through Amazon SES.
#[derive(Clone, Debug)]
pub struct SesMailer {
    /// The worker owns retries and the attempt deadline.
    client: Client,
}

impl SesMailer {
    /// Build a mailer with credentials from the default AWS provider chain.
    ///
    /// The chain resolves credentials at the first send, so a missing
    /// credential is a [`Error::Delivery`] of that send.
    pub async fn new(config: SesConfig) -> Self {
        let mut loader =
            aws_config::defaults(BehaviorVersion::latest()).region(Region::new(config.region));
        if let Some(endpoint_url) = config.endpoint_url {
            loader = loader.endpoint_url(endpoint_url);
        }
        Self::from_sdk_config(&loader.load().await)
    }

    /// Build a mailer from a loaded AWS configuration.
    fn from_sdk_config(config: &SdkConfig) -> Self {
        Self {
            client: Client::from_conf(
                aws_sdk_sesv2::Config::from(config)
                    .to_builder()
                    .retry_config(RetryConfig::disabled())
                    .timeout_config(
                        TimeoutConfig::builder()
                            .operation_timeout(Duration::from_secs(20))
                            .build(),
                    )
                    .build(),
            ),
        }
    }

    /// Share typed rejections and the one-attempt client across mail classes.
    async fn submit_message(
        &self,
        email: &Email,
        message: Message,
        feedback: Option<&str>,
    ) -> TopicOutcome {
        let result = self
            .client
            .send_email()
            .from_email_address(&email.from)
            .set_feedback_forwarding_email_address(feedback.map(str::to_owned))
            .destination(Destination::builder().to_addresses(&email.to).build())
            .content(EmailContent::builder().simple(message).build())
            .send()
            .await;
        match result {
            Ok(response) => match response.message_id {
                Some(id) if !id.trim().is_empty() => TopicOutcome::Accepted(id),
                _ => TopicOutcome::Uncertain,
            },
            Err(err)
                if err
                    .raw_response()
                    .is_some_and(|r| r.status().is_client_error()) =>
            {
                rejection(err.as_service_error())
            }
            Err(_) => TopicOutcome::Uncertain,
        }
    }
}

impl Mailer for SesMailer {
    async fn send(&self, email: &Email) -> Result<()> {
        let message = simple_message(email, vec![])?;
        self.client
            .send_email()
            .from_email_address(&email.from)
            .destination(Destination::builder().to_addresses(&email.to).build())
            .content(EmailContent::builder().simple(message).build())
            .send()
            .await
            .map_err(|err| Error::Delivery(DisplayErrorContext(&err).to_string()))?;
        Ok(())
    }

    async fn submit(&self, email: &Email) -> TopicOutcome {
        let Ok(message) = simple_message(email, vec![]) else {
            return TopicOutcome::Permanent("InvalidMessage".into());
        };
        self.submit_message(email, message, None).await
    }

    fn topic_transport(&self) -> Option<&'static str> {
        Some("ses")
    }

    async fn send_topic(&self, topic: &TopicEmail) -> TopicOutcome {
        let email = topic.email();
        let Ok(message) = topic_message(topic) else {
            return TopicOutcome::Permanent("InvalidTopicMessage".into());
        };
        self.submit_message(email, message, Some(topic.feedback_address()))
            .await
    }
}

/// Only typed 4xx errors establish rejection. Never persist diagnostic text.
fn rejection(error: Option<&SendEmailError>) -> TopicOutcome {
    let code = match error {
        Some(SendEmailError::TooManyRequestsException(_)) => {
            return TopicOutcome::Temporary("TooManyRequestsException".into());
        }
        Some(SendEmailError::MessageRejected(_)) => "MessageRejected",
        Some(SendEmailError::AccountSuspendedException(_)) => "AccountSuspendedException",
        Some(SendEmailError::BadRequestException(_)) => "BadRequestException",
        Some(SendEmailError::LimitExceededException(_)) => "LimitExceededException",
        Some(SendEmailError::MailFromDomainNotVerifiedException(_)) => {
            "MailFromDomainNotVerifiedException"
        }
        Some(SendEmailError::NotFoundException(_)) => "NotFoundException",
        Some(SendEmailError::SendingPausedException(_)) => "SendingPausedException",
        _ => return TopicOutcome::Uncertain,
    };
    TopicOutcome::Permanent(code.into())
}

/// Check the product addresses even when no list headers apply.
fn topic_message(topic: &TopicEmail) -> Result<Message> {
    if !topic
        .email()
        .from
        .strip_prefix("no-reply@")
        .is_some_and(|domain| topic.feedback_address().strip_prefix("support@") == Some(domain))
    {
        return Err(Error::Delivery("invalid topic branding".into()));
    }
    let headers = topic
        .headers()
        .map(|(name, value)| {
            MessageHeader::builder()
                .name(name)
                .value(value)
                .build()
                .map_err(|err| Error::Delivery(err.to_string()))
        })
        .collect::<Result<Vec<_>>>()?;
    simple_message(topic.email(), headers)
}

/// Keep the account and topic encodings identical except for the list headers.
fn simple_message(email: &Email, headers: Vec<MessageHeader>) -> Result<Message> {
    let mut body = Body::builder().text(content(&email.text_body)?);
    if let Some(html) = &email.html_body {
        body = body.html(content(html)?);
    }
    Ok(Message::builder()
        .set_headers((!headers.is_empty()).then_some(headers))
        .subject(content(&email.subject)?)
        .body(body.build())
        .build())
}

/// Build one UTF-8 content part of a message.
fn content(data: &str) -> Result<Content> {
    Content::builder()
        .data(data)
        .charset(CHARSET)
        .build()
        .map_err(|err| Error::Delivery(err.to_string()))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use ankh_mail::{MailBranding, PublicBaseUrl, render_topic};
    use aws_config::SdkConfig;
    use aws_sdk_sesv2::config::{Credentials, SharedCredentialsProvider};
    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, StatusCode},
        response::{IntoResponse, Response},
        routing::post,
    };
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, BufReader},
        net::TcpListener,
    };

    use super::*;

    /// One request that the fake SES received.
    #[derive(Clone, Debug)]
    struct Received {
        /// The `Authorization` header.
        authorization: String,
        /// The JSON body.
        body: Value,
    }

    /// State of the fake SES.
    #[derive(Clone, Default)]
    struct Fake {
        /// Requests in arrival order.
        received: Arc<Mutex<Vec<Received>>>,
        /// Status and code for a refusal.
        rejection: Option<(StatusCode, &'static str)>,
        /// Simulate an HTTP success without a provider receipt.
        missing_id: bool,
    }

    /// Handle `POST /v2/email/outbound-emails`, the SES v2 `SendEmail` route.
    async fn send_email(State(fake): State<Fake>, headers: HeaderMap, body: String) -> Response {
        let authorization = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let body = serde_json::from_str(&body).expect("SendEmail body is JSON");
        fake.received.lock().expect("fake lock").push(Received {
            authorization,
            body,
        });
        if fake.missing_id {
            return Json(json!({})).into_response();
        }
        if let Some((status, code)) = fake.rejection {
            return (
                status,
                [("x-amzn-errortype", code)],
                Json(json!({"message": "Email address is not verified."})),
            )
                .into_response();
        }
        Json(json!({"MessageId": "fake-message-1"})).into_response()
    }

    /// Start a fake SES on a free local port, and return its endpoint URL.
    async fn start_fake(fake: Fake) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake SES");
        let addr = listener.local_addr().expect("fake SES address");
        let app = Router::new()
            .route("/v2/email/outbound-emails", post(send_email))
            .with_state(fake);
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{addr}")
    }

    /// Build a mailer for the fake SES, with static test credentials.
    fn mailer(endpoint_url: String) -> SesMailer {
        let credentials = Credentials::new("AKIDTEST", "secret", None, None, "test");
        let config = SdkConfig::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .endpoint_url(endpoint_url)
            .credentials_provider(SharedCredentialsProvider::new(credentials))
            .build();
        SesMailer::from_sdk_config(&config)
    }

    /// A message with both bodies.
    fn email() -> Email {
        Email {
            to: "alice@example.com".to_owned(),
            from: "no-reply@example.com".to_owned(),
            subject: "Confirm your address".to_owned(),
            text_body: "Open the link.".to_owned(),
            html_body: Some("<p>Open the link.</p>".to_owned()),
        }
    }

    #[tokio::test]
    async fn sends_a_signed_simple_message() {
        let fake = Fake::default();
        let mailer = mailer(start_fake(fake.clone()).await);

        mailer.send(&email()).await.expect("send succeeds");

        let received = fake.received.lock().expect("fake lock").clone();
        assert_eq!(received.len(), 1);
        assert!(
            received[0]
                .authorization
                .starts_with("AWS4-HMAC-SHA256 Credential=AKIDTEST/"),
            "request is signed: {}",
            received[0].authorization
        );
        assert!(received[0].authorization.contains("/us-east-1/ses/"));
        assert_eq!(
            received[0].body,
            json!({
                "FromEmailAddress": "no-reply@example.com",
                "Destination": {"ToAddresses": ["alice@example.com"]},
                "Content": {"Simple": {
                    "Subject": {"Data": "Confirm your address", "Charset": "UTF-8"},
                    "Body": {
                        "Text": {"Data": "Open the link.", "Charset": "UTF-8"},
                        "Html": {"Data": "<p>Open the link.</p>", "Charset": "UTF-8"}
                    }
                }}
            })
        );
    }

    #[tokio::test]
    async fn omits_the_html_body_when_absent() {
        let fake = Fake::default();
        let mailer = mailer(start_fake(fake.clone()).await);
        let email = Email {
            html_body: None,
            ..email()
        };

        mailer.send(&email).await.expect("send succeeds");

        let received = fake.received.lock().expect("fake lock").clone();
        let body = &received[0].body["Content"]["Simple"]["Body"];
        assert_eq!(
            body,
            &json!({"Text": {"Data": "Open the link.", "Charset": "UTF-8"}})
        );
    }

    #[tokio::test]
    async fn reports_a_refusal_as_a_delivery_error() {
        let fake = Fake {
            rejection: Some((StatusCode::BAD_REQUEST, "MessageRejected")),
            ..Fake::default()
        };
        let mailer = mailer(start_fake(fake.clone()).await);

        let err = mailer.send(&email()).await.expect_err("send fails");

        let Error::Delivery(message) = err else {
            panic!("expected a delivery error, got {err:?}");
        };
        assert!(message.contains("MessageRejected"), "{message}");
        assert!(message.contains("not verified"), "{message}");
        assert_eq!(fake.received.lock().expect("fake lock").len(), 1);
    }

    /// Use distinct application origins for the two production sender pairs.
    fn topic(domain: &str, optional: bool, test: bool) -> TopicEmail {
        let brand = MailBranding::new(
            "App",
            PublicBaseUrl::new(format!("https://{domain}")).expect("base"),
            format!("no-reply@{domain}"),
            format!("support@{domain}"),
        );
        let url = brand.link_url("/api/v1/email/unsubscribe/SECRET");
        render_topic(
            &brand,
            if optional { "App updates" } else { "All users" },
            optional,
            "News",
            "Latest",
        )
        .expect("template")
        .message(
            &brand,
            "reader@example.test",
            (optional && !test).then_some(url.as_str()),
            test,
        )
        .expect("message")
    }

    #[tokio::test]
    async fn sends_product_feedback_and_only_adds_list_headers_for_subscribers() {
        for domain in ["verber.ai", "restlessmurmur.com"] {
            for (optional, test) in [(true, false), (true, true), (false, true), (false, false)] {
                let fake = Fake::default();
                let mailer = mailer(start_fake(fake.clone()).await);
                let message = topic(domain, optional, test);
                assert_eq!(
                    mailer.send_topic(&message).await,
                    TopicOutcome::Accepted("fake-message-1".into())
                );
                let requests = fake.received.lock().expect("fake lock");
                assert_eq!(requests.len(), 1);
                let email = message.email();
                let mut expected = json!({
                    "FromEmailAddress":format!("no-reply@{domain}"),
                    "FeedbackForwardingEmailAddress":format!("support@{domain}"),
                    "Destination":{"ToAddresses":["reader@example.test"]},
                    "Content":{"Simple":{
                        "Subject":{"Charset":"UTF-8","Data":if test {"[TEST] News"} else {"News"}},
                        "Body":{
                            "Html":{"Charset":"UTF-8","Data":email.html_body},
                            "Text":{"Charset":"UTF-8","Data":email.text_body}
                        }
                    }}
                });
                if optional && !test {
                    expected["Content"]["Simple"]["Headers"] = json!([
                        {"Name":"List-Unsubscribe","Value":format!("<https://{domain}/api/v1/email/unsubscribe/SECRET>")},
                        {"Name":"List-Unsubscribe-Post","Value":"List-Unsubscribe=One-Click"}
                    ]);
                } else {
                    assert!(
                        !requests[0]
                            .body
                            .to_string()
                            .contains("/api/v1/email/unsubscribe/")
                    );
                }
                assert_eq!(requests[0].body, expected);
            }
        }
    }

    #[tokio::test]
    async fn classifies_only_typed_rejections_without_sdk_retries() {
        for (rejection, expected) in [
            (
                Some((StatusCode::TOO_MANY_REQUESTS, "TooManyRequestsException")),
                TopicOutcome::Temporary("TooManyRequestsException".into()),
            ),
            (
                Some((StatusCode::BAD_REQUEST, "MessageRejected")),
                TopicOutcome::Permanent("MessageRejected".into()),
            ),
            (
                Some((StatusCode::BAD_REQUEST, "Other")),
                TopicOutcome::Uncertain,
            ),
            (
                Some((StatusCode::SERVICE_UNAVAILABLE, "TooManyRequestsException")),
                TopicOutcome::Uncertain,
            ),
            (None, TopicOutcome::Uncertain),
        ] {
            let fake = Fake {
                rejection,
                missing_id: rejection.is_none(),
                ..Fake::default()
            };
            let mailer = mailer(start_fake(fake.clone()).await);
            assert_eq!(
                mailer.send_topic(&topic("example.test", true, false)).await,
                expected,
                "{rejection:?}"
            );
            assert_eq!(fake.received.lock().expect("fake lock").len(), 1);
            assert_eq!(mailer.submit(&email()).await, expected);
            assert_eq!(fake.received.lock().expect("fake lock").len(), 2);
        }
    }

    #[tokio::test]
    async fn lost_response_is_uncertain_and_never_retried() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("local");
        let mailer = mailer(format!("http://{}", listener.local_addr().expect("local")));
        let fake = Fake::default();
        let received = fake.received.clone();
        // Read the entire signed POST before closing without a status line.
        let task = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.expect("connection");
                let mut reader = BufReader::new(socket);
                let mut length = None;
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).await.expect("header"), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = Some(value.trim().parse::<usize>().expect("length"));
                    }
                }
                let mut bytes = vec![0; length.expect("length")];
                reader.read_exact(&mut bytes).await.expect("body");
                received.lock().expect("lock").push(Received {
                    authorization: String::new(),
                    body: serde_json::from_slice(&bytes).expect("body"),
                });
            }
        });
        assert_eq!(
            mailer.send_topic(&topic("example.test", true, false)).await,
            TopicOutcome::Uncertain
        );
        task.abort();
        assert_eq!(fake.received.lock().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn refuses_cross_product_feedback_with_and_without_list_headers() {
        let fake = Fake::default();
        let mailer = mailer(start_fake(fake.clone()).await);
        let brand = MailBranding::new(
            "Example",
            PublicBaseUrl::new("https://example.test").expect("base"),
            "no-reply@example.test",
            "support@other.test",
        );
        for (optional, test) in [(true, false), (true, true), (false, true), (false, false)] {
            let url = brand.link_url("/api/v1/email/unsubscribe/SECRET");
            let topic = render_topic(&brand, "News", optional, "Release", "Details")
                .expect("preview")
                .message(
                    &brand,
                    "reader@example.test",
                    (optional && !test).then_some(url.as_str()),
                    test,
                )
                .expect("message");
            assert_eq!(
                mailer.send_topic(&topic).await,
                TopicOutcome::Permanent("InvalidTopicMessage".into())
            );
        }
        assert!(fake.received.lock().expect("lock").is_empty());
    }
}
