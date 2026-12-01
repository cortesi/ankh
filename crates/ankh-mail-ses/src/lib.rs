#![warn(missing_docs)]
//! Amazon SES delivery for Ankh mail.
//!
//! [`SesMailer`] sends each [`Email`] through the SES v2 `SendEmail` operation.
//! It takes AWS credentials from the default provider chain: the environment,
//! the shared config files, or the container credentials of an ECS task role.

use ankh_mail::{Email, Error, Mailer, Result};
use aws_config::{BehaviorVersion, SdkConfig};
use aws_sdk_sesv2::{
    Client,
    config::Region,
    error::DisplayErrorContext,
    types::{Body, Content, Destination, EmailContent, Message},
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
    /// SES v2 client.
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
            client: Client::new(config),
        }
    }
}

impl Mailer for SesMailer {
    async fn send(&self, email: &Email) -> Result<()> {
        let mut body = Body::builder().text(content(&email.text_body)?);
        if let Some(html) = &email.html_body {
            body = body.html(content(html)?);
        }
        let message = Message::builder()
            .subject(content(&email.subject)?)
            .body(body.build())
            .build();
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
    use tokio::net::TcpListener;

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
        /// Whether the fake refuses each message.
        reject: bool,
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
        if fake.reject {
            return (
                StatusCode::BAD_REQUEST,
                [("x-amzn-errortype", "MessageRejected")],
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
            reject: true,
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
}
