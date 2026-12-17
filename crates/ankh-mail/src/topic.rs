//! Render a release once, then bind each message to one unsubscribe link.

use std::collections::HashMap;

use pulldown_cmark::{Event, Parser, Tag, html};
use url::Url;

use super::{Email, Error, MailBranding, Result, apply_html_shell};

/// The outcome of one submission. Only a temporary rejection permits a retry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TopicOutcome {
    /// Provider message ID.
    Accepted(String),
    /// Provider code that proves temporary rejection.
    Temporary(String),
    /// Permanent rejection code.
    Permanent(String),
    /// The provider may have accepted the message.
    Uncertain,
}

/// Stored preview, before substitution of the per-attempt unsubscribe link.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopicTemplate {
    /// Reviewed subject.
    pub subject: String,
    /// Plain text with the placeholder URL.
    pub text_body: String,
    /// HTML with the placeholder URL.
    pub html_body: String,
}

/// One addressed message. The body and headers share the same secret URL.
/// Do not expose message contents in diagnostics.
pub struct TopicEmail {
    /// Both bodies contain the recipient's unsubscribe URL.
    email: Email,
    /// Product support address.
    feedback: String,
    /// Link for the one-click header.
    unsubscribe_url: String,
}

impl TopicEmail {
    /// Addressed message with the final bodies.
    pub fn email(&self) -> &Email {
        &self.email
    }

    /// Destination for bounce and complaint reports.
    pub fn feedback_address(&self) -> &str {
        &self.feedback
    }

    /// Both RFC 8058 headers.
    pub fn headers(&self) -> [(&'static str, String); 2] {
        [
            ("List-Unsubscribe", format!("<{}>", self.unsubscribe_url)),
            ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click".into()),
        ]
    }
}

/// Reserve one URL per body, including after Markdown decoding.
const MARKER: &str = "ANKH_UNSUBSCRIBE_TOKEN";

/// Require the same origin at preview and delivery. Local previews may use
/// HTTP.
fn link_prefix(branding: &MailBranding) -> Result<String> {
    let base = &branding.public_base_url.0;
    let url = Url::parse(base).map_err(|_| Error::InvalidBaseUrl)?;
    if url.origin().ascii_serialization() != *base
        || !(url.scheme() == "https"
            || (url.scheme() == "http"
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))))
    {
        return Err(Error::InvalidBaseUrl);
    }
    Ok(branding.link_url("/api/v1/email/unsubscribe/"))
}

/// Reject control characters before writing any message headers.
fn check_subject(subject: &str) -> Result<()> {
    if subject.trim().is_empty()
        || subject.contains(char::is_control)
        || subject.contains(['\u{2028}', '\u{2029}'])
    {
        return Err(Error::InvalidTemplate("invalid topic subject".into()));
    }
    Ok(())
}

/// A single mailbox per address field. Never accept a list or a display name.
fn check_address(address: &str) -> Result<()> {
    if !address
        .split_once('@')
        .is_some_and(|(user, host)| !user.is_empty() && !host.is_empty() && !host.contains('@'))
        || address.contains([',', ';', '<', '>'])
        || address.contains(char::is_control)
        || address.contains(char::is_whitespace)
    {
        return Err(Error::InvalidTemplate("invalid topic address".into()));
    }
    Ok(())
}

impl TopicTemplate {
    /// Use only stored preview bodies. An operator test marks the subject.
    pub fn message(
        &self,
        branding: &MailBranding,
        to: &str,
        unsubscribe_url: &str,
        test: bool,
    ) -> Result<TopicEmail> {
        check_subject(&self.subject)?;
        for address in [to, &branding.sender, &branding.support_address] {
            check_address(address)?;
        }
        let prefix = link_prefix(branding)?;
        let placeholder = format!("{prefix}{MARKER}");
        if !unsubscribe_url.strip_prefix(&prefix).is_some_and(|token| {
            !token.is_empty()
                && token != MARKER
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) || !self.has_placeholder(&placeholder)
        {
            return Err(Error::InvalidTemplate("invalid unsubscribe link".into()));
        }
        Ok(TopicEmail {
            feedback: branding.support_address.clone(),
            unsubscribe_url: unsubscribe_url.to_owned(),
            email: Email {
                to: to.into(),
                from: branding.sender.clone(),
                subject: if test {
                    format!("[TEST] {}", self.subject)
                } else {
                    self.subject.clone()
                },
                text_body: self.text_body.replace(&placeholder, unsubscribe_url),
                html_body: Some(self.html_body.replace(&placeholder, unsubscribe_url)),
            },
        })
    }

    /// Prevent substitution into a link or text supplied by the author.
    fn has_placeholder(&self, placeholder: &str) -> bool {
        [&self.text_body, &self.html_body]
            .iter()
            .all(|body| body.matches(MARKER).count() == 1 && body.contains(placeholder))
    }
}

/// Escape branding in text and quoted attribute contexts.
fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Permit HTTPS links without credentials. Render raw HTML as visible text.
fn render_markdown(markdown: &str) -> Result<String> {
    let mut events = Vec::new();
    for event in Parser::new(markdown) {
        match event {
            Event::Start(Tag::Image { .. }) => {
                return Err(Error::InvalidTemplate("images are not supported".into()));
            }
            Event::Start(Tag::Link { ref dest_url, .. })
                if !Url::parse(dest_url).is_ok_and(|url| {
                    url.scheme() == "https"
                        && url.username().is_empty()
                        && url.password().is_none()
                        && dest_url.starts_with("https://")
                        && !dest_url.contains(char::is_control)
                }) =>
            {
                return Err(Error::InvalidTemplate(
                    "use an absolute HTTPS link without credentials".into(),
                ));
            }
            Event::Html(raw) | Event::InlineHtml(raw) => events.push(Event::Text(raw)),
            other => events.push(other),
        }
    }
    let mut html_body = String::new();
    html::push_html(&mut html_body, events.into_iter());
    Ok(html_body)
}

/// Freeze a topic preview. The plain text retains the author's Markdown.
pub fn render_topic(
    branding: &MailBranding,
    label: &str,
    settings_path: &str,
    subject: &str,
    markdown: &str,
) -> Result<TopicTemplate> {
    check_subject(subject)?;
    check_address(&branding.sender)?;
    check_address(&branding.support_address)?;
    if markdown.trim().is_empty() || label.trim().is_empty() || !settings_path.starts_with('/') {
        return Err(Error::InvalidTemplate(
            "missing body, topic label or settings path".into(),
        ));
    }
    let placeholder = format!("{}{MARKER}", link_prefix(branding)?);
    let settings = branding.link_url(settings_path);
    let contact = &branding.support_address;
    let sender = format!("{} ({})", branding.app_name, branding.sender);
    let reason = format!("You received this email because you subscribed to {label}.");
    let action = format!("Unsubscribe from {label}");
    let text_body = format!(
        "{markdown}\n\n{sender}\nContact: {contact}\n{reason}\nSettings: {settings}\n{action}: {placeholder}\n"
    );
    let html = format!(
        r#"{}<hr><p>{}<br>Contact: <a href="mailto:{contact}">{contact}</a><br>{}<br><a href="{}">Settings</a><br><a href="{placeholder}">{}</a></p>"#,
        render_markdown(markdown)?,
        escape(&sender),
        escape(&reason),
        escape(&settings),
        escape(&action),
        contact = escape(contact)
    );
    let vars = HashMap::from([
        ("app_name".into(), escape(&branding.app_name)),
        ("support_address".into(), escape(contact)),
    ]);
    let template = TopicTemplate {
        subject: subject.into(),
        text_body,
        html_body: apply_html_shell("topic", html, branding, &vars)?,
    };
    if !template.has_placeholder(&placeholder) {
        return Err(Error::InvalidTemplate(
            "expected exactly one unsubscribe link".into(),
        ));
    }
    Ok(template)
}
