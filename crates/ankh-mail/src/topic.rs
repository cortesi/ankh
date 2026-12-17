//! Render one release and bind a personal unsubscribe link only for
//! subscribers.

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
    /// Only optional topics have an unsubscribe block.
    pub optional: bool,
    /// Reviewed subject.
    pub subject: String,
    /// Plain text with a placeholder for optional topics.
    pub text_body: String,
    /// HTML with a placeholder for optional topics.
    pub html_body: String,
}

/// One addressed message. Subscriber bodies and headers share one secret URL.
/// Do not expose message contents in diagnostics.
pub struct TopicEmail {
    /// The final subject and both bodies.
    email: Email,
    /// Product support address.
    feedback: String,
    /// Link for the one-click header.
    unsubscribe_url: Option<String>,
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

    /// Both RFC 8058 headers for subscribers, neither for tests or notices.
    pub fn headers(&self) -> impl Iterator<Item = (&'static str, String)> {
        self.unsubscribe_url.iter().flat_map(|url| {
            [
                ("List-Unsubscribe", format!("<{url}>")),
                ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click".into()),
            ]
        })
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
        unsubscribe_url: Option<&str>,
        test: bool,
    ) -> Result<TopicEmail> {
        check_subject(&self.subject)?;
        for address in [to, &branding.sender, &branding.support_address] {
            check_address(address)?;
        }
        let prefix = link_prefix(branding)?;
        let placeholder = format!("{prefix}{MARKER}");
        self.validate_footer(&placeholder)?;
        let (text_body, html_body) = match (self.optional, test, unsubscribe_url) {
            (true, false, Some(url))
                if url.starts_with("https://")
                    && url.strip_prefix(&prefix).is_some_and(|token| {
                        !token.is_empty()
                            && token != MARKER
                            && token
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    }) =>
            {
                (
                    self.text_body.replace(&placeholder, url),
                    self.html_body.replace(&placeholder, url),
                )
            }
            (true, true, None) => (
                self.text_body.replace(&placeholder, "[disabled in test]"),
                self.html_body.replace(
                    &format!(r#"href="{placeholder}""#),
                    r#"title="Disabled in test""#,
                ),
            ),
            (false, _, None) => (self.text_body.clone(), self.html_body.clone()),
            _ => return Err(Error::InvalidTemplate("invalid unsubscribe link".into())),
        };
        Ok(TopicEmail {
            feedback: branding.support_address.clone(),
            unsubscribe_url: unsubscribe_url.map(str::to_owned),
            email: Email {
                to: to.into(),
                from: branding.sender.clone(),
                subject: if test {
                    format!("[TEST] {}", self.subject)
                } else {
                    self.subject.clone()
                },
                text_body,
                html_body: Some(html_body),
            },
        })
    }

    /// Prevent substitution into a link or text supplied by the author.
    fn validate_footer(&self, placeholder: &str) -> Result<()> {
        let count = usize::from(self.optional);
        let valid = [&self.text_body, &self.html_body].iter().all(|body| {
            body.matches(MARKER).count() == count
                && body.matches("/api/v1/email/unsubscribe/").count() == count
        }) && (!self.optional
            || (self.text_body.contains(placeholder)
                && self.html_body.contains(&format!(r#"href="{placeholder}""#))));
        if !valid {
            return Err(Error::InvalidTemplate("invalid unsubscribe footer".into()));
        }
        Ok(())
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
    optional: bool,
    subject: &str,
    markdown: &str,
) -> Result<TopicTemplate> {
    check_subject(subject)?;
    check_address(&branding.sender)?;
    check_address(&branding.support_address)?;
    if markdown.trim().is_empty() || label.trim().is_empty() {
        return Err(Error::InvalidTemplate("missing body or topic label".into()));
    }
    let placeholder = format!("{}{MARKER}", link_prefix(branding)?);
    let contact = &branding.support_address;
    let sender = format!("{} ({})", branding.app_name, branding.sender);
    let mut text_body = format!("{markdown}\n\n{sender}\nContact: {contact}\n");
    let mut html = format!(
        r#"{}<hr><p>{}<br>Contact: <a href="mailto:{contact}">{contact}</a>"#,
        render_markdown(markdown)?,
        escape(&sender),
        contact = escape(contact)
    );
    if optional {
        let reason = format!("You received this email as a member of {label}.");
        let action = format!("Unsubscribe from {label}");
        text_body.push_str(&format!("{reason}\n{action}: {placeholder}\n"));
        html.push_str(&format!(
            r#"<br>{}<br><a href="{placeholder}">{}</a>"#,
            escape(&reason),
            escape(&action)
        ));
    } else {
        text_body.push_str(&format!("Account notice for {label}.\n"));
        html.push_str(&format!("<br>Account notice for {}.", escape(label)));
    }
    html.push_str("</p>");
    let vars = HashMap::from([
        ("app_name".into(), escape(&branding.app_name)),
        ("support_address".into(), escape(contact)),
    ]);
    let template = TopicTemplate {
        optional,
        subject: subject.into(),
        text_body,
        html_body: apply_html_shell("topic", html, branding, &vars)?,
    };
    template.validate_footer(&placeholder)?;
    Ok(template)
}
