#![warn(missing_docs)]
//! Transactional mail rendering, delivery, and test capture.

mod error;
mod topic;
use std::{
    collections::HashMap,
    fs,
    future::Future,
    path::{Path, PathBuf},
    result,
    sync::{Arc, Mutex},
};

use chrono::{DateTime, SecondsFormat, Utc};
pub use error::Error;
pub use topic::{TopicEmail, TopicOutcome, TopicTemplate, render_topic};
use uuid::Uuid;

/// Shorthand for mail operation results.
pub type Result<T> = result::Result<T, Error>;

/// Function used by [`DevMailer`] to get the current timestamp.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Function used by [`DevMailer`] to create unique artifact identifiers.
pub type IdGenerator = Arc<dyn Fn() -> String + Send + Sync>;

/// Shared template names.
pub mod template {
    /// Confirm your new email address.
    pub const CONFIRM_EMAIL: &str = "confirm_email";
    /// Your email address changed.
    pub const EMAIL_CHANGED: &str = "email_changed";
    /// Confirm your email for {app_name}.
    pub const PROVIDER_VERIFY: &str = "provider_verify";
    /// Sign in to your existing {app_name} account.
    pub const PROVIDER_EXISTING: &str = "provider_existing";
    /// Security change to your {app_name} account.
    pub const SECURITY_NOTICE: &str = "security_notice";
    /// Your password changed.
    pub const PASSWORD_CHANGED: &str = "password_changed";
    /// Email verification template.
    pub const EMAIL_VERIFICATION: &str = "email_verification";
    /// Password reset template.
    pub const PASSWORD_RESET: &str = "password_reset";
    /// Waitlist invite template.
    pub const WAITLIST_INVITE: &str = "waitlist_invite";
    /// Waitlist release template.
    pub const WAITLIST_RELEASE: &str = "waitlist_release";
    /// Organization invite template.
    pub const ORG_INVITE: &str = "org_invite";
}

/// Provider-agnostic email message.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Email {
    /// Recipient address.
    pub to: String,
    /// Sender address.
    pub from: String,
    /// Message subject.
    pub subject: String,
    /// Plain-text message body.
    pub text_body: String,
    /// Optional HTML message body.
    pub html_body: Option<String>,
}

/// Mail delivery backend.
pub trait Mailer: Send + Sync {
    /// Identify a backend that can accept topic messages.
    fn topic_transport(&self) -> Option<&'static str> {
        None
    }

    /// Submit one topic message. Require explicit support from the backend.
    fn send_topic(&self, _message: &TopicEmail) -> impl Future<Output = TopicOutcome> + Send {
        async { TopicOutcome::Permanent("UnsupportedTransport".into()) }
    }

    /// Submit account mail once. Only a classified refusal permits retry.
    fn submit(&self, email: &Email) -> impl Future<Output = TopicOutcome> + Send {
        async move {
            match self.send(email).await {
                Ok(()) => TopicOutcome::Accepted(String::new()),
                Err(_) => TopicOutcome::Uncertain,
            }
        }
    }

    /// Send an account email message.
    fn send(&self, email: &Email) -> impl Future<Output = Result<()>> + Send;
}

/// Base URL used to construct absolute links in mail.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicBaseUrl(String);

impl PublicBaseUrl {
    /// Normalize and validate a public base URL.
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let mut value = value.into();
        while value.ends_with('/') {
            value.pop();
        }
        if value.is_empty() {
            return Err(Error::InvalidBaseUrl);
        }
        Ok(Self(value))
    }

    /// Join a path onto the base URL, trimming leading slashes.
    pub fn join(&self, path: &str) -> String {
        let path = path.strip_prefix('/').unwrap_or(path);
        format!("{}/{path}", self.0)
    }

    /// Construct an action URL with a `token` query parameter.
    pub fn action_url(&self, path: &str, token: &str) -> String {
        format!("{}?token={token}", self.join(path))
    }
}

/// Product mail branding applied to shared templates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailBranding {
    /// Product name inserted into shared templates.
    pub app_name: String,
    /// Public base URL used for absolute links.
    pub public_base_url: PublicBaseUrl,
    /// Default sender address used as [`Email::from`].
    pub sender: String,
    /// Support address exposed in templates and shells.
    pub support_address: String,
    /// Optional HTML shell that receives `{html_body}` plus branding
    /// placeholders.
    pub html_shell: Option<String>,
}

impl MailBranding {
    /// Build mail branding without an HTML shell.
    pub fn new(
        app_name: impl Into<String>,
        public_base_url: PublicBaseUrl,
        sender: impl Into<String>,
        support_address: impl Into<String>,
    ) -> Self {
        Self {
            app_name: app_name.into(),
            public_base_url,
            sender: sender.into(),
            support_address: support_address.into(),
            html_shell: None,
        }
    }

    /// Return a copy of this branding with the supplied HTML shell.
    #[must_use]
    pub fn with_html_shell(mut self, html_shell: impl Into<String>) -> Self {
        self.html_shell = Some(html_shell.into());
        self
    }

    /// Construct an absolute action URL with a token query parameter.
    pub fn action_url(&self, path: &str, token: &str) -> String {
        self.public_base_url.action_url(path, token)
    }

    /// Construct an absolute URL for a path.
    pub fn link_url(&self, path: &str) -> String {
        self.public_base_url.join(path)
    }
}

/// Text and optional HTML source for a named mail template.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailTemplate {
    /// Plain-text template source. The first line must be `Subject: ...`,
    /// followed by `---` on its own line and then the text body.
    pub text: String,
    /// Optional HTML template source.
    pub html: Option<String>,
}

impl MailTemplate {
    /// Build a mail template from text and optional HTML source.
    pub fn new(text: impl Into<String>, html: Option<impl Into<String>>) -> Self {
        Self {
            text: text.into(),
            html: html.map(Into::into),
        }
    }
}

/// Shared transactional mail catalog with optional product overrides.
#[derive(Clone, Debug, Default)]
pub struct MailCatalog {
    /// Product-provided templates keyed by shared template name.
    overrides: HashMap<String, MailTemplate>,
}

impl MailCatalog {
    /// Build a shared catalog with no product overrides.
    #[must_use]
    pub fn shared() -> Self {
        Self::default()
    }

    /// Build a shared catalog with product template overrides.
    pub fn with_overrides(overrides: impl IntoIterator<Item = (String, MailTemplate)>) -> Self {
        Self {
            overrides: overrides.into_iter().collect(),
        }
    }

    /// Render the named template into an addressed email.
    pub fn render_email(
        &self,
        template_name: &str,
        to: &str,
        branding: &MailBranding,
        vars: &HashMap<String, String>,
    ) -> Result<Email> {
        let source = self.template_source(template_name)?;
        let (subject, text_body) = parse_text_template(template_name, source.text)?;
        let vars = branding_vars(branding, vars);
        let subject = substitute(template_name, "subject", &subject, &vars)?;
        let text_body = substitute(template_name, "text_body", &text_body, &vars)?;
        let html_body = source
            .html
            .map(|html| substitute(template_name, "html_body", html, &vars))
            .transpose()?
            .map(|html| apply_html_shell(template_name, html, branding, &vars))
            .transpose()?;

        Ok(Email {
            to: to.to_owned(),
            from: branding.sender.clone(),
            subject,
            text_body,
            html_body,
        })
    }

    /// Return the product override or embedded default template for `name`.
    fn template_source(&self, name: &str) -> Result<TemplateSource<'_>> {
        if let Some(template) = self.overrides.get(name) {
            return Ok(TemplateSource {
                text: template.text.as_str(),
                html: template.html.as_deref(),
            });
        }

        DEFAULT_TEMPLATES
            .iter()
            .find(|template| template.name == name)
            .map(|template| TemplateSource {
                text: template.text,
                html: Some(template.html),
            })
            .ok_or_else(|| Error::TemplateNotFound(name.to_owned()))
    }
}

/// Borrowed template source used while rendering.
struct TemplateSource<'a> {
    /// Plain-text template source.
    text: &'a str,
    /// Optional HTML template source.
    html: Option<&'a str>,
}

/// Embedded shared template source.
struct EmbeddedTemplate {
    /// Template name.
    name: &'static str,
    /// Plain-text source.
    text: &'static str,
    /// HTML source.
    html: &'static str,
}

/// Shared embedded templates keyed by name.
const DEFAULT_TEMPLATES: &[EmbeddedTemplate] = &[
    EmbeddedTemplate {
        name: template::PROVIDER_VERIFY,
        text: include_str!("../templates/provider_verify.txt"),
        html: include_str!("../templates/provider_verify.html"),
    },
    EmbeddedTemplate {
        name: template::PROVIDER_EXISTING,
        text: include_str!("../templates/provider_existing.txt"),
        html: include_str!("../templates/provider_existing.html"),
    },
    EmbeddedTemplate {
        name: template::SECURITY_NOTICE,
        text: include_str!("../templates/security_notice.txt"),
        html: include_str!("../templates/security_notice.html"),
    },
    EmbeddedTemplate {
        name: template::PASSWORD_CHANGED,
        text: include_str!("../templates/password_changed.txt"),
        html: include_str!("../templates/password_changed.html"),
    },
    EmbeddedTemplate {
        name: template::EMAIL_CHANGED,
        text: include_str!("../templates/email_changed.txt"),
        html: include_str!("../templates/email_changed.html"),
    },
    EmbeddedTemplate {
        name: template::CONFIRM_EMAIL,
        text: include_str!("../templates/confirm_email.txt"),
        html: include_str!("../templates/confirm_email.html"),
    },
    EmbeddedTemplate {
        name: template::EMAIL_VERIFICATION,
        text: include_str!("../templates/email_verification.txt"),
        html: include_str!("../templates/email_verification.html"),
    },
    EmbeddedTemplate {
        name: template::PASSWORD_RESET,
        text: include_str!("../templates/password_reset.txt"),
        html: include_str!("../templates/password_reset.html"),
    },
    EmbeddedTemplate {
        name: template::WAITLIST_INVITE,
        text: include_str!("../templates/waitlist_invite.txt"),
        html: include_str!("../templates/waitlist_invite.html"),
    },
    EmbeddedTemplate {
        name: template::WAITLIST_RELEASE,
        text: include_str!("../templates/waitlist_release.txt"),
        html: include_str!("../templates/waitlist_release.html"),
    },
    EmbeddedTemplate {
        name: template::ORG_INVITE,
        text: include_str!("../templates/org_invite.txt"),
        html: include_str!("../templates/org_invite.html"),
    },
];

/// Build the render variable map with branding values taking precedence.
fn branding_vars(
    branding: &MailBranding,
    vars: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut vars = vars.clone();
    vars.insert("app_name".to_owned(), branding.app_name.clone());
    vars.insert(
        "support_address".to_owned(),
        branding.support_address.clone(),
    );
    vars
}

/// Parse a plain-text template into `(subject, body)`.
fn parse_text_template(template_name: &str, text: &str) -> Result<(String, String)> {
    let normalized = text.replace("\r\n", "\n");
    let (raw_subject, raw_body) = normalized.split_once("\n---\n").ok_or_else(|| {
        Error::InvalidTemplate(format!("{template_name}: missing subject separator `---`"))
    })?;

    let subject = raw_subject
        .trim()
        .strip_prefix("Subject:")
        .ok_or_else(|| {
            Error::InvalidTemplate(format!(
                "{template_name}: first line must start with `Subject:`"
            ))
        })?
        .trim();

    if subject.is_empty() {
        return Err(Error::InvalidTemplate(format!(
            "{template_name}: subject cannot be empty"
        )));
    }

    Ok((subject.to_owned(), raw_body.to_owned()))
}

/// Apply `{placeholder}` substitutions in a single pass, erroring if any
/// placeholder is left unresolved.
///
/// Placeholders are `{name}` where `name` is non-empty and contains only ASCII
/// alphanumerics or underscores. Literal `{...}` sequences containing anything
/// else, such as CSS rules, are copied verbatim, and substituted values are not
/// rescanned.
fn substitute(
    template_name: &str,
    field: &str,
    template: &str,
    vars: &HashMap<String, String>,
) -> Result<String> {
    let mut rendered = String::with_capacity(template.len());
    let mut rest = template;

    while let Some(open) = rest.find('{') {
        rendered.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        let name_len = after_open
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();

        if name_len > 0 && after_open.as_bytes().get(name_len) == Some(&b'}') {
            let name = &after_open[..name_len];
            let value = vars.get(name).ok_or_else(|| {
                Error::InvalidTemplate(format!(
                    "{template_name}: missing placeholder value for `{{{name}}}` in {field}"
                ))
            })?;
            rendered.push_str(value);
            rest = &after_open[name_len + 1..];
        } else {
            rendered.push('{');
            rendered.push_str(&after_open[..name_len]);
            rest = &after_open[name_len..];
        }
    }

    rendered.push_str(rest);
    Ok(rendered)
}

/// Apply the branding HTML shell if one is configured.
fn apply_html_shell(
    template_name: &str,
    html_body: String,
    branding: &MailBranding,
    vars: &HashMap<String, String>,
) -> Result<String> {
    let Some(shell) = branding.html_shell.as_deref() else {
        return Ok(html_body);
    };

    let mut shell_vars = vars.clone();
    shell_vars.insert("html_body".to_owned(), html_body);
    substitute(template_name, "html_shell", shell, &shell_vars)
}

/// Configuration for development mail artifacts.
#[derive(Clone)]
pub struct DevMailerConfig {
    /// Output directory for mail artifacts.
    pub out_dir: PathBuf,
    /// Clock used to timestamp artifacts.
    pub clock: Clock,
    /// Identifier generator used to keep artifact names unique.
    pub id_gen: IdGenerator,
}

impl DevMailerConfig {
    /// Build a dev mailer config using wall-clock time and UUID identifiers.
    pub fn new(out_dir: impl Into<PathBuf>) -> Self {
        Self {
            out_dir: out_dir.into(),
            clock: Arc::new(Utc::now),
            id_gen: Arc::new(|| Uuid::new_v4().to_string()),
        }
    }
}

/// Development mailer that persists messages to disk.
#[derive(Clone)]
pub struct DevMailer {
    /// Development mailer configuration.
    config: DevMailerConfig,
}

impl DevMailer {
    /// Create a dev mailer that writes messages into `out_dir`.
    pub fn new(out_dir: impl Into<PathBuf>) -> Self {
        Self::with_config(DevMailerConfig::new(out_dir))
    }

    /// Create a dev mailer with explicit clock and ID generator.
    pub fn with_config(config: DevMailerConfig) -> Self {
        Self { config }
    }

    /// Read the most recent email written by this mailer.
    pub fn read_latest(&self) -> Result<Option<Email>> {
        read_latest_dev_mail(&self.config.out_dir)
    }

    /// Read all emails written by this mailer, sorted by filename.
    pub fn read_all(&self) -> Result<Vec<Email>> {
        read_all_dev_mail(&self.config.out_dir)
    }

    /// Use the artifact name as a local delivery receipt.
    fn capture(&self, email: &Email, headers: &str) -> Result<String> {
        fs::create_dir_all(&self.config.out_dir)?;

        let now = (self.config.clock)();
        let base = format!(
            "{}_{}",
            now.format("%Y%m%dT%H%M%SZ"),
            sanitize_artifact_id((self.config.id_gen)().as_str())
        );
        let date = now.to_rfc3339_opts(SecondsFormat::Secs, true);
        let text = format!(
            "To: {}\nFrom: {}\nSubject: {}\nDate: {}\n{headers}\n{}",
            email.to, email.from, email.subject, date, email.text_body
        );
        fs::write(self.config.out_dir.join(format!("{base}.txt")), text)?;
        if let Some(html_body) = email.html_body.as_ref() {
            fs::write(self.config.out_dir.join(format!("{base}.html")), html_body)?;
        }
        Ok(base)
    }
}

impl Mailer for DevMailer {
    async fn send(&self, email: &Email) -> Result<()> {
        self.capture(email, "").map(drop)
    }

    fn topic_transport(&self) -> Option<&'static str> {
        Some("dev")
    }

    async fn send_topic(&self, message: &TopicEmail) -> TopicOutcome {
        let headers: String = message
            .headers()
            .map(|(name, value)| format!("{name}: {value}\n"))
            .collect();
        match self.capture(message.email(), &headers) {
            Ok(id) => TopicOutcome::Accepted(id),
            Err(_) => TopicOutcome::Uncertain,
        }
    }
}

/// Mailer that silently drops account messages and refuses topic messages.
///
/// Used in production deployments that intentionally send no mail (e.g. a
/// waitlist launch where signups are collected but no outbound email is sent).
/// Account mail always succeeds, so callers that treat a send failure as fatal
/// keep working without a real provider configured.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopMailer;

impl NoopMailer {
    /// Create a no-op mailer.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Mailer for NoopMailer {
    async fn send(&self, _email: &Email) -> Result<()> {
        Ok(())
    }
}

/// Sanitize generated IDs before they become part of a filename.
fn sanitize_artifact_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Read the most recent development email from `out_dir`.
///
/// Standalone reader for callers that do not hold a [`DevMailer`] (e.g.
/// inspecting artifacts written by another process); mirrors
/// [`DevMailer::read_latest`].
pub fn read_latest_dev_mail(out_dir: &Path) -> Result<Option<Email>> {
    let mut paths = list_txt_files(out_dir)?;
    paths.pop().map(|path| read_email(&path)).transpose()
}

/// Read all development emails from `out_dir`, sorted by filename.
///
/// Standalone reader for callers that do not hold a [`DevMailer`]; mirrors
/// [`DevMailer::read_all`].
pub fn read_all_dev_mail(out_dir: &Path) -> Result<Vec<Email>> {
    list_txt_files(out_dir)?
        .iter()
        .map(|path| read_email(path))
        .collect()
}

/// Return all `.txt` mail artifacts in `out_dir`, sorted by filename.
fn list_txt_files(out_dir: &Path) -> Result<Vec<PathBuf>> {
    if !out_dir.exists() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(out_dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "txt") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Read an `Email` from a `.txt` artifact, pulling in sibling HTML when
/// present.
fn read_email(txt_path: &Path) -> Result<Email> {
    let mut email = parse_dev_mail_text(fs::read_to_string(txt_path)?.as_str())?;
    let html_path = txt_path.with_extension("html");
    if html_path.exists() {
        email.html_body = Some(fs::read_to_string(html_path)?);
    }
    Ok(email)
}

/// Parse the `.txt` dev mail format back into an `Email` struct.
fn parse_dev_mail_text(contents: &str) -> Result<Email> {
    let normalized = contents.replace("\r\n", "\n");
    let (headers, text_body) = normalized
        .split_once("\n\n")
        .ok_or_else(|| Error::InvalidDevMail("missing header/body separator".to_owned()))?;

    let mut to = None;
    let mut from = None;
    let mut subject = None;
    for line in headers.lines() {
        if let Some(value) = line.strip_prefix("To: ") {
            to = Some(value.to_owned());
        } else if let Some(value) = line.strip_prefix("From: ") {
            from = Some(value.to_owned());
        } else if let Some(value) = line.strip_prefix("Subject: ") {
            subject = Some(value.to_owned());
        }
    }

    Ok(Email {
        to: to.ok_or_else(|| Error::InvalidDevMail("missing To header".to_owned()))?,
        from: from.ok_or_else(|| Error::InvalidDevMail("missing From header".to_owned()))?,
        subject: subject
            .ok_or_else(|| Error::InvalidDevMail("missing Subject header".to_owned()))?,
        text_body: text_body.to_owned(),
        html_body: None,
    })
}

/// Cloneable in-memory sink for mail assertions in tests.
#[derive(Debug, Clone, Default)]
pub struct RecordingMailer {
    /// Recorded emails protected for cloneable test access.
    sent: Arc<Mutex<Vec<Email>>>,
}

impl RecordingMailer {
    /// Create an empty recording mailer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an email in memory.
    pub fn record(&self, email: Email) {
        let mut sent = self.sent.lock().expect("recording mailer mutex poisoned");
        sent.push(email);
    }

    /// Return and clear every recorded email.
    #[must_use]
    pub fn take_sent(&self) -> Vec<Email> {
        let mut sent = self.sent.lock().expect("recording mailer mutex poisoned");
        sent.drain(..).collect()
    }
}

impl Mailer for RecordingMailer {
    fn topic_transport(&self) -> Option<&'static str> {
        Some("recording")
    }

    async fn send_topic(&self, message: &TopicEmail) -> TopicOutcome {
        self.record(message.email().clone());
        TopicOutcome::Accepted(Uuid::new_v4().to_string())
    }

    async fn send(&self, email: &Email) -> Result<()> {
        self.record(email.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Tests for shared transactional mail.

    use std::{
        collections::HashMap,
        fs,
        future::Future,
        path::PathBuf,
        pin::pin,
        sync::Arc,
        task::{Context, Poll, Waker},
    };

    use chrono::{TimeZone, Utc};

    use super::{
        DevMailer, DevMailerConfig, Email, MailBranding, MailCatalog, MailTemplate, Mailer,
        PublicBaseUrl, RecordingMailer, template,
    };

    /// Run a future that is expected not to park.
    fn block_ready<T>(future: impl Future<Output = T>) -> T {
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        let mut future = pin!(future);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("mail future unexpectedly pending"),
        }
    }

    /// Shared branding used by most tests.
    fn branding() -> MailBranding {
        MailBranding::new(
            "Example App",
            PublicBaseUrl::new("http://example.test/").expect("valid base url"),
            "no-reply@example.test",
            "support@example.test",
        )
    }

    /// Render every shared template with representative variables.
    #[test]
    fn shared_catalog_renders_every_template() {
        let catalog = MailCatalog::shared();
        let branding = branding();

        let action_vars = HashMap::from([(
            "action_url".to_owned(),
            branding.action_url("/verify-email", "verify-token"),
        )]);
        let verification = catalog
            .render_email(
                template::EMAIL_VERIFICATION,
                "alice@example.test",
                &branding,
                &action_vars,
            )
            .expect("render verification");
        assert_eq!(verification.from, "no-reply@example.test");
        assert!(verification.text_body.contains("Example App"));
        assert!(verification.text_body.contains("verify-token"));

        let reset_vars = HashMap::from([(
            "action_url".to_owned(),
            branding.action_url("/reset-password", "reset-token"),
        )]);
        let reset = catalog
            .render_email(
                template::PASSWORD_RESET,
                "alice@example.test",
                &branding,
                &reset_vars,
            )
            .expect("render reset");
        assert!(reset.text_body.contains("reset-token"));

        let invite_vars = HashMap::from([(
            "invite_url".to_owned(),
            format!("{}?invite=invite-token", branding.link_url("/signup")),
        )]);
        let invite = catalog
            .render_email(
                template::WAITLIST_INVITE,
                "alice@example.test",
                &branding,
                &invite_vars,
            )
            .expect("render waitlist invite");
        assert!(invite.subject.contains("Example App"));
        assert!(invite.text_body.contains("invite-token"));

        let release_vars = HashMap::from([("login_url".to_owned(), branding.link_url("/login"))]);
        let release = catalog
            .render_email(
                template::WAITLIST_RELEASE,
                "alice@example.test",
                &branding,
                &release_vars,
            )
            .expect("render release");
        assert!(release.text_body.contains("support@example.test"));

        let org_vars = HashMap::from([
            ("org_name".to_owned(), "Acme Corp".to_owned()),
            (
                "invite_url".to_owned(),
                format!("{}?org_invite=org-token", branding.link_url("/signup")),
            ),
        ]);
        let org_invite = catalog
            .render_email(
                template::ORG_INVITE,
                "alice@example.test",
                &branding,
                &org_vars,
            )
            .expect("render org invite");
        assert!(org_invite.subject.contains("Acme Corp"));
        assert!(org_invite.text_body.contains("Example App"));
        assert!(
            org_invite
                .html_body
                .as_ref()
                .expect("html")
                .contains("Acme Corp")
        );
    }

    /// Missing placeholders fail loudly.
    #[test]
    fn missing_placeholder_fails() {
        let err = MailCatalog::shared()
            .render_email(
                template::EMAIL_VERIFICATION,
                "alice@example.test",
                &branding(),
                &HashMap::new(),
            )
            .expect_err("missing placeholder");
        assert!(err.to_string().contains("missing placeholder"));
    }

    /// Substituted values containing `{...}` are copied verbatim without
    /// rescanning or double-substitution.
    #[test]
    fn placeholder_values_with_braces_are_not_rescanned() {
        let branding = branding().with_html_shell("<main>{app_name}: {html_body}</main>");
        let org_name = "Team {alpha} & {app_name}";
        let vars = HashMap::from([
            ("org_name".to_owned(), org_name.to_owned()),
            (
                "invite_url".to_owned(),
                format!("{}?org_invite=tok", branding.link_url("/signup")),
            ),
        ]);
        let email = MailCatalog::shared()
            .render_email(template::ORG_INVITE, "alice@example.test", &branding, &vars)
            .expect("render with literal braces in var");
        assert!(email.subject.contains(org_name));
        assert!(email.text_body.contains(org_name));
        assert!(email.text_body.contains("Example App"));
        let html = email.html_body.as_deref().expect("html body");
        assert!(html.starts_with("<main>Example App: "));
        assert!(html.contains(org_name));
    }

    /// Placeholders nested inside literal braces (such as CSS rules or `{ {x}`)
    /// are still substituted or reported as missing.
    #[test]
    fn placeholders_after_literal_braces_are_inspected() {
        let ok_catalog = MailCatalog::with_overrides([(
            "css_ok".to_owned(),
            MailTemplate::new(
                "Subject: { {app_name}\n---\nBody { {custom}",
                Some("<style>@media { .btn { color: {accent}; } }</style><p>{app_name}</p>"),
            ),
        )]);
        let vars = HashMap::from([
            ("custom".to_owned(), "ok".to_owned()),
            ("accent".to_owned(), "red".to_owned()),
        ]);
        let email = ok_catalog
            .render_email("css_ok", "alice@example.test", &branding(), &vars)
            .expect("render nested braces");
        assert_eq!(email.subject, "{ Example App");
        assert_eq!(email.text_body, "Body { ok");
        assert_eq!(
            email.html_body.as_deref(),
            Some("<style>@media { .btn { color: red; } }</style><p>Example App</p>")
        );

        for (name, html) in [
            (
                "css_missing",
                "<style>@media { .btn { color: {missing}; } }</style>",
            ),
            ("double_open_missing", "<p>{ {missing}</p>"),
        ] {
            let err_catalog = MailCatalog::with_overrides([(
                name.to_owned(),
                MailTemplate::new("Subject: Hi\n---\nBody", Some(html)),
            )]);
            let err = err_catalog
                .render_email(name, "alice@example.test", &branding(), &HashMap::new())
                .expect_err("missing placeholder after literal brace");
            assert!(
                err.to_string().contains("{missing}"),
                "unexpected error for {name}: {err}"
            );
        }
    }

    /// Product overrides take precedence over embedded templates.
    #[test]
    fn product_overrides_take_precedence() {
        let catalog = MailCatalog::with_overrides([(
            template::WAITLIST_INVITE.to_owned(),
            MailTemplate::new(
                "Subject: Custom {app_name}\n---\nCustom body: {custom}",
                Option::<String>::None,
            ),
        )]);
        let vars = HashMap::from([("custom".to_owned(), "yes".to_owned())]);
        let email = catalog
            .render_email(
                template::WAITLIST_INVITE,
                "alice@example.test",
                &branding(),
                &vars,
            )
            .expect("render override");
        assert_eq!(email.subject, "Custom Example App");
        assert_eq!(email.text_body, "Custom body: yes");
        assert_eq!(email.html_body, None);
    }

    /// Base URL helpers normalize slashes and render action tokens.
    #[test]
    fn base_url_helpers_render_links() {
        let base = PublicBaseUrl::new("http://example.test///").expect("valid base url");
        assert_eq!(base.join("/login"), "http://example.test/login");
        assert_eq!(
            base.action_url("/verify-email", "abc"),
            "http://example.test/verify-email?token=abc"
        );
    }

    /// Sender and HTML shell come from branding.
    #[test]
    fn branding_renders_sender_and_html_shell() {
        let branding = branding().with_html_shell("<main>{app_name}:{html_body}</main>");
        let vars = HashMap::from([(
            "action_url".to_owned(),
            branding.action_url("/reset-password", "abc"),
        )]);
        let email = MailCatalog::shared()
            .render_email(
                template::PASSWORD_RESET,
                "alice@example.test",
                &branding,
                &vars,
            )
            .expect("render shell");
        assert_eq!(email.from, "no-reply@example.test");
        assert!(
            email
                .html_body
                .as_ref()
                .expect("html")
                .starts_with("<main>Example App:")
        );
    }

    /// Recording mailer captures sent mail and drains with `take_sent`.
    #[test]
    fn recording_mailer_captures_email() {
        let mailer = RecordingMailer::new();
        let email = Email {
            to: "alice@example.test".to_owned(),
            from: "no-reply@example.test".to_owned(),
            subject: "Welcome".to_owned(),
            text_body: "Hello".to_owned(),
            html_body: None,
        };

        block_ready(mailer.send(&email)).expect("send mail");
        assert_eq!(mailer.take_sent(), vec![email]);
        assert!(mailer.take_sent().is_empty());
    }

    /// Dev mailer writes readable artifacts and reads them back.
    #[test]
    fn dev_mailer_writes_and_reads_artifacts() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let tmp = root.join("tmp");
        fs::create_dir_all(&tmp).expect("create workspace tmp");
        let dir = tempfile::tempdir_in(&tmp).expect("temp dir in workspace tmp");
        let fixed = Utc
            .with_ymd_and_hms(2026, 6, 18, 1, 2, 3)
            .single()
            .expect("valid timestamp");
        let mailer = DevMailer::with_config(DevMailerConfig {
            out_dir: dir.path().to_path_buf(),
            clock: Arc::new(move || fixed),
            id_gen: Arc::new(|| "fixed/id".to_owned()),
        });
        let email = Email {
            to: "alice@example.test".to_owned(),
            from: "no-reply@example.test".to_owned(),
            subject: "Hello".to_owned(),
            text_body: "Text body".to_owned(),
            html_body: Some("<p>HTML</p>".to_owned()),
        };

        block_ready(mailer.send(&email)).expect("send mail");
        assert!(dir.path().join("20260618T010203Z_fixed_id.txt").exists());
        assert!(dir.path().join("20260618T010203Z_fixed_id.html").exists());

        let emails = mailer.read_all().expect("read all");
        assert_eq!(emails, vec![email.clone()]);
        assert_eq!(mailer.read_latest().expect("read latest"), Some(email));
    }

    /// Render a template for an application with an HTML shell.
    fn topic_template(brand: &MailBranding) -> super::TopicTemplate {
        super::render_topic(
            brand,
            "App updates",
            true,
            "New version",
            "**Change** [details](https://example.test/news) <script>alert(1)</script>",
        )
        .expect("render")
    }

    #[test]
    fn topic_artifacts_bind_both_bodies_and_headers_to_one_attempt() {
        let mut brand = branding().with_html_shell("<main>{app_name} {html_body}</main>");
        brand.public_base_url = PublicBaseUrl::new("https://example.test").expect("base");
        let preview = topic_template(&brand);
        assert!(preview.html_body.contains("<strong>Change</strong>"));
        assert!(preview.html_body.contains("&lt;script&gt;"));
        assert!(!preview.html_body.contains("<script>"));
        assert!(preview.html_body.starts_with("<p><strong>Change</strong>"));
        let dir = tempfile::tempdir().expect("temp dir");
        let mailer = DevMailer::new(dir.path());
        let url = "https://example.test/api/v1/email/unsubscribe/SECRET";
        let subscriber = preview
            .message(&brand, "a@example.test", Some(url), false)
            .expect("subscriber");
        assert_eq!(subscriber.email().subject, "New version");
        assert!(!preview.text_body.contains("SECRET"));
        let super::TopicOutcome::Accepted(id) = block_ready(mailer.send_topic(&subscriber)) else {
            panic!("missing receipt")
        };
        let raw = fs::read_to_string(dir.path().join(format!("{id}.txt"))).expect("text");
        let (headers, _) = raw.split_once("\n\n").expect("headers");
        assert!(headers.contains(&format!("List-Unsubscribe: <{url}>")));
        assert!(headers.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"));
        let captured = mailer.read_latest().expect("read").expect("captured");
        assert_eq!(&captured, subscriber.email());
        for part in [
            &captured.text_body,
            captured.html_body.as_ref().expect("HTML"),
        ] {
            assert!(!part.contains("/settings"));
            assert!(!part.contains("Example App"));
            assert!(!part.contains("no-reply@example.test"));
            assert!(!part.contains("support@example.test"));
            assert!(!part.contains("member of App updates"));
            assert!(part.contains("Unsubscribe from App updates"));
            assert!(part.contains(url));
        }
        let release = preview
            .message(
                &brand,
                "b@example.test",
                Some(&url.replace("SECRET", "OTHER")),
                false,
            )
            .expect("release");
        assert_eq!(release.email().subject, preview.subject);
        assert!(!release.email().text_body.contains("SECRET"));
        assert_eq!(super::NoopMailer.topic_transport(), None);
        assert!(matches!(
            block_ready(super::NoopMailer.send_topic(&release)),
            super::TopicOutcome::Permanent(_)
        ));
    }

    #[test]
    fn reject_unsafe_previews_and_misbound_links() {
        let mut brand = branding();
        assert!(super::render_topic(&brand, "News", true, "News", "Hello").is_err());
        brand.public_base_url = PublicBaseUrl::new("http://localhost:8080").expect("local");
        for subject in ["", "Hi\rBcc: x", "Hi\nBcc: x", "Hi\u{2028}Bcc: x"] {
            assert!(super::render_topic(&brand, "News", true, subject, "Hello").is_err());
        }
        for body in [
            "",
            "[bad](javascript:alert)",
            "[bad](javascript&#58;alert)",
            "[bad](//evil)",
            "[bad](http://evil)",
            "[bad](https://user@evil)",
            "![bad](https://example.test)",
            "ANKH_UNSUBSCRIBE_TOKEN",
        ] {
            assert!(
                super::render_topic(&brand, "News", true, "News", body).is_err(),
                "{body}"
            );
        }
        let local = topic_template(&brand);
        assert!(
            local
                .message(
                    &brand,
                    "a@example.test",
                    Some("http://localhost:8080/api/v1/email/unsubscribe/fresh"),
                    false
                )
                .is_err()
        );
        brand.public_base_url = PublicBaseUrl::new("https://example.test").expect("base");
        let preview = topic_template(&brand);
        assert!(
            preview
                .message(&brand, "a@example.test", None, false)
                .is_err()
        );
        for url in [
            "",
            "https://other/api/v1/email/unsubscribe/token",
            "https://example.test/api/v1/email/unsubscribe/",
            "https://example.test/api/v1/email/unsubscribe/abc\r\nBcc: x",
        ] {
            assert!(
                preview
                    .message(&brand, "a@example.test", Some(url), false)
                    .is_err()
            );
        }
        let url = "https://example.test/api/v1/email/unsubscribe/fresh";
        assert!(
            preview
                .message(&brand, "a@example.test,b@example.test", Some(url), false)
                .is_err()
        );
        assert!(
            preview
                .message(&brand, "a@example.test", Some(url), false)
                .is_ok()
        );
    }

    #[test]
    fn topic_authors_control_the_body_and_signature() {
        let mut brand = branding().with_html_shell("<main>{app_name} {html_body}</main>");
        brand.public_base_url = PublicBaseUrl::new("https://example.test").expect("base");
        let body = "**News**\n\nContact: editor@example.test\n";
        let html = "<p><strong>News</strong></p>\n<p>Contact: editor@example.test</p>\n";
        let url = "https://example.test/api/v1/email/unsubscribe/TOKEN";
        for optional in [false, true] {
            let template =
                super::render_topic(&brand, "News", optional, "News", body).expect("preview");
            let mail = template
                .message(&brand, "a@example.test", optional.then_some(url), false)
                .expect("message");
            let (text, rendered) = if optional {
                (
                    format!("{body}\nUnsubscribe from News: {url}\n"),
                    format!(r#"{html}<p><a href="{url}">Unsubscribe from News</a></p>"#),
                )
            } else {
                (body.to_owned(), html.to_owned())
            };
            assert_eq!(mail.email().text_body, text);
            assert_eq!(mail.email().html_body.as_deref(), Some(rendered.as_str()));
            assert_eq!(mail.email().from, brand.sender);
            assert_eq!(mail.feedback_address(), brand.support_address);
        }
    }

    #[test]
    fn notices_and_direct_tests_have_no_actionable_unsubscribe_link() {
        let mut brand = branding();
        brand.public_base_url = PublicBaseUrl::new("https://example.test").expect("base");
        let to = "a@example.test";
        for (optional, test) in [(true, true), (false, true), (false, false)] {
            let dir = tempfile::tempdir().expect("temp dir");
            let mailer = DevMailer::new(dir.path());
            let label = if optional { "News" } else { "All users" };
            let template = super::render_topic(&brand, label, optional, "Message", "Details")
                .expect("preview");
            let url = "https://example.test/api/v1/email/unsubscribe/SECRET";
            assert!(template.message(&brand, to, Some(url), test).is_err());
            let message = template.message(&brand, to, None, test).expect("message");
            assert_eq!(
                message.email().subject,
                if test { "[TEST] Message" } else { "Message" }
            );
            let super::TopicOutcome::Accepted(id) = block_ready(mailer.send_topic(&message)) else {
                panic!("receipt")
            };
            for ext in ["txt", "html"] {
                let part =
                    fs::read_to_string(dir.path().join(format!("{id}.{ext}"))).expect("read");
                assert_eq!(part.contains(label), optional);
                assert!(!part.contains("List-Unsubscribe"));
                assert!(!part.contains("/api/v1/email/unsubscribe/"));
                assert!(!part.contains("ANKH_UNSUBSCRIBE_TOKEN"));
                assert!(!part.contains("/settings"));
                assert_eq!(part.contains("Unsubscribe"), optional);
                assert_eq!(part.to_lowercase().contains("disabled in test"), optional);
            }
        }
    }
}
