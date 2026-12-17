//! Shared commands for email updates.
use std::{
    fs,
    io::{self, Read},
    num::NonZeroU64,
    path::PathBuf,
    time::Duration,
};

use ankh_types::update_admin::{
    ConfirmRequest, ConfirmResponse, DryRunRequest, KeyRequest, ListQuery, ModeRequest,
    PreviewRequest, RecipientsRequest, ResolveRequest, StepRequest, StepResponse, SubscribeRequest,
    TestRequest, TopicCreateRequest, TopicEditRequest, UnsubscribeRequest,
};
use clap::Subcommand;
use comfy_table::Table;
use reqwest::{Method, RequestBuilder};
use serde_json::Value;
use tokio::time::sleep;
use uuid::Uuid;

use crate::{
    AdminClient, CommonRuntime, Error, Format, ListArgs, Result, cli::user_target, get_client,
};

/// Manage email subscriptions and releases.
#[derive(Debug, Clone, Subcommand)]
pub enum UpdatesCommand {
    /// Control which messages can be sent.
    Mode {
        /// Mode operation.
        #[command(subcommand)]
        command: ModeCommand,
    },
    /// Inspect configuration and mode without sending mail.
    Doctor,
    /// Create, edit or permanently retire an optional topic.
    Topic {
        /// Catalog operation.
        #[command(subcommand)]
        command: TopicCommand,
    },
    /// List active topics or inspect one key, including retired keys.
    Topics {
        /// Topic key.
        #[arg(value_name = "KEY")]
        topic: Option<String>,
        /// Include retired keys in the list.
        #[arg(long, conflicts_with = "topic")]
        all: bool,
        /// Page through the results.
        #[command(flatten)]
        page: ListArgs,
    },
    /// Show account preferences and eligibility.
    User {
        /// Account UUID or email.
        user: String,
        /// Topic key.
        #[arg(long)]
        topic: Option<String>,
        /// Include past and current membership periods.
        #[arg(long)]
        history: bool,
        /// Page through the results.
        #[command(flatten)]
        page: ListArgs,
    },
    /// List subscriptions.
    Subscribers {
        /// Topic key.
        topic: String,
        /// Filter by state.
        #[arg(long,value_parser=["active","ended"],default_value="active")]
        state: String,
        /// Filter by current eligibility.
        #[arg(long,value_parser=["yes","no"])]
        eligible: Option<String>,
        /// Page through the results.
        #[command(flatten)]
        page: ListArgs,
    },
    /// Record a direct request from a verified account.
    Subscribe {
        /// Verified account UUID.
        user_uuid: Uuid,
        /// Topic key.
        topic: String,
    },
    /// End the named subscription.
    Unsubscribe {
        /// Account UUID or email.
        user: String,
        /// Topic key.
        topic: String,
        /// Active subscription UUID.
        #[arg(long)]
        subscription: Uuid,
        /// Exact topic key.
        #[arg(long)]
        confirm: String,
    },
    /// Find drafts and releases, including cancelled and discarded records.
    Releases {
        /// Topic key.
        #[arg(long)]
        topic: Option<String>,
        /// Release key.
        #[arg(long)]
        key: Option<String>,
        /// Filter by state.
        #[arg(long)]
        state: Option<String>,
        /// Page through the results.
        #[command(flatten)]
        page: ListArgs,
    },
    /// Freeze the message and its audience.
    Preview {
        /// Topic key.
        topic: String,
        /// Release key.
        #[arg(long)]
        key: String,
        /// Message subject.
        #[arg(long)]
        subject: String,
        /// Markdown file or - for standard input.
        #[arg(long)]
        body: PathBuf,
        /// Existing draft UUID to replace.
        #[arg(long)]
        replace: Option<Uuid>,
        /// Freeze no live recipients for a marked check of the users topic.
        #[arg(long)]
        test_only: bool,
    },
    /// Inspect a draft or release.
    Show {
        /// Draft or release UUID.
        id: Uuid,
        /// Show one stored body with placeholder links.
        #[arg(long,value_parser=["text","html","markdown"])]
        part: Option<String>,
    },
    /// Discard a draft and free its key.
    Discard {
        /// Draft or release UUID.
        id: Uuid,
        /// Exact release key.
        #[arg(long)]
        confirm: String,
    },
    /// Send one marked copy to the configured test account.
    Test {
        /// Draft or release UUID.
        id: Uuid,
        /// Use the same request UUID for review and submission.
        #[arg(long)]
        request: Uuid,
        /// Inspect all destinations without submitting mail.
        #[arg(long, conflicts_with = "review")]
        dry_run: bool,
        /// SHA-256 checksum from the dry run.
        #[arg(long, required_unless_present = "dry_run", value_name = "HASH")]
        review: Option<String>,
        /// Require this account as the sole destination. Never filter the
        /// audience.
        #[arg(long, value_name = "UUID")]
        only_user: Option<Uuid>,
    },
    /// Confirm or resume a release after reviewing its destinations.
    Send {
        /// Draft or release UUID.
        id: Uuid,
        /// Exact release key.
        #[arg(long, required_unless_present = "dry_run")]
        confirm: Option<String>,
        /// Stop after this many submissions.
        #[arg(long, conflicts_with = "dry_run")]
        max_messages: Option<NonZeroU64>,
        /// Inspect all destinations without submitting mail.
        #[arg(long, conflicts_with = "review")]
        dry_run: bool,
        /// SHA-256 checksum from the dry run.
        #[arg(long, required_unless_present = "dry_run", value_name = "HASH")]
        review: Option<String>,
        /// Require this account as the sole destination. Never filter the
        /// audience.
        #[arg(long, value_name = "UUID")]
        only_user: Option<Uuid>,
    },
    /// Stop a confirmed release permanently.
    Cancel {
        /// Draft or release UUID.
        id: Uuid,
        /// Exact release key.
        #[arg(long)]
        confirm: String,
    },
    /// Inspect frozen subscribers or tests.
    Recipients {
        /// Draft or release UUID.
        id: Uuid,
        /// Filter by state.
        #[arg(long)]
        state: Option<String>,
        /// Filter by current eligibility.
        #[arg(long,value_parser=["yes","no"])]
        eligible: Option<String>,
        /// Account UUID or email.
        #[arg(long)]
        user: Option<String>,
        /// Select tests only.
        #[arg(long)]
        tests: bool,
        /// Page through the results.
        #[command(flatten)]
        page: ListArgs,
    },
    /// List attempts for one recipient.
    Attempts {
        /// Recipient UUID.
        recipient_id: Uuid,
        /// Page through the results.
        #[command(flatten)]
        page: ListArgs,
    },
    /// Record an outcome or retry a temporary rejection.
    Resolve {
        /// Attempt UUID.
        attempt_id: Uuid,
        /// Provider outcome.
        #[arg(long,value_parser=["accepted","temporary","permanent"],requires="evidence",required_unless_present="retry")]
        outcome: Option<String>,
        /// Provider ID for an accepted message.
        #[arg(long, requires = "outcome", required_if_eq("outcome", "accepted"))]
        message_id: Option<String>,
        /// Evidence reference.
        #[arg(long, requires = "outcome")]
        evidence: Option<String>,
        /// Requeue a temporary rejection.
        #[arg(long, requires = "confirm")]
        retry: bool,
        /// Exact release key.
        #[arg(long, requires = "retry")]
        confirm: Option<String>,
    },
}

/// Manage permanent topic keys within one product.
#[derive(Debug, Clone, Subcommand)]
pub enum TopicCommand {
    /// Create an empty optional topic.
    Create {
        /// Permanent topic key.
        key: String,
        /// Display label.
        #[arg(long)]
        label: String,
        /// Exact host from doctor.
        #[arg(long, value_name = "HOST")]
        confirm: String,
    },
    /// Correct the label without changing the topic's purpose.
    Edit {
        /// Existing topic key.
        key: String,
        /// New label.
        #[arg(long)]
        label: String,
        /// Exact host from doctor.
        #[arg(long, value_name = "HOST")]
        confirm: String,
    },
    /// Retire a key permanently. The key cannot be reused.
    Delete {
        /// Existing topic key.
        key: String,
        /// Exact host from doctor.
        #[arg(long, value_name = "HOST")]
        confirm: String,
    },
}

/// Validate the key before inserting it into a path segment.
fn topic_path(key: &str) -> Result<String> {
    if key.len() > 64
        || key.split('-').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
    {
        return Err(Error::InvalidInput("invalid topic key"));
    }
    Ok(format!("topics/{key}"))
}

/// Check controls before trimming so a newline cannot disappear silently.
fn topic_label(label: &str) -> Result<String> {
    if label.chars().any(char::is_control) || !(1..=100).contains(&label.trim().chars().count()) {
        return Err(Error::InvalidInput("invalid topic label"));
    }
    Ok(label.trim().to_owned())
}

/// Control the update service.
#[derive(Debug, Clone, Subcommand)]
pub enum ModeCommand {
    /// Change the mode for this product.
    Set {
        /// New mode.
        #[arg(value_parser=["off","test","live"])]
        mode: String,
        /// Current mode revision.
        #[arg(long)]
        revision: i64,
        /// Exact host from doctor.
        #[arg(long)]
        confirm: String,
    },
}

/// Execute one command with the selected profile and trace ID.
pub async fn run(runtime: &CommonRuntime, command: UpdatesCommand) -> Result<()> {
    let client = get_client(runtime)?;
    let service = Service {
        client: &client,
        runtime,
    };
    let result = service.execute(command).await;
    if let Err(Error::Api { code, .. }) = &result {
        eprintln!("{code}");
    }
    result
}

/// A single invocation, including all steps of one send.
struct Service<'a> {
    /// Authenticated admin session.
    client: &'a AdminClient,
    /// Output options.
    runtime: &'a CommonRuntime,
}

impl Service<'_> {
    /// Build a request within the shared updates namespace.
    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, &format!("/admin/v1/updates/{path}"))
    }

    /// Display the actual application before applying a confirmation.
    async fn identify(&self, expected_host: Option<&str>) -> Result<String> {
        let doctor: Value = self
            .client
            .execute(self.request(Method::GET, "doctor"))
            .await?;
        let (Some(host), Some(product)) = (doctor["host"].as_str(), doctor["product"].as_str())
        else {
            return Err(Error::InvalidResponse("missing host or product".into()));
        };
        eprintln!("{product} ({host})");
        if expected_host.is_some_and(|expected| expected != host) {
            return Err(Error::InvalidInput("host does not match doctor"));
        }
        Ok(host.to_owned())
    }

    /// Keep the same authenticated host on every write in this invocation.
    async fn execute(&self, command: UpdatesCommand) -> Result<()> {
        let host = match &command {
            UpdatesCommand::Mode {
                command: ModeCommand::Set { confirm, .. },
            }
            | UpdatesCommand::Topic {
                command:
                    TopicCommand::Create { confirm, .. }
                    | TopicCommand::Edit { confirm, .. }
                    | TopicCommand::Delete { confirm, .. },
            } => Some(self.identify(Some(confirm)).await?),
            UpdatesCommand::Unsubscribe { confirm, topic, .. } if confirm != topic => {
                return Err(Error::InvalidInput("confirm the exact topic"));
            }
            UpdatesCommand::Discard { .. }
            | UpdatesCommand::Cancel { .. }
            | UpdatesCommand::Subscribe { .. }
            | UpdatesCommand::Unsubscribe { .. }
            | UpdatesCommand::Preview { .. }
            | UpdatesCommand::Resolve { .. }
            | UpdatesCommand::Test { dry_run: false, .. } => Some(self.identify(None).await?),
            _ => None,
        };
        if let UpdatesCommand::Send {
            id,
            confirm,
            review,
            only_user,
            dry_run: false,
            max_messages,
        } = command
        {
            let request = ConfirmRequest {
                confirm: confirm.ok_or(Error::InvalidInput("confirm the release key"))?,
                review: review.ok_or(Error::InvalidInput("missing review checksum"))?,
                only_user,
            };
            let host = self.identify(None).await?;
            return self.send(id, request, max_messages, &host).await;
        }
        let selection = match &command {
            UpdatesCommand::Test {
                dry_run: true,
                only_user,
                ..
            }
            | UpdatesCommand::Send {
                dry_run: true,
                only_user,
                ..
            } => Some(*only_user),
            _ => None,
        };
        let body_only = matches!(command, UpdatesCommand::Show { part: Some(_), .. });
        let mut request = self.build(command)?;
        if let Some(host) = host {
            request = request.header("X-Confirm-Host", host);
        }
        let data: Value = self.client.execute(request).await?;
        if let Some(only_user) = selection {
            check_selection(&data, only_user)?;
        }
        if body_only && self.runtime.format == Format::Table {
            let body = data["body"]
                .as_str()
                .ok_or_else(|| Error::InvalidResponse("missing body".into()))?;
            print!("{body}");
        } else {
            println!("{}", render(&data, self.runtime.format));
        }
        Ok(())
    }

    /// Keep account selectors in request bodies. Only list filters go into
    /// queries.
    fn build(&self, command: UpdatesCommand) -> Result<RequestBuilder> {
        let get = |path: &str| self.request(Method::GET, path);
        let post = |path: &str| self.request(Method::POST, path);
        Ok(match command {
            UpdatesCommand::Doctor => get("doctor"),
            UpdatesCommand::Topics {
                topic: Some(key), ..
            } => get(&topic_path(&key)?),
            UpdatesCommand::Topics {
                topic: None,
                all,
                page,
            } => get("topics").query(&ListQuery {
                all: Some(all),
                ..pagination(page)
            }),
            UpdatesCommand::Topic { command } => match command {
                TopicCommand::Create { key, label, .. } => {
                    topic_path(&key)?;
                    post("topics").json(&TopicCreateRequest {
                        key,
                        label: topic_label(&label)?,
                    })
                }
                TopicCommand::Edit { key, label, .. } => self
                    .request(Method::PATCH, &topic_path(&key)?)
                    .json(&TopicEditRequest {
                        label: topic_label(&label)?,
                    }),
                TopicCommand::Delete { key, .. } => {
                    self.request(Method::DELETE, &topic_path(&key)?)
                }
            },
            UpdatesCommand::Mode {
                command:
                    ModeCommand::Set {
                        mode,
                        revision,
                        confirm,
                    },
            } => self.request(Method::PUT, "mode").json(&ModeRequest {
                mode,
                revision,
                confirm,
            }),
            UpdatesCommand::User {
                user,
                topic,
                history,
                page,
            } => post("users/lookup")
                .query(&ListQuery {
                    topic,
                    history: Some(history),
                    ..pagination(page)
                })
                .json(&user_target(&user)),
            UpdatesCommand::Subscribers {
                topic,
                state,
                eligible,
                page,
            } => get(&format!("{}/subscribers", topic_path(&topic)?)).query(&ListQuery {
                state: Some(state),
                eligible: eligibility(eligible.as_deref()),
                ..pagination(page)
            }),
            UpdatesCommand::Subscribe { user_uuid, topic } => {
                post("subscribe").json(&SubscribeRequest {
                    user_id: user_uuid,
                    topic,
                })
            }
            UpdatesCommand::Unsubscribe {
                user,
                topic,
                subscription,
                confirm,
            } => post("unsubscribe").json(&UnsubscribeRequest {
                user: user_target(&user),
                topic,
                subscription,
                confirm,
            }),
            UpdatesCommand::Releases {
                topic,
                key,
                state,
                page,
            } => get("releases").query(&ListQuery {
                topic,
                key,
                state,
                ..pagination(page)
            }),
            UpdatesCommand::Recipients {
                id,
                state,
                eligible,
                user,
                tests,
                page,
            } => post(&format!("releases/{id}/recipients"))
                .query(&ListQuery {
                    state,
                    eligible: eligibility(eligible.as_deref()),
                    tests: Some(tests),
                    ..pagination(page)
                })
                .json(&RecipientsRequest {
                    user: user.as_deref().map(user_target),
                }),
            UpdatesCommand::Attempts { recipient_id, page } => {
                get(&format!("recipients/{recipient_id}/attempts")).query(&pagination(page))
            }
            UpdatesCommand::Preview {
                topic,
                key,
                subject,
                body,
                replace,
                test_only,
            } => {
                let body = if body.as_os_str() == "-" {
                    let mut text = String::new();
                    io::stdin().read_to_string(&mut text)?;
                    text
                } else {
                    fs::read_to_string(body)?
                };
                post("releases/preview").json(&PreviewRequest {
                    topic,
                    key,
                    subject,
                    body,
                    replace,
                    test_only,
                })
            }
            UpdatesCommand::Show { id, part } => {
                let request = self.request(Method::GET, &format!("releases/{id}"));
                if let Some(part) = part {
                    request.query(&[("part", part)])
                } else {
                    request
                }
            }
            UpdatesCommand::Discard { id, confirm } => {
                post(&format!("releases/{id}/discard")).json(&KeyRequest { confirm })
            }
            UpdatesCommand::Cancel { id, confirm } => {
                post(&format!("releases/{id}/cancel")).json(&KeyRequest { confirm })
            }
            UpdatesCommand::Test {
                id,
                request,
                only_user,
                dry_run: true,
                ..
            } => post(&format!("releases/{id}/dry-run")).json(&DryRunRequest {
                operation: "test".into(),
                request: Some(request),
                only_user,
                confirm: None,
            }),
            UpdatesCommand::Send {
                id,
                confirm,
                only_user,
                dry_run: true,
                ..
            } => post(&format!("releases/{id}/dry-run")).json(&DryRunRequest {
                operation: "send".into(),
                request: None,
                only_user,
                confirm,
            }),
            UpdatesCommand::Test {
                id,
                request,
                only_user,
                review,
                ..
            } => post(&format!("releases/{id}/test")).json(&TestRequest {
                request,
                only_user,
                review: review.ok_or(Error::InvalidInput("missing review checksum"))?,
            }),
            UpdatesCommand::Resolve {
                attempt_id,
                outcome,
                message_id,
                evidence,
                retry,
                confirm,
            } => {
                if (message_id.is_some() && outcome.as_deref() != Some("accepted"))
                    || (retry && outcome.as_deref().is_some_and(|o| o != "temporary"))
                {
                    return Err(Error::InvalidInput(
                        "only acceptance takes a message ID and only temporary rejection permits a retry",
                    ));
                }
                post(&format!("attempts/{attempt_id}/resolve")).json(&ResolveRequest {
                    outcome,
                    message_id,
                    evidence,
                    retry,
                    confirm,
                })
            }
            UpdatesCommand::Send { .. } => unreachable!("send has its own request loop"),
        })
    }

    /// Fetch the summary once, even after an uncertain submission. Keep the
    /// first error.
    async fn send(
        &self,
        id: Uuid,
        confirm: ConfirmRequest,
        limit: Option<NonZeroU64>,
        host: &str,
    ) -> Result<()> {
        let result = self.dispatch(id, confirm, limit, host).await;
        let summary: Result<Value> = self
            .client
            .execute(self.request(Method::GET, &format!("releases/{id}")))
            .await;
        if let Ok(data) = &summary {
            println!("{}", render(data, self.runtime.format));
        } else {
            eprintln!("Inspect the release with updates show {id} before continuing.");
        }
        result?;
        check_summary(id, &summary?)
    }

    /// Pin one control revision. Never repeat a failed step.
    async fn dispatch(
        &self,
        id: Uuid,
        confirm: ConfirmRequest,
        limit: Option<NonZeroU64>,
        host: &str,
    ) -> Result<()> {
        let response: ConfirmResponse = self
            .client
            .execute(
                self.request(Method::POST, &format!("releases/{id}/confirm"))
                    .header("X-Confirm-Host", host)
                    .json(&confirm),
            )
            .await?;
        if !self.runtime.quiet {
            eprintln!(
                "Skipped {} recipients who no longer qualify.",
                response.skipped
            );
        }
        if response.empty {
            return Ok(());
        }
        let step = StepRequest {
            confirm: confirm.confirm,
            review: confirm.review,
            only_user: confirm.only_user,
            revision: response.revision,
        };
        let mut submitted = 0;
        loop {
            let response: StepResponse = self
                .client
                .execute(
                    self.request(Method::POST, &format!("releases/{id}/step"))
                        .header("X-Confirm-Host", host)
                        .json(&step),
                )
                .await?;
            submitted += u64::from(response.submitted);
            if !self.runtime.quiet
                && let Some(recipient) = response.recipient_id
            {
                eprintln!(
                    "{recipient} {}",
                    response.outcome.as_deref().unwrap_or("unknown")
                );
            }
            if response.submitted && response.outcome.as_deref() != Some("accepted") {
                return Err(Error::Incomplete(id));
            }
            if response.pending
                && !response.submitted
                && response.recipient_id.is_none()
                && response.wait_ms == 0
            {
                return Err(Error::InvalidResponse("Missing pacing interval".into()));
            }
            if !response.pending || limit.is_some_and(|n| submitted >= n.get()) {
                return Ok(());
            }
            if response.wait_ms > 0 {
                sleep(Duration::from_millis(response.wait_ms)).await;
            }
        }
    }
}

/// Refuse to display a checksum for a truncated or misdirected selection.
fn check_selection(data: &Value, only_user: Option<Uuid>) -> Result<()> {
    let recipients = data["recipients"]
        .as_array()
        .ok_or_else(|| Error::InvalidResponse("missing destinations".into()))?;
    if data["count"].as_u64() != Some(recipients.len() as u64)
        || recipients.iter().any(|row| {
            row["address"].as_str().is_none_or(str::is_empty)
                || row["user_id"]
                    .as_str()
                    .is_none_or(|id| Uuid::parse_str(id).is_err())
        })
    {
        return Err(Error::InvalidResponse("incomplete destination list".into()));
    }
    if let Some(id) = only_user
        && (recipients.len() != 1 || recipients[0]["user_id"] != id.to_string())
    {
        return Err(Error::InvalidResponse("unexpected sole destination".into()));
    }
    Ok(())
}

/// Only the send command treats an incomplete release as an error.
fn check_summary(id: Uuid, summary: &Value) -> Result<()> {
    let counts = summary["counts"]
        .as_object()
        .ok_or_else(|| Error::InvalidResponse("missing release counts".into()))?;
    for state in ["pending", "in_flight", "failed", "unknown"] {
        if let Some(count) = counts.get(state) {
            match count.as_u64() {
                Some(0) => {}
                Some(_) => return Err(Error::Incomplete(id)),
                None => return Err(Error::InvalidResponse("invalid release counts".into())),
            }
        }
    }
    Ok(())
}

/// Convert the CLI's yes/no spelling to the API filter.
fn eligibility(value: Option<&str>) -> Option<bool> {
    value.map(|value| value == "yes")
}

/// Share pagination across account, topic, and delivery queries.
fn pagination(page: ListArgs) -> ListQuery {
    ListQuery {
        limit: Some(page.limit),
        cursor: page.cursor,
        ..ListQuery::default()
    }
}

/// Render one response document, preserving the cursor and structured counts.
fn render(data: &Value, format: Format) -> String {
    let Some(fields) = data.as_object().filter(|_| format == Format::Table) else {
        return format!("{data:#}");
    };
    let mut sections = Vec::new();
    let mut table = Table::new();
    for (name, value) in fields {
        if name != "items" && !value.is_null() {
            table.add_row([name.to_owned(), cell(value)]);
        }
    }
    if let Some(items) = data["items"].as_array() {
        let mut rows = Table::new();
        let mut columns = Vec::new();
        for key in items
            .iter()
            .filter_map(Value::as_object)
            .flat_map(|row| row.keys())
        {
            if !columns.contains(&key) {
                columns.push(key);
            }
        }
        if columns.is_empty() {
            sections.push("No results.".into());
        } else {
            rows.set_header(&columns);
            for item in items {
                rows.add_row(columns.iter().map(|name| cell(&item[*name])));
            }
            sections.push(rows.to_string());
        }
    }
    if !table.is_empty() {
        sections.push(table.to_string());
    }
    sections.join("\n")
}

/// Keep strings copyable, including multiline message bodies.
fn cell(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| format!("{value:#}"), String::from)
}

#[cfg(test)]
mod tests;
