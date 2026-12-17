//! The `bug-reports` admin command group of `pinpoint`, on `ankh-cli`.
//!
//! A product CLI, such as `vadmin`, adds [`BugReportsCommand`] as a top-level
//! group beside the Ankh groups, and runs it with [`run_bug_reports`] on its
//! admin client and its global flags. The group is the triage interface of the
//! agent of the owner: with `--format json`, each command prints the JSON of
//! the admin API.
//!
//! The product supplies a [`LinkFn`], which derives the report links of a bug
//! report from its metadata map, such as the rule of a wrong finding. pinpoint
//! knows no product keys.

mod output;

use std::{
    io::{Write as _, stdout},
    path::PathBuf,
};

use clap::{Subcommand, ValueEnum};
use pinpoint_types::{
    ReportId,
    admin::{
        BugReportDetail, DeleteResponse, LIST_ROUTE, ListBugReportsResponse, ListQuery,
        NoteRequest, NoteResponse, TriageEvent, TriageRequest, TriageResponse, TriageState,
        note_path, part_path, report_path, triage_path,
    },
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use tokio::fs;
use uuid::Uuid;

use crate::{AdminClient, CommonRuntime, Format, ListArgs, Result, client::api_error, info};

/// A report link: a reference that the product derives from the metadata map
/// of a bug report, such as the rule of a wrong finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportLink {
    /// The kind of the reference, such as `rule` or `method`.
    pub rel: String,
    /// The label for a person, such as "Rule".
    pub label: String,
    /// The value, such as the rule ID.
    pub value: String,
    /// The address of the item in the product, such as the hash route of a
    /// viewer, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
}

/// Derives the report links of a bug report. A product without links passes
/// [`no_links`].
pub type LinkFn = fn(&BugReportDetail) -> Vec<ReportLink>;

/// The [`LinkFn`] of a product without report links.
pub fn no_links(_: &BugReportDetail) -> Vec<ReportLink> {
    Vec::new()
}

/// A triage state, as a command-line value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StateArg {
    /// Not read by the owner.
    New,
    /// Read by the owner.
    Triaged,
    /// Archived by the owner.
    Archived,
}

impl From<StateArg> for TriageState {
    fn from(state: StateArg) -> Self {
        match state {
            StateArg::New => Self::New,
            StateArg::Triaged => Self::Triaged,
            StateArg::Archived => Self::Archived,
        }
    }
}

/// A triage event, as a command-line value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EventArg {
    /// Mark a new bug report as read.
    Triage,
    /// Archive a bug report.
    Archive,
    /// Reopen an archived bug report.
    Reopen,
}

impl From<EventArg> for TriageEvent {
    fn from(event: EventArg) -> Self {
        match event {
            EventArg::Triage => Self::Triage,
            EventArg::Archive => Self::Archive,
            EventArg::Reopen => Self::Reopen,
        }
    }
}

/// The `bug-reports` command group.
#[derive(Subcommand, Debug, Clone)]
pub enum BugReportsCommand {
    /// List bug reports, the newest first.
    List {
        /// Only the bug reports in this triage state.
        #[arg(long, value_enum)]
        state: Option<StateArg>,
        /// Pagination controls.
        #[command(flatten)]
        list: ListArgs,
    },
    /// Show a bug report: its manifest, its parts, its sender, and its
    /// report links.
    Show {
        /// The report ID.
        report_id: Uuid,
    },
    /// Write the bytes of one part to a file, or to stdout.
    Part {
        /// The report ID.
        report_id: Uuid,
        /// The part ID, as `show` lists it.
        part_id: String,
        /// The file to write. Without it, the bytes go to stdout.
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Apply a triage event: `triage` (the default), `archive`, or `reopen`.
    Triage {
        /// The report ID.
        report_id: Uuid,
        /// The event.
        #[arg(value_enum, default_value = "triage")]
        event: EventArg,
    },
    /// Set the triage note, or clear it with `--clear`.
    Note {
        /// The report ID.
        report_id: Uuid,
        /// The note.
        #[arg(required_unless_present = "clear")]
        note: Option<String>,
        /// Clear the note.
        #[arg(long, conflicts_with = "note")]
        clear: bool,
    },
    /// Delete a bug report and its parts.
    Delete {
        /// The report ID.
        report_id: Uuid,
        /// Skip the confirmation prompt.
        #[arg(long, short)]
        yes: bool,
    },
}

/// A bug report with its report links: the output of `show`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShowOutput {
    /// The bug report.
    #[serde(flatten)]
    pub report: BugReportDetail,
    /// The report links that the product derives from the metadata map.
    pub links: Vec<ReportLink>,
}

/// The result of one command, before its output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// One page of bug reports.
    List(ListBugReportsResponse),
    /// One bug report.
    Show(Box<ShowOutput>),
    /// The bytes of one part.
    Part(Vec<u8>),
    /// The new triage state.
    Triage(TriageResponse),
    /// The triage note.
    Note(NoteResponse),
    /// The deletion of a bug report.
    Delete(DeleteResponse),
}

impl Outcome {
    /// Renders the outcome as a table or as JSON. The bytes of a part render
    /// as a line with their count: [`run_bug_reports`] writes the bytes
    /// themselves.
    pub fn render(&self, format: Format) -> String {
        match format {
            Format::Json => match self {
                Self::List(list) => json(list),
                Self::Show(show) => json(show),
                Self::Part(bytes) => json(&serde_json::json!({ "size": bytes.len() })),
                Self::Triage(triage) => json(triage),
                Self::Note(note) => json(note),
                Self::Delete(delete) => json(delete),
            },
            Format::Table => match self {
                Self::List(list) => output::list_table(list),
                Self::Show(show) => output::show_table(show),
                Self::Part(bytes) => format!("{} bytes", bytes.len()),
                Self::Triage(triage) => {
                    format!("Bug report {} is {}", triage.report_id, triage.triage)
                }
                Self::Note(note) => match &note.triage_note {
                    Some(text) => format!("Note of {}: {text}", note.report_id),
                    None => format!("Note of {} cleared", note.report_id),
                },
                Self::Delete(delete) => output::delete_table(delete),
            },
        }
    }
}

/// Serializes an output as pretty JSON.
fn json(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).expect("serialize output as JSON")
}

/// Runs one command against the admin API, without a prompt or an output, and
/// returns its outcome.
pub async fn execute(
    client: &AdminClient,
    command: BugReportsCommand,
    links: LinkFn,
) -> Result<Outcome> {
    Ok(match command {
        BugReportsCommand::List { state, list } => {
            let query = ListQuery {
                state: state.map(TriageState::from),
                limit: Some(list.limit),
                cursor: list.cursor,
            };
            let request = client.request(Method::GET, LIST_ROUTE).query(&query);
            Outcome::List(client.execute(request).await?)
        }
        BugReportsCommand::Show { report_id } => {
            let path = report_path(ReportId::from_uuid(report_id));
            let report: BugReportDetail =
                client.execute(client.request(Method::GET, &path)).await?;
            let links = links(&report);
            Outcome::Show(Box::new(ShowOutput { report, links }))
        }
        BugReportsCommand::Part {
            report_id, part_id, ..
        } => {
            let path = part_path(ReportId::from_uuid(report_id), &part_id);
            Outcome::Part(bytes(client, &path).await?)
        }
        BugReportsCommand::Triage { report_id, event } => {
            let path = triage_path(ReportId::from_uuid(report_id));
            let request = TriageRequest {
                event: event.into(),
            };
            let request = client.request(Method::POST, &path).json(&request);
            Outcome::Triage(client.execute(request).await?)
        }
        BugReportsCommand::Note {
            report_id, note, ..
        } => {
            let path = note_path(ReportId::from_uuid(report_id));
            let request = client
                .request(Method::PUT, &path)
                .json(&NoteRequest { note });
            Outcome::Note(client.execute(request).await?)
        }
        BugReportsCommand::Delete { report_id, .. } => {
            let path = report_path(ReportId::from_uuid(report_id));
            Outcome::Delete(
                client
                    .execute(client.request(Method::DELETE, &path))
                    .await?,
            )
        }
    })
}

/// Runs one command and prints its output: the `bug-reports` group of a
/// product CLI.
///
/// `delete` asks for a confirmation without `--yes`. `part` writes the bytes
/// to `--output`, or to stdout.
pub async fn run_bug_reports(
    client: &AdminClient,
    args: &CommonRuntime,
    command: BugReportsCommand,
    links: LinkFn,
) -> Result<()> {
    if let BugReportsCommand::Delete { report_id, .. } = &command {
        client.confirm(
            args,
            &format!("Delete report {report_id} and all attachments"),
        )?;
    }
    if let BugReportsCommand::Delete {
        report_id,
        yes: false,
    } = &command
        && args.expect_host.is_none()
    {
        let confirmed = inquire::Confirm::new(&format!("Delete bug report {report_id}?"))
            .with_default(false)
            .prompt()?;
        if !confirmed {
            info(args.quiet, "Cancelled");
            return Ok(());
        }
    }
    let output = match &command {
        BugReportsCommand::Part { output, .. } => Some(output.clone()),
        _ => None,
    };
    let outcome = execute(client, command, links).await?;
    match (output, &outcome) {
        (Some(Some(path)), Outcome::Part(bytes)) => {
            fs::write(&path, bytes).await?;
            info(
                args.quiet,
                &format!("Wrote {} bytes to {}", bytes.len(), path.display()),
            );
        }
        (Some(None), Outcome::Part(bytes)) => {
            let mut stdout = stdout().lock();
            stdout.write_all(bytes)?;
            stdout.flush()?;
        }
        _ => {
            if let Outcome::List(list) = &outcome
                && args.format == Format::Table
                && !args.quiet
                && let Some(cursor) = &list.next_cursor
            {
                println!("{}\nNext cursor: {cursor}", outcome.render(args.format));
            } else {
                println!("{}", outcome.render(args.format));
            }
        }
    }
    Ok(())
}

/// Reads the bytes of a `GET`. A failure has the error of the admin API.
async fn bytes(client: &AdminClient, path: &str) -> Result<Vec<u8>> {
    let response = client.request(Method::GET, path).send().await?;
    let status = response.status();
    let body = response.bytes().await?;
    if status.is_success() {
        return Ok(body.to_vec());
    }
    Err(api_error(status, &String::from_utf8_lossy(&body)))
}

#[cfg(test)]
mod tests {
    use std::iter;

    use clap::{Parser, error};

    use super::*;

    /// A command line with the group as its only command.
    #[derive(Debug, Parser)]
    struct Harness {
        /// The command.
        #[command(subcommand)]
        command: BugReportsCommand,
    }

    /// Parses the arguments after the binary name.
    fn parse(args: &[&str]) -> error::Result<BugReportsCommand> {
        Harness::try_parse_from(iter::once("test").chain(args.iter().copied()))
            .map(|harness| harness.command)
    }

    #[test]
    fn the_commands_parse() {
        let id = "00000000-0000-0000-0000-000000000007";
        assert!(matches!(
            parse(&["list", "--state", "triaged", "--limit", "5"]).unwrap(),
            BugReportsCommand::List { state: Some(StateArg::Triaged), list } if list.limit == 5
        ));
        assert!(matches!(
            parse(&["triage", id]).unwrap(),
            BugReportsCommand::Triage {
                event: EventArg::Triage,
                ..
            }
        ));
        assert!(matches!(
            parse(&["triage", id, "archive"]).unwrap(),
            BugReportsCommand::Triage {
                event: EventArg::Archive,
                ..
            }
        ));
        assert!(matches!(
            parse(&["note", id, "--clear"]).unwrap(),
            BugReportsCommand::Note {
                note: None,
                clear: true,
                ..
            }
        ));
        assert!(matches!(
            parse(&["part", id, "audit", "-o", "out.sqlite"]).unwrap(),
            BugReportsCommand::Part {
                output: Some(_),
                ..
            }
        ));
        for refused in [
            &["note", id][..],
            &["note", id, "n", "--clear"][..],
            &["triage", id, "close"][..],
            &["show", "not-a-uuid"][..],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }
}
