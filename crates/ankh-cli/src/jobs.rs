//! Shared job diagnostics. Only an explicit retry may request a new claim.

use ankh_types::jobs::{Doctor, Job};
use clap::Subcommand;
use comfy_table::Table;
use reqwest::Method;
use uuid::Uuid;

use crate::{CommonRuntime, Error, Render, Result, get_client, output::RenderTable};

/// Inspect background work and request safe retries.
#[derive(Debug, Clone, Subcommand)]
pub enum JobsCommand {
    /// List recent and unresolved jobs.
    List,
    /// Show one job.
    Inspect {
        /// Job UUID.
        id: Uuid,
    },
    /// Retry eligible product work. Mail needs a fresh request.
    Retry {
        /// Job UUID.
        id: Uuid,
    },
    /// Show account schema, live sessions, worker health and failures by
    /// action.
    Doctor,
}

/// Run a job command and confirm any retry before submitting it.
pub async fn run(runtime: &CommonRuntime, command: JobsCommand) -> Result<()> {
    let client = get_client(runtime)?;
    let path = "/admin/v1/jobs";
    match command {
        JobsCommand::List => client
            .execute::<Vec<Job>>(client.request(Method::GET, path))
            .await?
            .render(runtime.format),
        JobsCommand::Doctor => client
            .execute::<Doctor>(client.request(Method::GET, &format!("{path}/doctor")))
            .await?
            .render(runtime.format),
        JobsCommand::Inspect { id } => client
            .execute::<Job>(client.request(Method::GET, &format!("{path}/{id}")))
            .await?
            .render(runtime.format),
        JobsCommand::Retry { id } => {
            client.confirm(runtime, &format!("Request retry for job {id}"))?;
            let job = client.execute::<Job>(client.request(Method::POST,&format!("{path}/{id}/retry"))).await.map_err(|e|match e {
                Error::Api {status:409,..} => Error::InvalidInput("retry refused. Inspect the job and run jobs doctor. Request fresh account mail or resolve topic mail manually."),
                error => error,
            })?;
            job.render(runtime.format);
        }
    }
    Ok(())
}

/// Render job details with the same columns for single jobs and lists.
fn job_table<'a>(jobs: impl IntoIterator<Item = &'a Job>) -> Table {
    let mut table = Table::new();
    table.set_header([
        "ID",
        "Kind",
        "State",
        "Age (s)",
        "Attempts",
        "Next attempt",
        "Reason",
    ]);
    for job in jobs {
        table.add_row([
            job.id.to_string(),
            job.kind.clone(),
            job.state.clone(),
            job.age_seconds.to_string(),
            job.attempts.to_string(),
            job.next_attempt.as_deref().unwrap_or("-").into(),
            job.reason.as_deref().unwrap_or("-").into(),
        ]);
    }
    table
}

impl RenderTable for Vec<Job> {
    fn table(&self) -> Table {
        job_table(self)
    }
}

impl RenderTable for Job {
    fn table(&self) -> Table {
        job_table([self])
    }
}

impl RenderTable for Doctor {
    fn table(&self) -> Table {
        let mut table = Table::new();
        table.set_header(["Check", "Value"]);
        for (label, value) in [
            ("Paused", self.paused.to_string()),
            ("Stuck leases", self.stuck.to_string()),
            ("Overdue", self.overdue.to_string()),
            ("Quarantined", self.quarantined.to_string()),
            ("Uncertain", self.uncertain.to_string()),
        ] {
            table.add_row([label, value.as_str()]);
        }
        if let Some(report) = &self.account {
            table.add_row(["Product", report.product.as_str()]);
            let schema = report
                .schema_version
                .map_or_else(|| "missing".to_owned(), |v| v.to_string());
            for (label, value) in [
                (
                    "Account schema",
                    format!("{schema} (expected {})", report.expected_schema_version),
                ),
                (
                    "Missing account settings",
                    report.missing_settings.to_string(),
                ),
                (
                    "Missing worker control",
                    report.missing_worker_control.to_string(),
                ),
                ("Live web sessions", report.web_sessions.to_string()),
                ("Live device sessions", report.device_sessions.to_string()),
                (
                    "Oldest pending mail (s)",
                    report
                        .oldest_mail_seconds
                        .map_or_else(|| "-".into(), |age| age.to_string()),
                ),
                ("Stalled", report.stalled.to_string()),
            ] {
                table.add_row([label, value.as_str()]);
            }
            for action in &report.actions {
                table.add_row([
                    action.action.clone(),
                    format!(
                        "{} overdue, {} stuck, {} quarantined, {} uncertain",
                        action.overdue, action.stuck, action.quarantined, action.uncertain
                    ),
                ]);
            }
        }
        if let Some(counts) = &self.failures {
            table.add_row(["Hook failures (process)", &counts.hooks.to_string()]);
            table.add_row(["Audit failures (process)", &counts.audit.to_string()]);
        }
        table
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn doctor_shows_account_health_without_payloads() {
        let report:Doctor=serde_json::from_value(json!({
            "paused":false,"stuck":0,"overdue":12,"uncertain":0,"quarantined":0,
            "failures":{"hooks":2,"audit":3},
            "account":{"schema_version":5,"expected_schema_version":5,"product":"restless",
                "web_sessions":4,"device_sessions":7,"missing_settings":true,"missing_worker_control":false,
                "oldest_mail_seconds":126,"stalled":true,
                "actions":[{"action":"edge/status","overdue":12,"stuck":0,"quarantined":0,"uncertain":0,
                    "payload":"private"}]}
        })).unwrap();
        let table = report.table().to_string();
        for text in [
            "5 (expected 5)",
            "126",
            "edge/status",
            "12 overdue",
            "Audit failures",
            "Missing account settings",
        ] {
            assert!(table.contains(text), "{table}");
        }
        assert!(!table.contains("private"));
        assert!(!serde_json::to_string(&report).unwrap().contains("private"));
    }
}
