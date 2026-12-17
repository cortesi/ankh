//! The table output of the `bug-reports` command group.

use chrono::{DateTime, Utc};
use comfy_table::Table;
use pinpoint_types::admin::{DeleteResponse, ListBugReportsResponse, Sender};

use crate::reports::ShowOutput;

/// Formats a time as `YYYY-MM-DD HH:MM`.
fn time(time: DateTime<Utc>) -> String {
    time.format("%Y-%m-%d %H:%M").to_string()
}

/// Formats a sender: the email while the account exists, and the label.
fn sender(sender: &Sender) -> String {
    match &sender.email {
        Some(email) => format!("{email} ({})", sender.label),
        None => format!("deleted account ({})", sender.label),
    }
}

/// Renders a page of bug reports.
pub fn list_table(list: &ListBugReportsResponse) -> String {
    let mut table = Table::new();
    table.set_header(vec![
        "Report ID",
        "Kind",
        "State",
        "Sender",
        "Received",
        "Size",
    ]);
    for report in &list.bug_reports {
        table.add_row(vec![
            report.report_id.to_string(),
            report.kind.to_string(),
            report.triage.to_string(),
            sender(&report.sender),
            time(report.received_at),
            report.bundle_size.to_string(),
        ]);
    }
    table.to_string()
}

/// Renders one bug report: its fields, its metadata map, its parts, and its
/// report links.
pub fn show_table(show: &ShowOutput) -> String {
    let report = &show.report;
    let mut fields = Table::new();
    let rows = [
        ("Report ID", report.report_id.to_string()),
        ("Kind", report.kind.to_string()),
        ("State", report.triage.to_string()),
        (
            "State changed",
            report.triage_changed_at.map(time).unwrap_or_default(),
        ),
        ("Note", report.triage_note.clone().unwrap_or_default()),
        ("Sender", sender(&report.sender)),
        ("Received", time(report.received_at)),
        ("Bundle size", report.bundle_size.to_string()),
        ("Manifest hash", report.manifest_sha256.clone()),
    ];
    for (key, value) in rows {
        fields.add_row(vec![key.to_owned(), value]);
    }
    let mut sections = vec![fields.to_string()];
    if !show.links.is_empty() {
        let mut links = Table::new();
        links.set_header(vec!["Link", "Value", "Route"]);
        for link in &show.links {
            links.add_row(vec![
                link.label.clone(),
                link.value.clone(),
                link.route.clone().unwrap_or_default(),
            ]);
        }
        sections.push(links.to_string());
    }
    if !report.manifest.metadata.is_empty() {
        let mut metadata = Table::new();
        metadata.set_header(vec!["Metadata", "Value"]);
        for (key, value) in &report.manifest.metadata {
            metadata.add_row(vec![key.clone(), value.clone()]);
        }
        sections.push(metadata.to_string());
    }
    let mut parts = Table::new();
    parts.set_header(vec!["Part", "Media type", "Size", "Consent"]);
    for part in &report.parts {
        let consent = report
            .manifest
            .parts
            .iter()
            .find(|entry| entry.id.as_str() == part.part_id)
            .and_then(|entry| serde_json::to_value(entry.consent).ok())
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_default();
        parts.add_row(vec![
            part.part_id.clone(),
            part.media_type.clone(),
            part.size.to_string(),
            consent,
        ]);
    }
    sections.push(parts.to_string());
    sections.join("\n\n")
}

/// Renders the deletion of a bug report.
pub fn delete_table(delete: &DeleteResponse) -> String {
    format!(
        "Deleted bug report {} and {} parts",
        delete.report_id, delete.deleted_blobs
    )
}
