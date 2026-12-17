//! The list of the bug reports of the person: the queued ones, with a queued
//! badge, and the sent ones, with their receipts.

use egui::{RichText, Ui};
use pinpoint_types::ReportId;

use crate::{
    ids,
    queue::{Entry, EntryState, PauseReason},
};

/// An action of the person in the list of bug reports. The host applies it to
/// its [`Outbox`](crate::Outbox).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportAction {
    /// Delete a bug report that the server has not received.
    Delete(ReportId),
    /// Copy a paused bundle without retrying its upload.
    Export(ReportId),
    /// Send a paused bug report with the current device session.
    Confirm(ReportId),
    /// Try the uploads again after an upload that did not reach the server.
    Retry,
}

/// Draws the list of bug reports, the newest first, and returns the actions
/// of the person.
///
/// `stalled` is [`Outbox::stalled`](crate::Outbox::stalled). `account` is the
/// account of the current device session: a paused bug report goes out again
/// only after the person confirms it with that account.
pub fn show_reports(
    ui: &mut Ui,
    entries: &[Entry],
    stalled: bool,
    account: Option<&str>,
) -> Vec<ReportAction> {
    let mut actions = Vec::new();
    if entries.is_empty() {
        return actions;
    }
    ui.label(RichText::new("Your bug reports").strong());
    let queued = entries
        .iter()
        .filter(|entry| matches!(entry.state, EntryState::Queued { .. }))
        .count();
    if stalled && queued > 0 {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "The server cannot be reached. {queued} bug reports wait in the queue."
            ));
            if ui
                .push_id(ids::RETRY, |ui| ui.button("Retry"))
                .inner
                .clicked()
            {
                actions.push(ReportAction::Retry);
            }
        });
    }
    for entry in entries.iter().rev() {
        ui.horizontal_wrapped(|ui| row(ui, entry, account, &mut actions));
    }
    actions
}

/// Draws the row of one bug report.
fn row(ui: &mut Ui, entry: &Entry, account: Option<&str>, actions: &mut Vec<ReportAction>) {
    ui.label(badge(&entry.state));
    ui.label(format!("{} {}", entry.kind, short_id(entry.report_id)));
    match &entry.state {
        EntryState::Queued { binding } | EntryState::Uploading { binding } => {
            ui.label(format!("as {}", binding.account));
        }
        EntryState::Sent { account, receipt } => {
            ui.label(format!(
                "as {account}, received {}, receipt {}",
                receipt.received_at.format("%Y-%m-%d %H:%M UTC"),
                &receipt.manifest_sha256[..receipt.manifest_sha256.len().min(12)]
            ));
        }
        EntryState::Paused {
            reason: reason @ (PauseReason::TooLarge | PauseReason::Changed),
            ..
        } => {
            ui.label(if *reason == PauseReason::Changed {
                "The saved file changed. Export it and review a new report."
            } else {
                "Too large to send. Export it and review a smaller report."
            });
        }
        EntryState::Paused { reason, .. } => {
            ui.label(if *reason == PauseReason::SessionEnded {
                "The sign-in changed."
            } else {
                "The server refused the sign-in."
            });
            let label = account.map_or_else(
                || "Sign in to send".to_owned(),
                |account| format!("Send as {account}"),
            );
            let salt = ids::confirm_report(entry.report_id);
            let confirm = ui
                .push_id(&salt, |ui| {
                    ui.add_enabled(account.is_some(), egui::Button::new(label))
                })
                .inner;
            if confirm.clicked() {
                actions.push(ReportAction::Confirm(entry.report_id));
            }
        }
        EntryState::Failed { refusal, .. } => {
            ui.label(format!("The server refused it: {}", refusal.message));
        }
    }
    if matches!(entry.state, EntryState::Paused { .. })
        && ui
            .push_id(
                format!("pinpoint.reports.export.{}", entry.report_id),
                |ui| ui.button("Export"),
            )
            .inner
            .clicked()
    {
        actions.push(ReportAction::Export(entry.report_id));
    }
    let deletable = matches!(
        entry.state,
        EntryState::Queued { .. } | EntryState::Paused { .. } | EntryState::Failed { .. }
    );
    if deletable {
        let salt = ids::delete_report(entry.report_id);
        if ui.push_id(&salt, |ui| ui.button("Delete")).inner.clicked() {
            actions.push(ReportAction::Delete(entry.report_id));
        }
    }
}

/// Returns the badge of a queue state.
fn badge(state: &EntryState) -> RichText {
    let (text, strong) = match state {
        EntryState::Queued { .. } => ("Queued", true),
        EntryState::Uploading { .. } => ("Sending", true),
        EntryState::Sent { .. } => ("Sent", false),
        EntryState::Paused { .. } => ("Paused", true),
        EntryState::Failed { .. } => ("Refused", true),
    };
    let text = RichText::new(text).small();
    if strong { text.strong() } else { text }
}

/// Returns the first eight characters of a report ID.
fn short_id(report_id: ReportId) -> String {
    report_id.to_string().chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use egui_kittest::{Harness, kittest::Queryable as _};
    use uuid::Uuid;

    use super::*;
    use crate::queue::Binding;

    /// Returns an entry of report `index` in a state.
    fn entry(index: u128, state: EntryState) -> Entry {
        Entry {
            report_id: ReportId::from_uuid(Uuid::from_u128(index)),
            kind: "app_bug".into(),
            manifest_sha256: "aa".into(),
            size: 3,
            state,
        }
    }

    #[test]
    fn a_queued_report_has_a_badge_and_a_delete() {
        let entries = vec![
            entry(
                1,
                EntryState::Queued {
                    binding: Binding {
                        session_id: "s1".into(),
                        account: "name@example.com".into(),
                    },
                },
            ),
            entry(
                2,
                EntryState::Paused {
                    account: "name@example.com".into(),
                    reason: PauseReason::Unauthorized,
                },
            ),
        ];
        let mut harness = Harness::builder()
            .with_size(egui::vec2(800.0, 400.0))
            .build_ui_state(
                move |ui, actions: &mut Vec<ReportAction>| {
                    actions.extend(show_reports(ui, &entries, true, Some("other@example.com")));
                },
                Vec::new(),
            );
        harness.get_by_label("Queued");
        harness.get_by_label("Paused");
        harness.get_by_label("Send as other@example.com").click();
        harness.run();
        let paused = ReportId::from_uuid(Uuid::from_u128(2));
        assert!(harness.state().contains(&ReportAction::Confirm(paused)));
        harness.get_by_label("Retry").click();
        harness.run();
        assert!(harness.state().contains(&ReportAction::Retry));
        harness.get_all_by_label("Delete").next().unwrap().click();
        harness.run();
        assert!(
            harness
                .state()
                .iter()
                .any(|action| matches!(action, ReportAction::Delete(_)))
        );
    }
}
