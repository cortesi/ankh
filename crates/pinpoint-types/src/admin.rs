//! The admin API of triage: the routes, the requests, and the responses. The
//! server and the admin command group use these types.
//!
//! Each route needs the bearer token of a sysadmin of Ankh. A failure has the
//! error body of the Ankh admin API, `{"error":{"code":…,"message":…}}`.
//!
//! | Route | Answer |
//! | --- | --- |
//! | `GET /admin/v1/bug-reports?state=&limit=&cursor=` | [`ListBugReportsResponse`], the newest first |
//! | `GET /admin/v1/bug-reports/{report_id}` | [`BugReportDetail`] |
//! | `GET /admin/v1/bug-reports/{report_id}/parts/{part_id}` | The bytes of the part, with its media type |
//! | `POST /admin/v1/bug-reports/{report_id}/triage` | [`TriageRequest`] in, [`TriageResponse`] out |
//! | `PUT /admin/v1/bug-reports/{report_id}/note` | [`NoteRequest`] in, [`NoteResponse`] out |
//! | `DELETE /admin/v1/bug-reports/{report_id}` | [`DeleteResponse`] |
//!
//! The triage state machine refuses an event with 409 and a
//! [`TriageRefusalCode`] as the error code.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::manifest::{KindId, Manifest, ReportId};

/// The route of the list of bug reports.
pub const LIST_ROUTE: &str = "/admin/v1/bug-reports";

/// The route of one bug report: read and delete.
pub const REPORT_ROUTE: &str = "/admin/v1/bug-reports/{report_id}";

/// The route of the bytes of one part.
pub const PART_ROUTE: &str = "/admin/v1/bug-reports/{report_id}/parts/{part_id}";

/// The route of a triage event.
pub const TRIAGE_ROUTE: &str = "/admin/v1/bug-reports/{report_id}/triage";

/// The route of the triage note.
pub const NOTE_ROUTE: &str = "/admin/v1/bug-reports/{report_id}/note";

/// Returns the path of one bug report.
pub fn report_path(report_id: ReportId) -> String {
    format!("{LIST_ROUTE}/{report_id}")
}

/// Returns the path of the bytes of one part, with the part ID
/// percent-encoded as one path segment.
pub fn part_path(report_id: ReportId, part_id: &str) -> String {
    let mut segment = String::with_capacity(part_id.len());
    for byte in part_id.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            segment.push(char::from(byte));
        } else {
            segment.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("{LIST_ROUTE}/{report_id}/parts/{segment}")
}

/// Returns the path of a triage event of one bug report.
pub fn triage_path(report_id: ReportId) -> String {
    format!("{LIST_ROUTE}/{report_id}/triage")
}

/// Returns the path of the triage note of one bug report.
pub fn note_path(report_id: ReportId) -> String {
    format!("{LIST_ROUTE}/{report_id}/note")
}

/// The triage state of a bug report, as the admin API names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageState {
    /// The owner has not read the bug report.
    New,
    /// The owner has read the bug report.
    Triaged,
    /// The owner has archived the bug report.
    Archived,
}

impl TriageState {
    /// Returns the name of the state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Triaged => "triaged",
            Self::Archived => "archived",
        }
    }
}

impl fmt::Display for TriageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An event of the owner that changes the triage state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageEvent {
    /// Mark a new bug report as read: `new` to `triaged`.
    Triage,
    /// Archive a bug report that is not archived.
    Archive,
    /// Reopen an archived bug report: `archived` to `triaged`.
    Reopen,
}

/// The query of the list of bug reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListQuery {
    /// Only the bug reports in this triage state. Without it, each state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<TriageState>,
    /// The largest count of bug reports in the page. The server clamps it to
    /// the admin page limits of Ankh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    /// The cursor of the page, from the `next_cursor` of the page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// The sender of a bug report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sender {
    /// The email of the account, while the account exists.
    pub email: Option<String>,
    /// A label that does not identify the person, such as the platform of the
    /// device session.
    pub label: String,
}

/// One bug report in a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BugReportSummary {
    /// The report ID.
    pub report_id: ReportId,
    /// The kind of the bug report.
    pub kind: KindId,
    /// The triage state.
    pub triage: TriageState,
    /// The sender.
    pub sender: Sender,
    /// When the server stored the bug report.
    pub received_at: DateTime<Utc>,
    /// The byte size of the encoded bundle.
    pub bundle_size: u64,
}

/// One page of the list of bug reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListBugReportsResponse {
    /// The bug reports, the newest first.
    pub bug_reports: Vec<BugReportSummary>,
    /// The cursor of the next page, when one follows.
    pub next_cursor: Option<String>,
}

/// One stored part of a bug report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPartSummary {
    /// The ID of the part in the manifest.
    pub part_id: String,
    /// The media type of the bytes.
    pub media_type: String,
    /// The byte size of the part.
    pub size: u64,
    /// The SHA-256 of the bytes, as lowercase hex.
    pub sha256: String,
}

/// One bug report, with its manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BugReportDetail {
    /// The report ID.
    pub report_id: ReportId,
    /// The kind of the bug report.
    pub kind: KindId,
    /// The triage state.
    pub triage: TriageState,
    /// When the triage state last changed, if it changed.
    pub triage_changed_at: Option<DateTime<Utc>>,
    /// The triage note of the owner.
    pub triage_note: Option<String>,
    /// The sender.
    pub sender: Sender,
    /// When the server stored the bug report.
    pub received_at: DateTime<Utc>,
    /// The byte size of the encoded bundle.
    pub bundle_size: u64,
    /// The manifest hash.
    pub manifest_sha256: String,
    /// The manifest, with the consent record of each part and the metadata
    /// map.
    pub manifest: Manifest,
    /// The stored parts, in manifest order.
    pub parts: Vec<StoredPartSummary>,
}

/// The request of a triage event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageRequest {
    /// The event.
    pub event: TriageEvent,
}

/// The answer to an accepted triage event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageResponse {
    /// The report ID.
    pub report_id: ReportId,
    /// The new triage state.
    pub triage: TriageState,
}

/// The reason of a refused triage event, the error code of its 409.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageRefusalCode {
    /// The bug report is not new, so it cannot be triaged.
    NotNew,
    /// The bug report is archived already.
    AlreadyArchived,
    /// The bug report is not archived, so it cannot be reopened.
    NotArchived,
}

impl TriageRefusalCode {
    /// Returns the error code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotNew => "not_new",
            Self::AlreadyArchived => "already_archived",
            Self::NotArchived => "not_archived",
        }
    }
}

/// The request that sets or clears the triage note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteRequest {
    /// The note, or `None` to clear it.
    pub note: Option<String>,
}

/// The answer to a change of the triage note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteResponse {
    /// The report ID.
    pub report_id: ReportId,
    /// The triage note.
    pub triage_note: Option<String>,
}

/// The answer to the deletion of a bug report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteResponse {
    /// The report ID.
    pub report_id: ReportId,
    /// Number of deleted parts. Keep the original field name for JSON clients.
    pub deleted_blobs: usize,
    /// Always empty with transactional storage. Kept for JSON clients.
    pub orphaned_blobs: Vec<String>,
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[test]
    fn the_routes_and_the_paths_agree() {
        let id = ReportId::from_uuid(Uuid::from_u128(7));
        let fill = |route: &str| {
            route
                .replace("{report_id}", &id.to_string())
                .replace("{part_id}", "text")
        };
        assert_eq!(report_path(id), fill(REPORT_ROUTE));
        assert_eq!(part_path(id, "text"), fill(PART_ROUTE));
        assert_eq!(triage_path(id), fill(TRIAGE_ROUTE));
        assert_eq!(note_path(id), fill(NOTE_ROUTE));
        assert!(part_path(id, "a b/c").ends_with("/parts/a%20b%2Fc"));
    }

    #[test]
    fn the_names_of_the_wire_agree_with_as_str() {
        for state in [
            TriageState::New,
            TriageState::Triaged,
            TriageState::Archived,
        ] {
            assert_eq!(
                serde_json::to_string(&state).unwrap(),
                format!("\"{state}\"")
            );
        }
        for code in [
            TriageRefusalCode::NotNew,
            TriageRefusalCode::AlreadyArchived,
            TriageRefusalCode::NotArchived,
        ] {
            assert_eq!(
                serde_json::to_string(&code).unwrap(),
                format!("\"{}\"", code.as_str())
            );
        }
        assert_eq!(
            serde_json::to_string(&TriageRequest {
                event: TriageEvent::Reopen
            })
            .unwrap(),
            r#"{"event":"reopen"}"#
        );
    }
}
