//! The API of a submit: the route, the media type of the body, the receipt,
//! and the refusal. The client and the server use these types.
//!
//! A submit is `PUT /api/v1/bug-reports/{report_id}` with the bearer token of
//! the device session of the person. The body is the encoded bundle, with the
//! media type [`BUNDLE_MEDIA_TYPE`]. The report ID is the idempotency key: a
//! retry of the same bundle returns the receipt of the first submit, and makes
//! no second bug report.
//!
//! The answers:
//!
//! - 201 with a [`SubmitReceipt`]: the server stored the bug report.
//! - 200 with a [`SubmitReceipt`]: the server held the bug report already.
//! - 401: the device session is missing, expired, or revoked.
//! - 4xx with a [`SubmitRefusal`]: the server refused the bundle. The status is
//!   [`RefusalCode::status`].

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::manifest::ReportId;

/// Maximum size of the encoded bundle, including its manifest and frame
/// lengths.
pub const UPLOAD_LIMIT: u64 = 8 * 1024 * 1024;

/// The route of a submit, in the path syntax of Axum.
pub const SUBMIT_ROUTE: &str = "/api/v1/bug-reports/{report_id}";

/// The media type of the body of a submit: an encoded bundle.
pub const BUNDLE_MEDIA_TYPE: &str = "application/vnd.pinpoint.bundle";

/// Returns the path of the submit of a bug report.
pub fn submit_path(report_id: ReportId) -> String {
    format!("/api/v1/bug-reports/{report_id}")
}

/// The receipt of a submit: the server holds the bug report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitReceipt {
    /// The report ID.
    pub report_id: ReportId,
    /// When the server stored the bug report.
    pub received_at: DateTime<Utc>,
    /// The manifest hash of the stored bundle. The client compares it with the
    /// manifest hash of the bundle that it sent.
    pub manifest_sha256: String,
}

/// The refusal of a submit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitRefusal {
    /// The reason of the refusal.
    pub code: RefusalCode,
    /// A message for the person.
    pub message: String,
}

/// The reason of a refused submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
    /// The body is not a bundle of a supported format version.
    Malformed,
    /// The report ID of the manifest differs from the report ID of the path.
    ReportIdMismatch,
    /// The size or the hash of a part differs from its manifest entry.
    PartMismatch,
    /// The server holds another bug report with the same report ID.
    KeyConflict,
    /// The bundle is larger than the upload limit.
    TooLarge,
    /// The sender or the server sent too many bug reports in a short time.
    RateLimited,
}

impl RefusalCode {
    /// Returns the HTTP status of the refusal.
    pub const fn status(self) -> u16 {
        match self {
            Self::Malformed | Self::ReportIdMismatch => 400,
            Self::KeyConflict => 409,
            Self::TooLarge => 413,
            Self::PartMismatch => 422,
            Self::RateLimited => 429,
        }
    }

    /// Returns whether a later retry of the same bundle can succeed.
    pub const fn retryable(self) -> bool {
        matches!(self, Self::RateLimited)
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[test]
    fn the_route_and_the_path_agree() {
        let id = ReportId::from_uuid(Uuid::from_u128(7));
        let path = submit_path(id);
        let prefix = SUBMIT_ROUTE.trim_end_matches("{report_id}");
        assert_eq!(path, format!("{prefix}{id}"));
    }

    #[test]
    fn refusals_serialize_in_snake_case() {
        let refusal = SubmitRefusal {
            code: RefusalCode::PartMismatch,
            message: "m".into(),
        };
        assert_eq!(
            serde_json::to_string(&refusal).unwrap(),
            r#"{"code":"part_mismatch","message":"m"}"#
        );
        assert_eq!(RefusalCode::PartMismatch.status(), 422);
    }
}
