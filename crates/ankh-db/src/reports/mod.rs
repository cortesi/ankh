//! Pinpoint report queries, triage, and migrations. List and triage queries
//! never read attachment bytes.

mod error;
mod legacy;
pub mod test_support;
mod triage;

use std::result;

use chrono::{DateTime, Utc};
pub use error::Error;
pub(crate) use legacy::verify_legacy;
use pinpoint_types::ReportId;
use tokio_postgres::{Client, Row};
pub use triage::{TriageError, TriageEvent, TriageState, UnknownTriageState, transition};

use crate::{DeviceSession, ParsedCursor, UserId, make_cursor};

/// The result type of `ankh-db::reports`.
pub type Result<T> = result::Result<T, Error>;

/// Frozen Pinpoint 1 from e74ee618a5aac0762552349ca3d7f0cc4de1cf8a.
pub const LEGACY_SCHEMA: &str = include_str!("../../sql/reports/v1.sql");

/// Drop only after the migration runner has verified the legacy schema.
pub const RESET: &str = "DROP TABLE bug_report_parts, bug_reports, pinpoint_schema_version;";

/// Pinpoint 2, installed directly on a fresh database.
pub const SCHEMA: &str = include_str!("../../sql/reports/v2.sql");

/// A bug report to store, after the server checked each part against the
/// manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReport {
    /// The report ID, which is the idempotency key of the upload.
    pub id: ReportId,
    /// The kind of the bug report.
    pub kind: String,
    /// The JSON of the manifest, as the bundle holds it.
    pub manifest_json: String,
    /// The SHA-256 of the manifest JSON, as lowercase hex.
    pub manifest_sha256: String,
    /// The byte size of the encoded bundle.
    pub bundle_size: u64,
    /// The parts, in manifest order.
    pub parts: Vec<NewPart>,
}

/// One part of a bug report to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPart {
    /// The ID of the part in the manifest.
    pub part_id: String,
    /// The media type of the bytes.
    pub media_type: String,
    /// The byte size of the part.
    pub size: u64,
    /// The SHA-256 of the bytes, as lowercase hex.
    pub sha256: String,
    /// The validated part bytes.
    pub content: Vec<u8>,
}

/// A stored bug report, without its manifest and its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReport {
    /// The report ID.
    pub id: ReportId,
    /// The account that sent the bug report.
    pub user_id: UserId,
    /// A label of the sender that does not identify the user.
    pub sender_label: String,
    /// The kind of the bug report.
    pub kind: String,
    /// The SHA-256 of the manifest JSON, as lowercase hex.
    pub manifest_sha256: String,
    /// The byte size of the encoded bundle.
    pub bundle_size: u64,
    /// The triage state.
    pub triage: TriageState,
    /// The triage note of the owner.
    pub triage_note: Option<String>,
    /// When the server stored the bug report.
    pub received_at: DateTime<Utc>,
    /// When the triage state last changed, if it changed.
    pub triage_changed_at: Option<DateTime<Utc>>,
}

/// A stored bug report, with the email of the account of its sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportView {
    /// The bug report.
    pub report: StoredReport,
    /// The email of the account that sent the bug report.
    pub sender_email: Option<String>,
}

/// One page of [`list_reports`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportPage {
    /// The bug reports, the newest first.
    pub reports: Vec<ReportView>,
    /// The cursor of the next page, when one follows.
    pub next_cursor: Option<String>,
}

/// A stored part of a bug report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPart {
    /// The ID of the part in the manifest.
    pub part_id: String,
    /// The media type of the bytes.
    pub media_type: String,
    /// The byte size of the part.
    pub size: u64,
    /// The SHA-256 of the bytes, as lowercase hex.
    pub sha256: String,
}

/// The outcome of [`insert_report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inserted {
    /// The store held no bug report with the ID, and stored this one.
    Created(StoredReport),
    /// The store held a bug report with the ID already, and kept it. The
    /// account and manifest match the upload.
    Existing(StoredReport),
}

/// The columns of a [`StoredReport`], in the order of [`stored_report`].
const REPORT_COLUMNS: &str = "id, user_id, sender_label, kind, manifest_sha256, bundle_size, \
     triage_state, triage_note, received_at, triage_changed_at";

/// The columns of a [`ReportView`], in the order of [`report_view`]: the
/// columns of [`REPORT_COLUMNS`], then the email of the sender.
const VIEW_COLUMNS: &str = "id, user_id, sender_label, kind, manifest_sha256, bundle_size, \
     triage_state, triage_note, received_at, triage_changed_at, \
     (SELECT email FROM users WHERE users.id = bug_reports.user_id)";

/// Stores a bug report and its parts in one transaction.
///
/// When the store holds a bug report with the same ID, it keeps that bug
/// report. Only the original sender and manifest can replay its receipt.
pub async fn insert_report(
    client: &mut Client,
    session: &DeviceSession,
    report: &NewReport,
) -> Result<Inserted> {
    insert_report_with_quota(client, session, report, || true).await
}

/// Charge quota only after winning the unique ID, before writing attachments.
/// Concurrent retries can return the original receipt even at the limit.
pub async fn insert_report_with_quota(
    client: &mut Client,
    session: &DeviceSession,
    report: &NewReport,
    take_quota: impl FnOnce() -> bool,
) -> Result<Inserted> {
    let bundle_size = size_column(report.bundle_size)?;
    let tx = client.transaction().await?;
    // Lock the account before the device, as suspension and deletion do.
    if tx
        .query_opt(
            "SELECT id FROM users WHERE id = $1 AND suspended_at IS NULL FOR UPDATE",
            &[&session.user_id.0],
        )
        .await?
        .is_none()
        || tx
            .query_opt(
                "SELECT id FROM device_sessions WHERE id = $1 AND user_id = $2
                         AND revoked_at IS NULL AND expires_at > clock_timestamp() FOR UPDATE",
                &[&session.id.0, &session.user_id.0],
            )
            .await?
            .is_none()
    {
        return Err(Error::InvalidDevice);
    }
    let inserted = tx
        .query_opt(
            &format!(
                "INSERT INTO bug_reports
                     (id, user_id, sender_label, kind, manifest, manifest_sha256, bundle_size)
                 VALUES ($1, $2, $3, $4, CAST($5::TEXT AS JSONB), $6, $7)
                 ON CONFLICT (id) DO NOTHING
                 RETURNING {REPORT_COLUMNS}"
            ),
            &[
                &report.id.uuid(),
                &session.user_id.0,
                &session.platform.as_str(),
                &report.kind,
                &report.manifest_json,
                &report.manifest_sha256,
                &bundle_size,
            ],
        )
        .await?;
    let Some(row) = inserted else {
        let row = tx
            .query_opt(
                &format!("SELECT {REPORT_COLUMNS} FROM bug_reports WHERE id = $1 FOR SHARE"),
                &[&report.id.uuid()],
            )
            .await?
            .ok_or(Error::ReportMissing(report.id.uuid()))?;
        let existing = stored_report(&row)?;
        if existing.user_id != session.user_id || existing.manifest_sha256 != report.manifest_sha256
        {
            return Err(Error::Conflict);
        }
        tx.commit().await?;
        return Ok(Inserted::Existing(existing));
    };
    if !take_quota() {
        return Err(Error::RateLimited);
    }
    let stored = stored_report(&row)?;
    for (position, part) in report.parts.iter().enumerate() {
        let position = i32::try_from(position).map_err(|_| Error::Size(position as u64))?;
        tx.execute(
            "INSERT INTO bug_report_parts
                 (report_id, position, part_id, media_type, size, sha256, content)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &report.id.uuid(),
                &position,
                &part.part_id,
                &part.media_type,
                &size_column(part.size)?,
                &part.sha256,
                &part.content,
            ],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Inserted::Created(stored))
}

/// Returns the bug report with this ID, if the store holds it.
pub async fn get_report(client: &Client, id: ReportId) -> Result<Option<StoredReport>> {
    let row = client
        .query_opt(
            &format!("SELECT {REPORT_COLUMNS} FROM bug_reports WHERE id = $1"),
            &[&id.uuid()],
        )
        .await?;
    row.as_ref().map(stored_report).transpose()
}

/// Returns the bug report with this ID and the email of its sender, if the
/// store holds it.
pub async fn get_report_view(client: &Client, id: ReportId) -> Result<Option<ReportView>> {
    let row = client
        .query_opt(
            &format!("SELECT {VIEW_COLUMNS} FROM bug_reports WHERE id = $1"),
            &[&id.uuid()],
        )
        .await?;
    row.as_ref().map(report_view).transpose()
}

/// Returns one page of the bug reports, the newest first, with the email of
/// each sender.
///
/// With `state`, the page holds only the bug reports in that triage state. The
/// page holds at most `limit` bug reports, after the bug report of `cursor`.
/// The cursor is the `next_cursor` of the page before, in the cursor format of
/// Ankh.
pub async fn list_reports(
    client: &Client,
    state: Option<TriageState>,
    limit: i64,
    cursor: Option<&str>,
) -> Result<ReportPage> {
    let cursor = cursor
        .map(|cursor| {
            ParsedCursor::parse(cursor).ok_or_else(|| Error::InvalidCursor(cursor.into()))
        })
        .transpose()?;
    let rows = client
        .query(
            &format!(
                "SELECT {VIEW_COLUMNS} FROM bug_reports
                 WHERE ($1::TEXT IS NULL OR triage_state = $1)
                   AND ($2::TIMESTAMPTZ IS NULL OR (received_at, id) < ($2, $3))
                 ORDER BY received_at DESC, id DESC
                 LIMIT $4"
            ),
            &[
                &state.map(TriageState::as_str),
                &cursor.as_ref().map(|cursor| cursor.time),
                &cursor.as_ref().map(|cursor| cursor.id),
                &limit.saturating_add(1),
            ],
        )
        .await?;
    let mut reports = rows
        .iter()
        .map(report_view)
        .collect::<Result<Vec<ReportView>>>()?;
    let more = reports.len() > usize::try_from(limit).unwrap_or(0);
    reports.truncate(usize::try_from(limit).unwrap_or(0));
    let next_cursor = more
        .then(|| reports.last())
        .flatten()
        .map(|last| make_cursor(&last.report.received_at, &last.report.id.uuid()));
    Ok(ReportPage {
        reports,
        next_cursor,
    })
}

/// Sets the triage note of the bug report with this ID, or clears it with
/// `None`.
pub async fn set_triage_note(client: &Client, id: ReportId, note: Option<&str>) -> Result<()> {
    let updated = client
        .execute(
            "UPDATE bug_reports SET triage_note = $2 WHERE id = $1",
            &[&id.uuid(), &note],
        )
        .await?;
    if updated == 0 {
        return Err(Error::ReportMissing(id.uuid()));
    }
    Ok(())
}

/// Delete the report. The foreign key removes the parts in the same statement.
pub async fn delete_report(client: &Client, id: ReportId) -> Result<usize> {
    let row = client
        .query_opt(
            "DELETE FROM bug_reports WHERE id = $1
         RETURNING (SELECT count(*) FROM bug_report_parts WHERE report_id = $1)",
            &[&id.uuid()],
        )
        .await?
        .ok_or(Error::ReportMissing(id.uuid()))?;
    let count: i64 = row.get(0);
    usize::try_from(count).map_err(|_| Error::Size(size_value(count)))
}

/// Read the media type and bytes of one attachment for an authorized download.
pub async fn part_content(
    client: &Client,
    id: ReportId,
    part: &str,
) -> Result<Option<(String, Vec<u8>)>> {
    let row = client.query_opt(
        "SELECT media_type, content FROM bug_report_parts WHERE report_id = $1 AND part_id = $2",
        &[&id.uuid(), &part]).await?;
    Ok(row.map(|row| (row.get(0), row.get(1))))
}

/// Returns the manifest JSON of the bug report with this ID.
pub async fn report_manifest(client: &Client, id: ReportId) -> Result<String> {
    let row = client
        .query_opt(
            "SELECT manifest::TEXT FROM bug_reports WHERE id = $1",
            &[&id.uuid()],
        )
        .await?
        .ok_or(Error::ReportMissing(id.uuid()))?;
    Ok(row.get(0))
}

/// Returns the parts of the bug report with this ID, in manifest order.
pub async fn report_parts(client: &Client, id: ReportId) -> Result<Vec<StoredPart>> {
    let rows = client
        .query(
            "SELECT part_id, media_type, size, sha256
             FROM bug_report_parts WHERE report_id = $1 ORDER BY position",
            &[&id.uuid()],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|row| StoredPart {
            part_id: row.get(0),
            media_type: row.get(1),
            size: size_value(row.get(2)),
            sha256: row.get(3),
        })
        .collect())
}

/// Applies a triage event to the bug report with this ID, and returns the
/// new state.
///
/// The transaction locks the row, so concurrent events serialize. A refusal
/// leaves the stored state unchanged.
pub async fn apply_triage(
    client: &mut Client,
    id: ReportId,
    event: TriageEvent,
) -> Result<TriageState> {
    let tx = client.transaction().await?;
    let row = tx
        .query_opt(
            "SELECT triage_state FROM bug_reports WHERE id = $1 FOR UPDATE",
            &[&id.uuid()],
        )
        .await?
        .ok_or(Error::ReportMissing(id.uuid()))?;
    let state: TriageState = row.get::<_, &str>(0).parse()?;
    let next = transition(state, event)?;
    tx.execute(
        "UPDATE bug_reports SET triage_state = $2, triage_changed_at = CURRENT_TIMESTAMP
         WHERE id = $1",
        &[&id.uuid(), &next.as_str()],
    )
    .await?;
    tx.commit().await?;
    Ok(next)
}

/// Reads a [`StoredReport`] from a row of [`REPORT_COLUMNS`].
fn stored_report(row: &Row) -> Result<StoredReport> {
    Ok(StoredReport {
        id: ReportId::from_uuid(row.get(0)),
        user_id: UserId(row.get(1)),
        sender_label: row.get(2),
        kind: row.get(3),
        manifest_sha256: row.get(4),
        bundle_size: size_value(row.get(5)),
        triage: row.get::<_, &str>(6).parse()?,
        triage_note: row.get(7),
        received_at: row.get(8),
        triage_changed_at: row.get(9),
    })
}

/// Reads a [`ReportView`] from a row of [`VIEW_COLUMNS`].
fn report_view(row: &Row) -> Result<ReportView> {
    Ok(ReportView {
        report: stored_report(row)?,
        sender_email: row.get(10),
    })
}

/// Converts a byte size to its `BIGINT` column.
fn size_column(size: u64) -> Result<i64> {
    i64::try_from(size).map_err(|_| Error::Size(size))
}

/// Converts a `BIGINT` size column, which a CHECK keeps non-negative.
fn size_value(size: i64) -> u64 {
    u64::try_from(size).expect("a CHECK constraint keeps each size non-negative")
}

/// Current report component revision.
pub const SCHEMA_VERSION: i32 = 2;
