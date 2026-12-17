//! The error type of `ankh-db::reports`.

use thiserror::Error;

use crate::reports::triage::{TriageError, UnknownTriageState};

/// A failure of a `ankh-db::reports` operation.
#[derive(Debug, Error)]
pub enum Error {
    /// The device or its account stopped authorizing submissions.
    #[error("the device session is no longer valid")]
    InvalidDevice,
    /// Another account or manifest already uses this report ID.
    #[error("another bug report has this report ID")]
    Conflict,
    /// This would create a new report and the sender has exhausted a quota.
    #[error("too many bug reports in the last hour")]
    RateLimited,
    /// Postgres refused a statement, or the connection failed.
    #[error("postgres: {0}")]
    Postgres(#[from] tokio_postgres::Error),
    /// The store holds no bug report with this ID.
    #[error("no bug report {0}")]
    ReportMissing(uuid::Uuid),
    /// The store holds a triage state that this crate does not know.
    #[error(transparent)]
    UnknownTriageState(#[from] UnknownTriageState),
    /// The triage state machine refused an event.
    #[error(transparent)]
    Triage(#[from] TriageError),
    /// A list cursor is not in the cursor format of Ankh.
    #[error("invalid cursor {0:?}")]
    InvalidCursor(String),
    /// A size does not fit the column of the store.
    #[error("a size of {0} bytes does not fit the store")]
    Size(u64),
}
