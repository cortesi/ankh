//! Bound the upload before buffering it. Verify every frame, even on replay.
//! The database locks the sender and checks the device again before insertion.

use std::{
    error::Error as _,
    io::{self, ErrorKind},
};

use ankh_db::{
    DeviceSession,
    reports::{
        Error as StoreError, Inserted, NewPart, NewReport, StoredReport, insert_report_with_quota,
    },
};
use axum::{
    Extension, Json,
    body::{Body, to_bytes},
    extract::Path,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use http_body_util::LengthLimitError;
use pinpoint_types::{
    HEADER_SIZE, LENGTH_SIZE, Manifest, ReportId,
    api::{RefusalCode, SubmitReceipt, SubmitRefusal},
    check_header, parse_manifest, sha256_hex,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::warn;
use uuid::Uuid;

use crate::{AnkhWebState, DeviceBearerSession, reports::BugReports};

/// The outcome of a submit that is not a receipt.
enum Refused {
    /// The bundle is refused, with the code and the message for the client.
    Bundle(RefusalCode, String),
    /// The device session ended while the upload was in progress.
    Unauthorized,
    /// The server failed.
    Internal(String),
}

impl Refused {
    /// Makes a refusal of the bundle.
    fn bundle(code: RefusalCode, message: impl Into<String>) -> Self {
        Self::Bundle(code, message.into())
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED.into_response(),
            Self::Bundle(code, message) => {
                let status = StatusCode::from_u16(code.status())
                    .expect("each refusal code has a valid HTTP status");
                (status, Json(SubmitRefusal { code, message })).into_response()
            }
            Self::Internal(message) => {
                warn!(%message, "bug report submit failed");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
            }
        }
    }
}

/// Converts a server failure into [`Refused::Internal`]. It takes the error by
/// value, as `map_err` gives it.
#[expect(
    clippy::needless_pass_by_value,
    reason = "map_err passes each error by value"
)]
fn internal(error: impl ToString) -> Refused {
    Refused::Internal(error.to_string())
}

/// Converts a read failure of the body into a refusal: a short body is
/// malformed, and another failure is a broken upload.
fn read_failure(error: &io::Error) -> Refused {
    let message = if error.kind() == ErrorKind::UnexpectedEof {
        "the bundle is truncated".to_owned()
    } else {
        format!("the upload failed: {error}")
    };
    Refused::bundle(RefusalCode::Malformed, message)
}

/// The handler of `PUT /api/v1/bug-reports/{report_id}`.
pub async fn submit(
    Extension(ankh): Extension<AnkhWebState>,
    Extension(state): Extension<BugReports>,
    DeviceBearerSession(session): DeviceBearerSession,
    Path(report_id): Path<Uuid>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let limit = state.inner.limits.upload_limit;
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|size| size > limit) {
        return too_large().into_response();
    }
    let Ok(_permit) = state.inner.uploads.try_acquire() else {
        return Refused::bundle(RefusalCode::RateLimited, "too many simultaneous uploads")
            .into_response();
    };
    let report_id = ReportId::from_uuid(report_id);
    match receive(&ankh, &state, &session, report_id, declared, body).await {
        Ok((status, receipt)) => (status, Json(receipt)).into_response(),
        Err(refused) => refused.into_response(),
    }
}

/// Reply consistently to declared and actual size violations.
fn too_large() -> Refused {
    Refused::bundle(
        RefusalCode::TooLarge,
        "the encoded report exceeds the upload limit",
    )
}

/// Receives one bundle, and returns the status and the receipt.
async fn receive(
    ankh: &AnkhWebState,
    state: &BugReports,
    session: &DeviceSession,
    report_id: ReportId,
    declared: Option<u64>,
    body: Body,
) -> Result<(StatusCode, SubmitReceipt), Refused> {
    let limit = usize::try_from(state.inner.limits.upload_limit).map_err(internal)?;
    let bytes = to_bytes(body, limit).await.map_err(|error| {
        if error
            .source()
            .is_some_and(|cause| cause.is::<LengthLimitError>())
        {
            too_large()
        } else {
            // A broken stream is retryable. A 413 would pause the file
            // indefinitely.
            Refused::Internal("interrupted bug report upload".into())
        }
    })?;
    let mut reader = bytes.as_ref();
    let head = read_head(&mut reader, state, report_id).await?;
    if head.bundle_size != bytes.len() as u64
        || declared.is_some_and(|size| size != head.bundle_size)
    {
        return Err(Refused::bundle(
            RefusalCode::Malformed,
            "the declared and actual lengths differ",
        ));
    }
    let parts = check_parts(&mut reader, &head).await?;
    let report = NewReport {
        id: report_id,
        kind: head.manifest.kind.as_str().to_owned(),
        manifest_json: head.manifest_json,
        manifest_sha256: head.manifest_sha256,
        bundle_size: head.bundle_size,
        parts,
    };
    let mut db = ankh.db_pool().get().await.map_err(internal)?;
    match insert_report_with_quota(db.client_mut(), session, &report, || {
        state.take_rate(session.user_id.0)
    })
    .await
    {
        Err(StoreError::RateLimited) => Err(Refused::bundle(
            RefusalCode::RateLimited,
            "too many bug reports in the last hour",
        )),
        Ok(Inserted::Created(stored)) => Ok((StatusCode::CREATED, receipt(&stored))),
        Ok(Inserted::Existing(stored)) => Ok((StatusCode::OK, receipt(&stored))),
        Err(StoreError::InvalidDevice) => Err(Refused::Unauthorized),
        Err(StoreError::Conflict) => Err(Refused::bundle(
            RefusalCode::KeyConflict,
            "another bug report has this report ID",
        )),
        Err(error) => Err(internal(error)),
    }
}

/// The header and the manifest of a bundle.
struct Head {
    /// The manifest.
    manifest: Manifest,
    /// The JSON of the manifest frame.
    manifest_json: String,
    /// The manifest hash.
    manifest_sha256: String,
    /// The byte size of the encoded bundle, from the frame lengths.
    bundle_size: u64,
}

/// Reads and checks the header and the manifest frame.
async fn read_head(
    reader: &mut (impl AsyncRead + Unpin),
    state: &BugReports,
    report_id: ReportId,
) -> Result<Head, Refused> {
    let limits = &state.inner.limits;
    let mut header = [0; HEADER_SIZE];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|error| read_failure(&error))?;
    check_header(&header)
        .map_err(|error| Refused::bundle(RefusalCode::Malformed, error.to_string()))?;
    let manifest_len = read_length(reader).await?;
    if manifest_len > limits.manifest_limit {
        return Err(Refused::bundle(
            RefusalCode::TooLarge,
            format!(
                "the manifest has {manifest_len} bytes, more than the limit of {}",
                limits.manifest_limit
            ),
        ));
    }
    let mut json = vec![0; usize::try_from(manifest_len).map_err(internal)?];
    reader
        .read_exact(&mut json)
        .await
        .map_err(|error| read_failure(&error))?;
    let manifest = parse_manifest(&json)
        .map_err(|error| Refused::bundle(RefusalCode::Malformed, error.to_string()))?;
    if manifest.report_id != report_id {
        return Err(Refused::bundle(
            RefusalCode::ReportIdMismatch,
            format!(
                "the manifest names report {}, but the path names {report_id}",
                manifest.report_id
            ),
        ));
    }
    let frames = u64::try_from(LENGTH_SIZE).map_err(internal)?;
    let bundle_size = manifest
        .parts
        .iter()
        .try_fold(
            u64::try_from(HEADER_SIZE).map_err(internal)? + frames + manifest_len,
            |total, entry| total.checked_add(frames)?.checked_add(entry.size),
        )
        .unwrap_or(u64::MAX);
    if bundle_size > limits.upload_limit {
        return Err(Refused::bundle(
            RefusalCode::TooLarge,
            format!(
                "the bundle has {bundle_size} bytes, more than the upload limit of {}",
                limits.upload_limit
            ),
        ));
    }
    let manifest_sha256 = sha256_hex(&json);
    let manifest_json = String::from_utf8(json)
        .map_err(|_| Refused::bundle(RefusalCode::Malformed, "the manifest is not UTF-8"))?;
    Ok(Head {
        manifest,
        manifest_json,
        manifest_sha256,
        bundle_size,
    })
}

/// Reads one frame length.
async fn read_length(reader: &mut (impl AsyncRead + Unpin)) -> Result<u64, Refused> {
    let mut length = [0; LENGTH_SIZE];
    reader
        .read_exact(&mut length)
        .await
        .map_err(|error| read_failure(&error))?;
    Ok(u64::from_le_bytes(length))
}

/// Check each frame against its manifest entry before opening a transaction.
async fn check_parts(reader: &mut &[u8], head: &Head) -> Result<Vec<NewPart>, Refused> {
    let mut parts = Vec::with_capacity(head.manifest.parts.len());
    for entry in &head.manifest.parts {
        let length = read_length(reader).await?;
        if length != entry.size {
            return Err(Refused::bundle(
                RefusalCode::PartMismatch,
                format!(
                    "part {} has {length} bytes, but the manifest records {}",
                    entry.id, entry.size
                ),
            ));
        }
        let mut content = vec![0; usize::try_from(length).map_err(internal)?];
        reader
            .read_exact(&mut content)
            .await
            .map_err(|error| read_failure(&error))?;
        if sha256_hex(&content) != entry.sha256 {
            return Err(Refused::bundle(
                RefusalCode::PartMismatch,
                format!("the hash of part {} differs from the manifest", entry.id),
            ));
        }
        parts.push(NewPart {
            part_id: entry.id.as_str().to_owned(),
            media_type: entry.media_type.clone(),
            size: entry.size,
            sha256: entry.sha256.clone(),
            content,
        });
    }
    Ok(parts)
}

/// Returns the receipt of a stored bug report.
fn receipt(stored: &StoredReport) -> SubmitReceipt {
    SubmitReceipt {
        report_id: stored.id,
        received_at: stored.received_at,
        manifest_sha256: stored.manifest_sha256.clone(),
    }
}
