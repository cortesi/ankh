//! The admin routes of triage ([`pinpoint_types::admin`]). Each route
//! authenticates a sysadmin with the `SysadminAuth` extractor of Ankh, and a
//! change emits an admin audit event of Ankh.
//!
//! A failure has the error body of the Ankh admin API. The triage state
//! machine refuses an event with 409, and the error code is the
//! [`TriageRefusalCode`].

use ankh_constants::{ADMIN_LIST_DEFAULT_LIMIT, ADMIN_LIST_MAX_LIMIT};
use ankh_db::reports::{
    self, Error as StoreError, ReportView, TriageError, TriageEvent as StoreEvent,
    TriageState as StoredState,
};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{
        Path, Query,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use pinpoint_types::{
    KindId, ReportId,
    admin::{
        BugReportDetail, BugReportSummary, DeleteResponse, LIST_ROUTE, ListBugReportsResponse,
        ListQuery, NOTE_ROUTE, NoteRequest, NoteResponse, PART_ROUTE, REPORT_ROUTE, Sender,
        StoredPartSummary, TRIAGE_ROUTE, TriageEvent, TriageRefusalCode, TriageRequest,
        TriageResponse, TriageState,
    },
    parse_manifest,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    AdminAuditEvent, AdminAuditResult, AdminError, AnkhWebState, RequestContext, SysadminAuth,
    emit_admin_audit,
};

/// The target type of the admin audit events of this module.
const AUDIT_TARGET: &str = "bug_report";

/// Returns the router of the admin routes.
pub fn admin_router() -> Router {
    Router::new()
        .route(LIST_ROUTE, get(list))
        .route(REPORT_ROUTE, get(read).delete(delete))
        .route(PART_ROUTE, get(part))
        .route(TRIAGE_ROUTE, post(triage))
        .route(NOTE_ROUTE, put(note))
}

/// The failure of an admin route.
enum Failure {
    /// A failure with the error body of Ankh.
    Admin(AdminError),
    /// A refusal of the triage state machine: 409, with the refusal as the
    /// error code.
    Triage(TriageRefusalCode, String),
}

impl From<AdminError> for Failure {
    fn from(error: AdminError) -> Self {
        Self::Admin(error)
    }
}

/// The error body of the Ankh admin API, for a triage refusal.
#[derive(Serialize)]
struct ErrorBody {
    /// The error.
    error: ErrorDetail,
}

/// The detail of [`ErrorBody`].
#[derive(Serialize)]
struct ErrorDetail {
    /// The error code.
    code: &'static str,
    /// The message.
    message: String,
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        match self {
            Self::Admin(error) => error.into_response(),
            Self::Triage(code, message) => {
                let body = ErrorBody {
                    error: ErrorDetail {
                        code: code.as_str(),
                        message,
                    },
                };
                (StatusCode::CONFLICT, Json(body)).into_response()
            }
        }
    }
}

/// The result of an admin route.
type AdminRouteResult<T> = Result<T, Failure>;

/// Maps a failure of the store to an admin error.
fn store_error(error: StoreError) -> AdminError {
    match error {
        StoreError::ReportMissing(_) => AdminError::not_found("bug report not found"),
        StoreError::InvalidCursor(_) => AdminError::bad_request("invalid cursor"),
        other => AdminError::internal(format!("bug report store: {other}")),
    }
}

/// Maps a failure to get a database handle to an admin error.
#[expect(
    clippy::needless_pass_by_value,
    reason = "map_err passes each error by value"
)]
fn pool_error(error: ankh_db::Error) -> AdminError {
    AdminError::internal(format!("database error: {error}"))
}

/// Reads the report ID of a path, or refuses it with 400.
fn report_id(path: Result<Path<Uuid>, PathRejection>) -> Result<ReportId, AdminError> {
    let Path(id) = path.map_err(|_| AdminError::bad_request("invalid bug report ID"))?;
    Ok(ReportId::from_uuid(id))
}

/// Returns the wire name of a stored triage state.
const fn wire_state(state: StoredState) -> TriageState {
    match state {
        StoredState::New => TriageState::New,
        StoredState::Triaged => TriageState::Triaged,
        StoredState::Archived => TriageState::Archived,
    }
}

/// Returns the stored triage state of a wire name.
const fn store_state(state: TriageState) -> StoredState {
    match state {
        TriageState::New => StoredState::New,
        TriageState::Triaged => StoredState::Triaged,
        TriageState::Archived => StoredState::Archived,
    }
}

/// Returns the triage event of the state machine of a wire event.
const fn store_event(event: TriageEvent) -> StoreEvent {
    match event {
        TriageEvent::Triage => StoreEvent::Triage,
        TriageEvent::Archive => StoreEvent::Archive,
        TriageEvent::Reopen => StoreEvent::Reopen,
    }
}

/// Returns the refusal code of a refusal of the state machine.
const fn refusal_code(error: TriageError) -> TriageRefusalCode {
    match error {
        TriageError::NotNew(_) => TriageRefusalCode::NotNew,
        TriageError::AlreadyArchived => TriageRefusalCode::AlreadyArchived,
        TriageError::NotArchived(_) => TriageRefusalCode::NotArchived,
    }
}

/// Returns the sender of a stored bug report.
fn sender(view: &ReportView) -> Sender {
    Sender {
        email: view.sender_email.clone(),
        label: view.report.sender_label.clone(),
    }
}

/// Returns the summary of a stored bug report.
fn summary(view: &ReportView) -> BugReportSummary {
    BugReportSummary {
        report_id: view.report.id,
        kind: KindId::new(view.report.kind.as_str()),
        triage: wire_state(view.report.triage),
        sender: sender(view),
        received_at: view.report.received_at,
        bundle_size: view.report.bundle_size,
    }
}

/// Emits the admin audit event of a change to a bug report.
async fn audit(
    ankh: &AnkhWebState,
    admin: &ankh_db::SysadminInfo,
    action: &'static str,
    id: ReportId,
    ok: bool,
    ctx: &RequestContext,
) {
    let event = AdminAuditEvent::new(
        Some(admin.id),
        action,
        AUDIT_TARGET,
        id.to_string(),
        AdminAuditResult::from(ok),
        ctx,
    );
    emit_admin_audit(ankh, event).await;
}

/// `GET /admin/v1/bug-reports`: one page of the bug reports, the newest first.
async fn list(
    _auth: SysadminAuth,
    Extension(ankh): Extension<AnkhWebState>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> AdminRouteResult<Json<ListBugReportsResponse>> {
    let Query(query) = query.map_err(|rejection| AdminError::bad_request(rejection.body_text()))?;
    let limit = query
        .limit
        .unwrap_or(ADMIN_LIST_DEFAULT_LIMIT)
        .clamp(1, ADMIN_LIST_MAX_LIMIT);
    let db = ankh.db_pool().get().await.map_err(pool_error)?;
    let page = reports::list_reports(
        db.client(),
        query.state.map(store_state),
        limit,
        query.cursor.as_deref(),
    )
    .await
    .map_err(store_error)?;
    let bug_reports = page.reports.iter().map(summary).collect();
    Ok(Json(ListBugReportsResponse {
        bug_reports,
        next_cursor: page.next_cursor,
    }))
}

/// `GET /admin/v1/bug-reports/{report_id}`: one bug report with its manifest.
async fn read(
    _auth: SysadminAuth,
    Extension(ankh): Extension<AnkhWebState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> AdminRouteResult<Json<BugReportDetail>> {
    let id = report_id(path)?;
    let db = ankh.db_pool().get().await.map_err(pool_error)?;
    let view = reports::get_report_view(db.client(), id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| AdminError::not_found("bug report not found"))?;
    let manifest_json = reports::report_manifest(db.client(), id)
        .await
        .map_err(store_error)?;
    let manifest = parse_manifest(manifest_json.as_bytes())
        .map_err(|error| AdminError::internal(format!("stored manifest: {error}")))?;
    let parts = reports::report_parts(db.client(), id)
        .await
        .map_err(store_error)?
        .into_iter()
        .map(|part| StoredPartSummary {
            part_id: part.part_id,
            media_type: part.media_type,
            size: part.size,
            sha256: part.sha256,
        })
        .collect();
    let summary = summary(&view);
    Ok(Json(BugReportDetail {
        report_id: summary.report_id,
        kind: summary.kind,
        triage: summary.triage,
        triage_changed_at: view.report.triage_changed_at,
        triage_note: view.report.triage_note.clone(),
        sender: summary.sender,
        received_at: summary.received_at,
        bundle_size: summary.bundle_size,
        manifest_sha256: view.report.manifest_sha256.clone(),
        manifest,
        parts,
    }))
}

/// `GET /admin/v1/bug-reports/{report_id}/parts/{part_id}`: the bytes of one
/// part, with the media type of the part.
///
/// The answer is an attachment with `nosniff`, so a browser does not render
/// the bytes of a part as a page.
async fn part(
    _auth: SysadminAuth,
    Extension(ankh): Extension<AnkhWebState>,
    path: Result<Path<(Uuid, String)>, PathRejection>,
) -> AdminRouteResult<Response> {
    let Path((id, part_id)) = path.map_err(|_| AdminError::bad_request("invalid part path"))?;
    let id = ReportId::from_uuid(id);
    let db = ankh.db_pool().get().await.map_err(pool_error)?;
    let (media_type, content) = reports::part_content(db.client(), id, &part_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| AdminError::not_found("part not found"))?;
    let disposition = format!("attachment; filename=\"{part_id}\"");
    Ok((
        [
            (header::CONTENT_TYPE, media_type),
            (header::CONTENT_LENGTH, content.len().to_string()),
            (header::CONTENT_DISPOSITION, disposition),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
        ],
        Body::from(content),
    )
        .into_response())
}

/// `POST /admin/v1/bug-reports/{report_id}/triage`: applies a triage event
/// through the state machine.
async fn triage(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(ankh): Extension<AnkhWebState>,
    path: Result<Path<Uuid>, PathRejection>,
    request: Result<Json<TriageRequest>, JsonRejection>,
) -> AdminRouteResult<Json<TriageResponse>> {
    let id = report_id(path)?;
    let Json(request) =
        request.map_err(|rejection| AdminError::bad_request(rejection.body_text()))?;
    let result = {
        let mut db = ankh.db_pool().get().await.map_err(pool_error)?;
        reports::apply_triage(db.client_mut(), id, store_event(request.event)).await
    };
    audit(&ankh, &admin, "bug_report.triage", id, result.is_ok(), &ctx).await;
    match result {
        Ok(next) => Ok(Json(TriageResponse {
            report_id: id,
            triage: wire_state(next),
        })),
        Err(StoreError::Triage(error)) => {
            Err(Failure::Triage(refusal_code(error), error.to_string()))
        }
        Err(error) => Err(store_error(error).into()),
    }
}

/// `PUT /admin/v1/bug-reports/{report_id}/note`: sets or clears the triage
/// note.
async fn note(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(ankh): Extension<AnkhWebState>,
    path: Result<Path<Uuid>, PathRejection>,
    request: Result<Json<NoteRequest>, JsonRejection>,
) -> AdminRouteResult<Json<NoteResponse>> {
    let id = report_id(path)?;
    let Json(request) =
        request.map_err(|rejection| AdminError::bad_request(rejection.body_text()))?;
    let result = {
        let db = ankh.db_pool().get().await.map_err(pool_error)?;
        reports::set_triage_note(db.client(), id, request.note.as_deref()).await
    };
    audit(&ankh, &admin, "bug_report.note", id, result.is_ok(), &ctx).await;
    result.map_err(store_error)?;
    Ok(Json(NoteResponse {
        report_id: id,
        triage_note: request.note,
    }))
}

/// Delete a report and its parts in one statement.
async fn delete(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(ankh): Extension<AnkhWebState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> AdminRouteResult<Json<DeleteResponse>> {
    let id = report_id(path)?;
    let result = {
        let db = ankh.db_pool().get().await.map_err(pool_error)?;
        reports::delete_report(db.client(), id).await
    };
    audit(&ankh, &admin, "bug_report.delete", id, result.is_ok(), &ctx).await;
    // Keep the original JSON contract for existing operator clients.
    Ok(Json(DeleteResponse {
        report_id: id,
        deleted_blobs: result.map_err(store_error)?,
        orphaned_blobs: Vec::new(),
    }))
}
