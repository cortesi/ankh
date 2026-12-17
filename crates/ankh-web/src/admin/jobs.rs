//! Operator diagnostics and audited retry decisions.
use ankh_db::{AnkhDb, jobs};
use ankh_types::jobs::{Doctor, Job};
use axum::{Extension, Json, extract::Path};
use uuid::Uuid;

use super::{AdminError, AdminResult, SysadminAuth};
use crate::AnkhWebState;

/// Never log provider detail or database parameters.
fn unavailable(_: ankh_db::Error) -> AdminError {
    AdminError::internal("job operation unavailable")
}

/// Check out a connection for an authenticated request.
async fn connect(state: &AnkhWebState) -> AdminResult<AnkhDb> {
    state.db_pool().get().await.map_err(unavailable)
}

/// Return recent and unresolved jobs.
pub(super) async fn list(
    _: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
) -> AdminResult<Json<Vec<Job>>> {
    jobs::list(connect(&state).await?.client())
        .await
        .map(Json)
        .map_err(unavailable)
}

/// Return a single redacted report.
pub(super) async fn inspect(
    _: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
    Path(id): Path<Uuid>,
) -> AdminResult<Json<Job>> {
    jobs::inspect(connect(&state).await?.client(), id)
        .await
        .map_err(unavailable)?
        .map(Json)
        .ok_or_else(|| AdminError::not_found("Job not found"))
}

/// Return aggregate health including expired topic attempts.
pub(super) async fn doctor(
    _: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
) -> AdminResult<Json<Doctor>> {
    let mut report = jobs::doctor(connect(&state).await?.client())
        .await
        .map_err(unavailable)?;
    report.failures = Some(state.failure_counts());
    Ok(Json(report))
}

/// Record refusals as well as successful operator requests. Mail recovery
/// always requires a fresh action or a reviewed topic resolution.
pub(super) async fn retry(
    SysadminAuth(actor): SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
    Path(id): Path<Uuid>,
) -> AdminResult<Json<Job>> {
    let mut db = connect(&state).await?;
    let tx = db.client_mut().transaction().await?;
    let mut eligible = false;
    for handler in &state.handlers {
        if let Some(target) = jobs::retry_target(&tx, handler.kind(), id)
            .await
            .map_err(unavailable)?
        {
            eligible = handler.eligible(&tx, target).await.map_err(unavailable)?;
            break;
        }
    }
    let queued = jobs::retry(&tx, id, actor.id.0, eligible)
        .await
        .map_err(unavailable)?;
    tx.commit().await?;
    if !queued {
        return Err(AdminError::conflict(
            "Retry denied. Request fresh account mail or resolve the topic attempt separately.",
        ));
    }
    jobs::inspect(db.client(), id)
        .await
        .map_err(unavailable)?
        .map(Json)
        .ok_or_else(|| AdminError::not_found("Job not found"))
}
