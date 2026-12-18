//! Product-local provider policy endpoints.

use ankh_types::admin::{ProviderChange, ProviderStatus};
use axum::{Extension, Json, http::header, response::IntoResponse};

use super::{AdminError, AdminResult, RequestContext, SysadminAuth, users};
use crate::AnkhWebState;

/// Inspect public settings and login dependence without disclosing identities.
pub(super) async fn status(
    _: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
) -> AdminResult<Json<Vec<ProviderStatus>>> {
    Ok(Json(state.accounts().provider_status().await?))
}

/// Keep shutdown available even if a provider configuration is absent.
pub(super) async fn change(
    SysadminAuth(admin): SysadminAuth,
    ctx: RequestContext,
    Extension(state): Extension<AnkhWebState>,
    Json(request): Json<ProviderChange>,
) -> AdminResult<impl IntoResponse> {
    if let ProviderChange::Set {
        provider,
        sign_in: true,
        ..
    }
    | ProviderChange::Invite { provider, .. } = &request
        && state.provider(provider).is_none()
    {
        return Err(AdminError::bad_request("provider is not configured"));
    }
    let result = state
        .accounts()
        .change_provider(users::operator(admin.id, &ctx), request)
        .await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)))
}
