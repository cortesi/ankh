//! Local development sign-in for named fixtures.

#[cfg(not(debug_assertions))]
compile_error!("dev-auth must not be enabled in release builds");

use std::sync::Arc;

use ankh_constants::DEFAULT_SESSION_TTL;
use ankh_db::Error;
pub use ankh_testdata::UserFixture;
use axum::{
    Extension, Router,
    extract::{Path, Query},
    http::{
        StatusCode, Uri,
        header::{CACHE_CONTROL, LOCATION, SET_COOKIE},
    },
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;

use crate::{AnkhWebState, ApiError, ApiResult, auth::session_set_cookie_header};

/// Optional destination after fixture sign-in.
#[derive(Deserialize)]
struct RedirectQuery {
    /// Local path requested by the caller.
    redirect: Option<String>,
}

/// Mount development sign-in for the supplied accounts.
pub fn router(fixtures: impl IntoIterator<Item = UserFixture>) -> Router {
    let accounts: Arc<[UserFixture]> = fixtures.into_iter().collect();
    Router::new()
        .route("/dev/assume/{name}", get(assume))
        .layer(Extension(accounts))
}

/// Find a configured fixture by the local part of its email address.
#[must_use]
pub fn lookup(accounts: &[UserFixture], name: &str) -> Option<UserFixture> {
    accounts
        .iter()
        .find(|account| {
            account
                .email
                .split_once('@')
                .is_some_and(|(local, _)| local == name)
        })
        .copied()
}

/// Create a browser session for a configured fixture and redirect locally.
async fn assume(
    Extension(state): Extension<AnkhWebState>,
    Extension(accounts): Extension<Arc<[UserFixture]>>,
    Path(name): Path<String>,
    Query(query): Query<RedirectQuery>,
) -> ApiResult<Response> {
    let account =
        lookup(&accounts, &name).ok_or_else(|| ApiError::not_found("Unknown test account"))?;
    let internal = |error: Error| ApiError::internal(error.to_string());
    let mut db = state.db_pool().get().await.map_err(internal)?;
    match db
        .add_user(account.username, account.email, account.password)
        .await
    {
        Ok(()) | Err(Error::UserExists(_)) | Err(Error::NamespaceExists(_)) => {}
        Err(error) => return Err(internal(error)),
    }
    if account.verified {
        db.mark_email_verified(account.email)
            .await
            .map_err(internal)?;
    }
    let session = db
        .create_session(account.email, DEFAULT_SESSION_TTL)
        .await
        .map_err(internal)?;
    let cookie = session_set_cookie_header(&session, &state.config().cookie);
    let path = query
        .redirect
        .as_deref()
        .filter(|path| local(path))
        .unwrap_or("/");
    Ok((
        StatusCode::FOUND,
        [(LOCATION, path), (CACHE_CONTROL, "no-store")],
        [(SET_COOKIE, cookie)],
    )
        .into_response())
}

/// Permit only paths on this origin.
fn local(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && path
            .parse::<Uri>()
            .is_ok_and(|uri| uri.scheme().is_none() && uri.authority().is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_redirects() {
        assert!(local("/app/settings?tab=email"));
        for bad in [
            "https://example.org",
            "//example.org",
            "/\\example.org",
            "/\r\nLocation: bad",
            "relative",
        ] {
            assert!(!local(bad));
        }
    }
}
