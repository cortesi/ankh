//! Device-session services.

use std::net::IpAddr;

use ankh_constants::{DEVICE_AUTH_GRANT_TTL, DEVICE_NAME_MAX_LEN, DEVICE_SESSION_TTL};
use ankh_db::{
    AnkhDb, CreatedDeviceSession, DeviceAuthGrantRequest, DeviceSession, Error as DbError, Session,
    UserRef,
};
use ankh_types::{
    CreateDeviceSessionResponse, DeviceAuthorizationRequest, DeviceAuthorizationResponse,
    DeviceLoginAccount, DeviceLoginRequest, DeviceLoginResponse, DevicePlatform, DeviceSessionId,
    DeviceSessionInfo, DeviceTokenRequest, DeviceTokenResponse, UserId,
};
use axum::http::HeaderMap;
use chrono::Utc;
use url::Url;

use crate::{
    api::{ApiError, ApiResult, DeviceAuthError},
    auth::bad_request,
    errors,
    hooks::DeviceSessionsRevoked,
    services::auth::{normalize_email, validate_email},
    state::AnkhWebState,
};

/// Device-session name assigned to browser-backed sessions. Used both to
/// recognize a user's existing browser session (so it can be revoked) and as
/// the name of the replacement; the two must stay identical.
const BROWSER_DEVICE_NAME: &str = "Browser Player";

/// Extract and canonicalize the client IP from proxy headers.
///
/// Checks the first hop of `x-forwarded-for`, then falls back to `x-real-ip`.
/// Returns `None` when absent or unparseable so malformed headers collapse into
/// a single fallback rate-limit bucket instead of bypassing per-IP limits.
fn extract_client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .and_then(|value| value.trim().parse().ok())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse().ok())
        })
}

/// Derive the display status for a device session.
fn session_status(session: &DeviceSession) -> &'static str {
    let now = Utc::now();
    if session.revoked_at.is_some() {
        "revoked"
    } else if session.expires_at <= now {
        "expired"
    } else {
        "active"
    }
}

/// Convert a DB device session into the public list DTO.
fn session_info(session: DeviceSession) -> DeviceSessionInfo {
    let status = session_status(&session).to_owned();
    DeviceSessionInfo {
        id: session.id.to_string(),
        device_name: session.device_name,
        platform: session.platform,
        status,
        created_at: session.created_at.to_rfc3339(),
        last_used_at: session.last_used_at.to_rfc3339(),
        expires_at: session.expires_at.to_rfc3339(),
    }
}

/// Resolve the current database user from a web session email.
async fn load_user_for_session(
    state: &AnkhWebState,
    session: &Session,
) -> ApiResult<ankh_db::UserDetail> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    db.get_user_by_email(session.email.as_str())
        .await
        .map_err(|err| ApiError::internal(err.to_string()))
}

/// List active device sessions for the current user.
pub async fn list_device_sessions(
    state: &AnkhWebState,
    session: &Session,
) -> ApiResult<Vec<DeviceSessionInfo>> {
    let user = load_user_for_session(state, session).await?;
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let sessions = db
        .list_device_sessions_for_user(user.id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    Ok(sessions.into_iter().map(session_info).collect())
}

/// Revoke a device session owned by the current user.
pub async fn revoke_device_session(
    state: &AnkhWebState,
    session: &Session,
    id: String,
) -> ApiResult<()> {
    let session_id: DeviceSessionId = id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_DEVICE_SESSION_ID))?;
    let user = load_user_for_session(state, session).await?;
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    db.revoke_device_session(session_id, user.id)
        .await
        .map_err(|err| match err {
            DbError::DeviceSessionMissing(_) => ApiError::not_found("session not found"),
            _ => ApiError::internal(err.to_string()),
        })?;
    dispatch_device_sessions_revoked(
        state,
        DeviceSessionsRevoked {
            user_id: user.id,
            session_ids: vec![session_id],
        },
    )
    .await;
    Ok(())
}

/// Revoke the device session of its own bearer, as a device sign-out does.
pub async fn revoke_own_device_session(
    state: &AnkhWebState,
    session: &DeviceSession,
) -> ApiResult<()> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    db.revoke_device_session(session.id, session.user_id)
        .await
        .map_err(|err| match err {
            // A concurrent revoke ended the session between the check of the
            // bearer and this revoke.
            DbError::DeviceSessionMissing(_) => ApiError::unauthorized("Unauthorized"),
            _ => ApiError::internal(err.to_string()),
        })?;
    dispatch_device_sessions_revoked(
        state,
        DeviceSessionsRevoked {
            user_id: session.user_id,
            session_ids: vec![session.id],
        },
    )
    .await;
    Ok(())
}

/// Mint a browser-hosted device session for the current web session.
pub async fn create_browser_device_session(
    state: &AnkhWebState,
    session: &Session,
) -> ApiResult<CreateDeviceSessionResponse> {
    let user = load_user_for_session(state, session).await?;
    let (created, revoked_ids) = {
        let mut db = state
            .db_pool()
            .get()
            .await
            .map_err(|err| ApiError::internal(err.to_string()))?;
        let now = Utc::now();
        let existing = db
            .list_device_sessions_for_user(user.id)
            .await
            .map_err(|err| ApiError::internal(err.to_string()))?;
        let mut revoked_ids = Vec::new();
        for session in existing {
            if session.device_name == BROWSER_DEVICE_NAME
                && session.revoked_at.is_none()
                && session.expires_at > now
            {
                match db.revoke_device_session(session.id, user.id).await {
                    Ok(()) | Err(DbError::DeviceSessionMissing(_)) => {
                        revoked_ids.push(session.id);
                    }
                    Err(err) => return Err(ApiError::internal(err.to_string())),
                }
            }
        }

        let created = create_session_for_device(
            state,
            &mut db,
            user.id,
            BROWSER_DEVICE_NAME,
            &DevicePlatform::Web,
        )
        .await?;
        (created, revoked_ids)
    };

    dispatch_device_sessions_revoked(
        state,
        DeviceSessionsRevoked {
            user_id: user.id,
            session_ids: revoked_ids,
        },
    )
    .await;
    Ok(CreateDeviceSessionResponse {
        token: created.token,
        device_name: created.session.device_name,
        expires_at: created.session.expires_at.to_rfc3339(),
    })
}

/// Create a device authorization grant for an authenticated browser session.
pub async fn authorize_device(
    state: &AnkhWebState,
    session: &Session,
    request: DeviceAuthorizationRequest,
) -> ApiResult<DeviceAuthorizationResponse> {
    validate_authorization_request(&request)?;
    let user = load_user_for_session(state, session).await?;
    let redirect_port = i32::from(request.redirect_port);
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let created = db
        .create_device_auth_grant(DeviceAuthGrantRequest {
            user_id: user.id,
            code_challenge: request.code_challenge.trim(),
            state: request.state.trim(),
            redirect_port,
            device_name: request.device_name.trim(),
            platform: request.platform.clone(),
            ttl: DEVICE_AUTH_GRANT_TTL,
        })
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let callback_url =
        build_callback_redirect_url(redirect_port, created.code.as_str(), request.state.trim())?;

    Ok(DeviceAuthorizationResponse {
        code: created.code,
        callback_url,
        expires_at: Utc::now()
            + chrono::Duration::from_std(DEVICE_AUTH_GRANT_TTL)
                .expect("device grant ttl fits chrono"),
    })
}

/// Exchange a device authorization code for a bearer session.
///
/// The account must still be active when the device exchanges the code.
pub async fn exchange_device_token(
    state: &AnkhWebState,
    headers: &HeaderMap,
    request: DeviceTokenRequest,
) -> Result<DeviceTokenResponse, DeviceAuthError> {
    let ip = extract_client_ip(headers);
    state.rate_limiters().check_device_exchange(ip)?;

    let mut db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let grant = db
        .consume_device_auth_grant(request.code.as_str(), request.code_verifier.as_str())
        .await
        .map_err(|err| match err {
            DbError::DeviceAuthGrantMissing(_)
            | DbError::DeviceAuthGrantExpired(_)
            | DbError::DeviceAuthGrantConsumed(_)
            | DbError::DeviceAuthGrantAttemptsExceeded(_) => {
                ApiError::bad_request("invalid or expired code")
            }
            DbError::DeviceAuthGrantInvalidVerifier(_) => {
                ApiError::unauthorized("invalid code verifier")
            }
            _ => ApiError::internal(err.to_string()),
        })?;

    let account = db
        .account_state(UserRef::Id(grant.user_id))
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    if let Some(inactive) = account.inactive_state() {
        return Err(DeviceAuthError::Inactive(inactive));
    }

    let created = create_session_for_device(
        state,
        &mut db,
        grant.user_id,
        grant.device_name.as_str(),
        &grant.platform,
    )
    .await?;

    Ok(DeviceTokenResponse {
        token: created.token,
        device_name: created.session.device_name,
        platform: created.session.platform,
        expires_at: created.session.expires_at,
    })
}

/// Sign a device in with an email address and a password.
///
/// The route checks the password before it reveals the account state, and
/// answers an unknown email and a wrong password alike. It shares the rate
/// limits of the web login.
pub async fn device_login(
    state: &AnkhWebState,
    request: DeviceLoginRequest,
) -> Result<DeviceLoginResponse, DeviceAuthError> {
    let email = normalize_email(request.email.as_str());
    validate_email(email.as_str()).map_err(bad_request)?;
    let device_name = validate_device_name(request.device_name.as_str()).map_err(bad_request)?;
    state.rate_limiters().check_login(email.as_str())?;

    let mut db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let user = db
        .verify_credentials(email.as_str(), request.password.as_str())
        .await
        .map_err(|err| match err {
            DbError::InvalidCredentials => ApiError::unauthorized(errors::INVALID_CREDENTIALS),
            _ => ApiError::internal(err.to_string()),
        })?;
    if let Some(inactive) = user.state.inactive_state() {
        return Err(DeviceAuthError::Inactive(inactive));
    }

    let created =
        create_session_for_device(state, &mut db, user.id, device_name, &request.platform).await?;
    Ok(DeviceLoginResponse {
        token: created.token,
        session_id: created.session.id.to_string(),
        account: DeviceLoginAccount { email: user.email },
    })
}

/// Create a device session for a device sign-in, with the default TTL and the
/// configured session limit.
async fn create_session_for_device(
    state: &AnkhWebState,
    db: &mut AnkhDb,
    user_id: UserId,
    device_name: &str,
    platform: &DevicePlatform,
) -> ApiResult<CreatedDeviceSession> {
    db.create_device_session_with_limit(
        user_id,
        device_name,
        platform,
        DEVICE_SESSION_TTL,
        state.config().device_auth.session_limit,
    )
    .await
    .map_err(|err| match err {
        DbError::DeviceSessionLimitReached(_) => {
            ApiError::bad_request("device session limit reached")
        }
        _ => ApiError::internal(err.to_string()),
    })
}

/// Validate a device name, and return it without surrounding whitespace.
pub fn validate_device_name(device_name: &str) -> Result<&str, &'static str> {
    let device_name = device_name.trim();
    if device_name.is_empty() {
        return Err("missing device_name");
    }
    if device_name.len() > DEVICE_NAME_MAX_LEN {
        return Err("device_name too long");
    }
    Ok(device_name)
}

/// Validate and normalize a device authorization request.
fn validate_authorization_request(request: &DeviceAuthorizationRequest) -> ApiResult<()> {
    if request.code_challenge.trim().is_empty() {
        return Err(ApiError::bad_request("missing code_challenge"));
    }
    if request.state.trim().is_empty() {
        return Err(ApiError::bad_request("missing state"));
    }
    if request.redirect_port == 0 {
        return Err(ApiError::bad_request("invalid redirect_port"));
    }
    validate_device_name(request.device_name.as_str()).map_err(bad_request)?;
    Ok(())
}

/// Build a loopback callback URL with encoded query values.
fn build_callback_redirect_url(redirect_port: i32, code: &str, state: &str) -> ApiResult<String> {
    let base = format!("http://127.0.0.1:{redirect_port}/callback");
    let mut url = Url::parse(base.as_str()).map_err(|err| ApiError::internal(err.to_string()))?;
    url.query_pairs_mut()
        .append_pair("code", code)
        .append_pair("state", state);
    Ok(url.to_string())
}

/// Dispatch device-session revocation hooks best-effort.
async fn dispatch_device_sessions_revoked(state: &AnkhWebState, payload: DeviceSessionsRevoked) {
    if payload.session_ids.is_empty() {
        return;
    }
    if let Err(error) = state.hooks().on_device_sessions_revoked(payload).await {
        state.record_hook_failure("on_device_sessions_revoked", error);
    }
}

#[cfg(test)]
mod tests {
    //! Unit tests for client IP extraction used by device exchange rate limits.

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use axum::http::{HeaderMap, HeaderValue};

    use super::extract_client_ip;

    /// Client IP extraction prefers `x-forwarded-for`, falls back to
    /// `x-real-ip`, canonicalizes IPv6 representations, and collapses invalid
    /// headers into `None`.
    #[test]
    fn extract_client_ip_canonicalizes_and_falls_back() {
        let mut xff = HeaderMap::new();
        xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static(" 203.0.113.7 , 10.0.0.1 "),
        );
        assert_eq!(
            extract_client_ip(&xff),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
        );

        let mut v6_expanded = HeaderMap::new();
        v6_expanded.insert("x-forwarded-for", HeaderValue::from_static("2001:0db8::1"));
        let mut v6_compact = HeaderMap::new();
        v6_compact.insert("x-real-ip", HeaderValue::from_static("2001:db8::1"));
        let expected_v6 = Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)));
        assert_eq!(extract_client_ip(&v6_expanded), expected_v6);
        assert_eq!(extract_client_ip(&v6_compact), expected_v6);

        let mut invalid = HeaderMap::new();
        invalid.insert("x-forwarded-for", HeaderValue::from_static("spoofed-junk"));
        assert_eq!(extract_client_ip(&invalid), None);
        assert_eq!(extract_client_ip(&HeaderMap::new()), None);
    }
}
