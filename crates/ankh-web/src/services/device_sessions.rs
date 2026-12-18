//! Device-session services.

use ankh_constants::{DEVICE_NAME_MAX_LEN, DEVICE_SESSION_TTL};
use ankh_core::methods::RevocationProof;
use ankh_db::{DeviceSession, Error as DbError, Session};
use ankh_types::{
    DeviceAuthorizationRequest, DeviceSessionId, DeviceSessionInfo, DeviceTokenRequest,
    DeviceTokenResponse,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use url::Url;

use crate::{
    api::{ApiError, ApiResult, DeviceAuthError},
    auth::bad_request,
    errors,
    services::auth::{dispatch_revocation, user_info},
    state::AnkhWebState,
};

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

/// List active device sessions for the current user.
pub async fn list_device_sessions(
    state: &AnkhWebState,
    session: &Session,
) -> ApiResult<Vec<DeviceSessionInfo>> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let sessions = db
        .list_device_sessions_for_user(session.user_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    Ok(sessions.into_iter().map(session_info).collect())
}

/// Revoke a device session owned by the current user.
pub async fn revoke_device_session(
    state: &AnkhWebState,
    session: &Session,
    id: String,
    proof: RevocationProof<'_>,
) -> ApiResult<()> {
    let session_id: DeviceSessionId = id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_DEVICE_SESSION_ID))?;

    let revoked = state
        .accounts()
        .revoke_device_with(ankh_core::DeviceActor::Browser(session), session_id, proof)
        .await?;
    dispatch_revocation(state, revoked).await;
    Ok(())
}

/// Revoke the device session of its own bearer, as a device sign-out does.
pub async fn revoke_own_device_session(
    state: &AnkhWebState,
    session: &DeviceSession,
) -> ApiResult<()> {
    let revoked = state
        .accounts()
        .revoke_device(ankh_core::DeviceActor::Device(session), session.id)
        .await?;
    dispatch_revocation(state, revoked).await;
    Ok(())
}

/// Exchange a device authorization code for a bearer session.
///
/// The account must still be active when the device exchanges the code.
pub async fn exchange_device_token(
    state: &AnkhWebState,

    request: DeviceTokenRequest,
) -> Result<DeviceTokenResponse, DeviceAuthError> {
    if !valid_s256(&request.code) || !valid_verifier(&request.code_verifier) {
        return Err(ApiError::bad_request("Invalid code or verifier").into());
    }
    let mut db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let (created, user) = db
        .exchange_device_auth_grant(
            &request.code,
            &request.code_verifier,
            DEVICE_SESSION_TTL,
            state.config().device_auth.session_limit,
        )
        .await
        .map_err(|err| match err {
            DbError::AccountInactive(inactive) => DeviceAuthError::Inactive(inactive),
            other => DeviceAuthError::Api(match other {
                DbError::DeviceSessionLimitReached(_) => ApiError::device_limit(),
                DbError::DeviceAuthGrantMissing(_)
                | DbError::DeviceAuthGrantExpired(_)
                | DbError::DeviceAuthGrantConsumed(_)
                | DbError::DeviceAuthGrantAttemptsExceeded(_) => {
                    ApiError::bad_request("invalid or expired code")
                }
                DbError::DeviceAuthGrantInvalidVerifier(_) => {
                    ApiError::unauthorized("invalid code verifier")
                }
                _ => ApiError::internal("Device session exchange failed"),
            }),
        })?;
    Ok(DeviceTokenResponse {
        session_id: created.session.id.to_string(),
        account: user_info(user),
        token: created.token,
        device_name: created.session.device_name,
        platform: created.session.platform,
        expires_at: created.session.expires_at,
    })
}

/// Validate a device name, and return it without surrounding whitespace.
pub fn validate_device_name(device_name: &str) -> Result<&str, &'static str> {
    let device_name = device_name.trim();
    if device_name.is_empty() || device_name.chars().any(char::is_control) {
        return Err("missing device_name");
    }
    if device_name.len() > DEVICE_NAME_MAX_LEN {
        return Err("device_name too long");
    }
    Ok(device_name)
}

/// Require the canonical unpadded base64url encoding of a 32-byte value.
fn valid_s256(value: &str) -> bool {
    value.len() == 43
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32)
}

/// Check the length and unreserved ASCII alphabet from RFC 7636.
fn valid_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

/// Bound the platform label stored with each session.
pub fn validate_platform(platform: &str) -> ApiResult<()> {
    if platform.is_empty() || platform.len() > 64 || !platform.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiError::bad_request("Invalid platform"));
    }
    Ok(())
}

/// Check all caller-supplied parameters before storing a pending action.
pub fn validate_authorization_request(request: &mut DeviceAuthorizationRequest) -> ApiResult<()> {
    if !valid_s256(&request.code_challenge) {
        return Err(ApiError::bad_request("Invalid S256 challenge"));
    }
    if request.state.is_empty()
        || request.state.len() > 256
        || !request.state.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiError::bad_request("Invalid state"));
    }
    validate_platform(request.platform.as_str())?;
    if request.redirect_port == 0 {
        return Err(ApiError::bad_request("Invalid redirect port"));
    }
    request.device_name = validate_device_name(&request.device_name)
        .map_err(bad_request)?
        .to_owned();
    Ok(())
}

/// Build a loopback callback URL with encoded query values.
pub fn build_callback_redirect_url(
    redirect_port: i32,
    code: Option<&str>,
    state: &str,
) -> ApiResult<String> {
    let base = format!("http://127.0.0.1:{redirect_port}/callback");
    let mut url = Url::parse(base.as_str()).map_err(|err| ApiError::internal(err.to_string()))?;
    let (key, value) = match code {
        Some(code) => ("code", code),
        None => ("error", "access_denied"),
    };
    url.query_pairs_mut()
        .append_pair(key, value)
        .append_pair("state", state);
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::{valid_s256, valid_verifier};

    #[test]
    fn accepts_only_canonical_pkce() {
        assert!(valid_s256("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
        assert!(!valid_s256(&"X".repeat(43)));
        assert!(!valid_s256(&"=".repeat(43)));
        assert!(!valid_s256(&"A".repeat(44)));
        assert!(valid_verifier(&"~".repeat(43)));
        assert!(valid_verifier(&"a".repeat(128)));
        assert!(!valid_verifier(&"a".repeat(129)));
        assert!(!valid_verifier(&"a".repeat(42)));
        assert!(!valid_verifier(&"/".repeat(43)));
    }
}
