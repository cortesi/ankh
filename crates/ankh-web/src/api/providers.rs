//! Browser-bound external login. The callback never renders provider content.

use std::{collections::HashSet, time::Duration};

use ankh_core::{
    Registration, provider_adapter::Adapter, provider_flow::Outcome, provider_signup::SignupFlow,
};
use ankh_db::Session;
use ankh_types::SignupRequest;
use axum::{
    Extension, Json, Router,
    extract::{Path, RawQuery},
    http::{
        HeaderMap, Method,
        header::{HOST, SET_COOKIE},
    },
    response::{IntoResponse, Redirect, Response},
    routing,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use url::form_urlencoded;
use uuid::Uuid;

use super::{ApiError, ApiResult, auth_routes};
use crate::{
    AnkhWebState, AuthSession, CookieConfig,
    auth::{current_session_id, session_cookie_header, session_set_cookie_header},
    services::auth,
};

/// Mount the browser routes under the shared origin and cache protections.
pub(super) fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/api/v1/auth/providers", routing::get(capabilities))
        .route(
            "/api/v1/auth/providers/invitation",
            routing::post(invitation),
        )
        .route(
            "/api/v1/auth/providers/{provider}/start",
            routing::post(start),
        )
        .route(
            "/api/v1/auth/providers/{provider}/callback",
            routing::get(callback),
        )
        .route("/api/v1/auth/providers/pending", routing::post(pending))
        .route("/api/v1/auth/providers/contact", routing::post(contact))
        .route("/api/v1/auth/providers/verify", routing::post(verify))
        .route("/api/v1/auth/providers/complete", routing::post(complete))
}

/// Match the server deadline for pending provider requests.
const TTL: Duration = Duration::from_secs(600);

/// Separate products on loopback and concurrent requests in the same browser.
fn cookie(state: &AnkhWebState, suffix: &str) -> CookieConfig {
    let base = &state.config().cookie;
    CookieConfig {
        session_cookie_name: format!("{}_oauth_{suffix}", base.session_cookie_name),
        secure: base.secure,
    }
}

/// Return no details of the provider exchange on invalid requests.
fn invalid() -> ApiError {
    ApiError::bad_request("Invalid or expired sign-in request. Start again.")
}

/// Require the secret that the browser received before leaving the product.
pub(super) fn binding(state: &AnkhWebState, headers: &HeaderMap, id: Uuid) -> ApiResult<String> {
    current_session_id(headers, &cookie(state, &id.to_string()))
        .ok_or_else(|| ApiError::forbidden("Open this request in the original browser"))
}

/// Resolve only clients registered by this product.
fn client<'a>(state: &'a AnkhWebState, name: &str) -> ApiResult<&'a Adapter> {
    state.provider(name).ok_or_else(invalid)
}

/// Report effective browser permissions without exposing client credentials.
async fn capabilities(
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let invite = current_session_id(&headers, &cookie(&state, "invite"));
    let controls = state
        .accounts()
        .provider_controls(invite.as_deref())
        .await?;
    let providers: Vec<_> = controls
        .into_iter()
        .filter(|c| state.provider(&c.provider).is_some())
        .map(|c| json!({"provider":c.provider,"login":c.sign_in,"signup":c.signup,"link":c.link}))
        .collect();
    Ok(Json(json!({"providers":providers})))
}

/// Private rollout invitation from an operator.
#[derive(Deserialize)]
struct Invitation {
    /// Opaque value matched against the invitation digest.
    token: String,
}

/// Keep the invitation in an HttpOnly cookie until the server checks it.
async fn invitation(
    Extension(state): Extension<AnkhWebState>,
    Json(input): Json<Invitation>,
) -> ApiResult<Response> {
    state.rate_limiters().check_action_start()?;
    if input.token.is_empty()
        || input.token.len() > 512
        || !input
            .token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(invalid());
    }
    let value = session_cookie_header(&input.token, &cookie(&state, "invite"), TTL);
    Ok(([(SET_COOKIE, value)], Json(json!({}))).into_response())
}

/// Start a single sign-in or account change.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    /// Operation that the callback must finish.
    intent: String,
    /// Product page to resume after authentication.
    destination: Option<String>,
    /// Specific device or session to revoke, or all sessions.
    target: Option<String>,
    /// Account invitation to carry through registration.
    invite_token: Option<String>,
    /// Reference to an organization invitation bound to this browser.
    org_invite_token: Option<String>,
}

/// Reject stale forms after an account switch in another tab.
fn check_account(headers: &HeaderMap, session: &Session) -> ApiResult<()> {
    let mut values = headers.get_all("x-ankh-user").iter();
    if values
        .next()
        .is_none_or(|v| v.as_bytes() != session.user_id.to_string().as_bytes())
        || values.next().is_some()
    {
        return Err(ApiError::conflict(
            "Your account changed. Reload this page.",
        ));
    }
    Ok(())
}

/// Validate local destinations and resolve references before redirecting.
async fn destination_check(state: &AnkhWebState, headers: &HeaderMap, path: &str) -> ApiResult<()> {
    if let Some(id) = path.strip_prefix("/authorize-device?request=") {
        auth_routes::action(state, headers, id)?
            .display(
                &auth_routes::connect(state).await?,
                None,
                state.config().device_auth.session_limit,
            )
            .await
            .map_err(|e| auth_routes::action_error(&e))?;
    } else if let Some(id) = path.strip_prefix("/accept-org-invite?request=") {
        auth_routes::invitation(state, headers, id.to_owned()).await?;
    } else if !matches!(
        path,
        "/" | "/settings" | "/app/settings" | "/dashboard" | "/app" | "/waitlist" | "/signup"
    ) {
        return Err(invalid());
    }
    Ok(())
}

/// Return the authorization URL and store each browser secret separately.
async fn start(
    Extension(state): Extension<AnkhWebState>,
    Path(name): Path<String>,
    AuthSession(session): AuthSession,
    headers: HeaderMap,
    Json(input): Json<Start>,
) -> ApiResult<Response> {
    state.rate_limiters().check_action_start()?;
    let adapter = client(&state, &name)?;
    let provider = adapter.provider();
    if let Some(user) = session.as_ref() {
        check_account(&headers, user)?
    }
    let destination = input.destination.as_deref().unwrap_or("/");
    destination_check(&state, &headers, destination).await?;
    if input.invite_token.as_ref().is_some_and(|t| t.len() > 512) {
        return Err(invalid());
    }
    if let Some(org) = &input.org_invite_token {
        auth_routes::invitation(&state, &headers, org.clone()).await?;
    }
    let invite = current_session_id(&headers, &cookie(&state, "invite"));
    let result = state
        .accounts()
        .provider_start(
            adapter,
            session.as_ref(),
            &input.intent,
            destination,
            input.target.as_deref(),
            invite.as_deref(),
        )
        .await;
    state.record_provider(
        provider,
        "start",
        if result.is_ok() { "ok" } else { "refused" },
    );
    let flow = result?;
    let mut response = Json(json!({"authorize_url":flow.authorize_url})).into_response();
    response.headers_mut().append(
        SET_COOKIE,
        session_cookie_header(&flow.binding, &cookie(&state, &flow.id.to_string()), TTL),
    );
    for (kind, value) in [
        ("account", input.invite_token),
        ("org", input.org_invite_token),
    ] {
        if let Some(value) = value {
            let cfg = cookie(&state, &format!("{kind}_{}", flow.id));
            response.headers_mut().append(
                SET_COOKIE,
                session_cookie_header(&URL_SAFE_NO_PAD.encode(value), &cfg, TTL),
            );
        }
    }
    Ok(response)
}

/// Reject duplicate keys and distinguish cancellation from authorization.
fn parameters(query: &str) -> ApiResult<(Uuid, String, Option<String>)> {
    let mut keys = HashSet::new();
    let (mut state, mut code, mut denied) = (None, None, false);
    if query.len() > 8192 {
        return Err(invalid());
    }
    for (k, v) in form_urlencoded::parse(query.as_bytes()) {
        if !keys.insert(k.clone()) {
            return Err(invalid());
        }
        match k.as_ref() {
            "state" => state = Some(v.into_owned()),
            "code" if !v.is_empty() => code = Some(v.into_owned()),
            "error" => denied = true,
            _ => (),
        }
    }
    if denied == code.is_some() {
        return Err(invalid());
    }
    let state = state.ok_or_else(invalid)?;
    let id = state
        .split_once('.')
        .and_then(|(prefix, _)| Uuid::parse_str(prefix).ok())
        .ok_or_else(invalid)?;
    Ok((id, state, code))
}

/// Reject a wrong host or method before consuming state. Always leave the query
/// behind.
async fn callback(
    Extension(state): Extension<AnkhWebState>,
    Path(name): Path<String>,
    method: Method,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    RawQuery(query): RawQuery,
) -> Response {
    let expected = state.origin().split_once("://").map(|(_, host)| host);
    let mut hosts = headers.get_all(HOST).iter();
    if method != Method::GET
        || expected.is_none()
        || hosts.next().and_then(|h| h.to_str().ok()) != expected
        || hosts.next().is_some()
    {
        return invalid().into_response();
    }
    let cancelled = query
        .as_deref()
        .is_some_and(|q| form_urlencoded::parse(q.as_bytes()).any(|(name, _)| name == "error"));
    let result = exchange(
        &state,
        &name,
        &headers,
        session.as_ref(),
        query.as_deref().unwrap_or_default(),
    )
    .await;
    let provider = state.provider(&name).map_or("unknown", Adapter::provider);
    state.record_provider(
        provider,
        "callback",
        match &result {
            Ok(_) => "ok",
            Err(_) if cancelled => "cancelled",
            Err(e) if e.status.is_server_error() => "unavailable",
            Err(_) => "refused",
        },
    );
    result.unwrap_or_else(|_| Redirect::to("/login?provider_error=failed").into_response())
}

/// Install a committed session or redirect to the next browser step.
async fn exchange(
    state: &AnkhWebState,
    name: &str,
    headers: &HeaderMap,
    session: Option<&Session>,
    query: &str,
) -> ApiResult<Response> {
    let adapter = client(state, name)?;
    let (id, request, code) = parameters(query)?;
    let key = binding(state, headers, id)?;
    let flow = state
        .accounts()
        .provider_callback(adapter, session, &request, &key, code.as_deref())
        .await?;
    let response = match flow.outcome {
        Outcome::Unknown => Redirect::to("/login?provider_error=unknown").into_response(),
        Outcome::Login(auth) => (
            [(
                SET_COOKIE,
                session_set_cookie_header(&auth.token, &state.config().cookie),
            )],
            Redirect::to(&flow.destination),
        )
            .into_response(),
        Outcome::Pending { intent, .. } => Redirect::to(&format!(
            "/login?provider_flow={id}&provider={name}&intent={intent}"
        ))
        .into_response(),
    };
    Ok(response)
}

/// Selector for the result of a verified exchange.
#[derive(Deserialize)]
struct Pending {
    /// Flow ID from the local redirect.
    id: Uuid,
}

/// Show display hints only to the browser and account that started this flow.
async fn pending(
    Extension(state): Extension<AnkhWebState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Json(input): Json<Pending>,
) -> ApiResult<Json<Value>> {
    let key = binding(&state, &headers, input.id)?;
    if let Some(user) = session.as_ref() {
        check_account(&headers, user)?
    }
    let info = state
        .accounts()
        .pending_provider(input.id, &key, session.as_ref())
        .await?;
    let invited = invite_value(&state, &headers, "account", input.id)?.is_some()
        || invite_value(&state, &headers, "org", input.id)?.is_some();
    Ok(Json(
        json!({"invited":invited,"intent":info.intent,"provider":info.provider,"destination":info.destination,"target":info.target,"email":info.email,"username":info.username}),
    ))
}

/// Recover an invitation carried through the redirect in a separate cookie.
fn invite_value(
    state: &AnkhWebState,
    headers: &HeaderMap,
    kind: &str,
    id: Uuid,
) -> ApiResult<Option<String>> {
    current_session_id(headers, &cookie(state, &format!("{kind}_{id}")))
        .map(|value| {
            URL_SAFE_NO_PAD
                .decode(value)
                .ok()
                .and_then(|v| String::from_utf8(v).ok())
                .ok_or_else(invalid)
        })
        .transpose()
}

/// Contact address selected for verification.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contact {
    /// Pending signup ID.
    id: Uuid,
    /// Client to check against the pending signup.
    provider: String,
    /// Editable address, including any changes to the provider suggestion.
    email: String,
}

/// Bind every signup step to the same browser and client registration.
fn signup<'a>(id: Uuid, key: &'a str, adapter: &'a Adapter) -> SignupFlow<'a> {
    SignupFlow {
        id,
        binding: key,
        provider: adapter.provider(),
        client_id: adapter.client_id(),
    }
}

/// Queue mail with the same public response for new and existing addresses.
async fn contact(
    Extension(state): Extension<AnkhWebState>,
    AuthSession(session): AuthSession,
    headers: HeaderMap,
    Json(input): Json<Contact>,
) -> ApiResult<Json<Value>> {
    if session.is_some() {
        return Err(invalid());
    }
    let key = binding(&state, &headers, input.id)?;
    let adapter = client(&state, &input.provider)?;
    let email = auth::normalize_email(&input.email);
    auth::validate_email(&email).map_err(ApiError::bad_request)?;
    state.rate_limiters().check_signup(&email)?;
    state
        .accounts()
        .provider_contact(signup(input.id, &key, adapter), &email)
        .await?;
    Ok(Json(json!({})))
}

/// Confirmation from the original browser after the owner opens the email.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verify {
    /// Pending signup ID.
    id: Uuid,
    /// Provider named by the verified exchange.
    provider: String,
    /// One-use verification token from the email.
    token: String,
}

/// Show recovery codes once after confirming ownership of the address.
async fn verify(
    Extension(state): Extension<AnkhWebState>,
    AuthSession(session): AuthSession,
    headers: HeaderMap,
    Json(input): Json<Verify>,
) -> ApiResult<Json<Value>> {
    if session.is_some() || input.token.len() > 512 {
        return Err(invalid());
    }
    let key = binding(&state, &headers, input.id)?;
    let adapter = client(&state, &input.provider)?;
    let codes = state
        .accounts()
        .provider_verify(signup(input.id, &key, adapter), &input.token)
        .await?;
    Ok(Json(json!({"codes":codes})))
}

/// Final confirmation of a link or a new registration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    /// Flow selected by the browser.
    id: Uuid,
    /// Client whose registration must still match.
    provider: String,
    /// Select linking or registration. The transaction checks the recorded
    /// operation.
    intent: String,
    /// Alternative to fresh password proof for a link.
    recovery_code: Option<String>,
    /// New account name to claim at commit.
    username: Option<String>,
    /// Version of the waitlist question shown to the user.
    question_key: Option<String>,
    /// Response to the product signup question.
    answer: Option<String>,
    /// Confirmation that the user saved the new recovery codes.
    #[serde(default)]
    acknowledged: bool,
}

/// Consume one pending result and issue a cookie only after signup commits.
async fn complete(
    Extension(state): Extension<AnkhWebState>,
    AuthSession(session): AuthSession,
    headers: HeaderMap,
    Json(input): Json<Complete>,
) -> ApiResult<Response> {
    let key = binding(&state, &headers, input.id)?;
    let adapter = client(&state, &input.provider)?;
    let accounts = state.accounts();
    let provider = adapter.provider();
    match (input.intent.as_str(), session) {
        ("link", Some(user)) => {
            check_account(&headers, &user)?;
            if input.recovery_code.is_some() {
                state
                    .rate_limiters()
                    .check_login(&user.user_id.to_string())?;
            }
            let details = accounts
                .pending_provider(input.id, &key, Some(&user))
                .await?;
            let result = accounts
                .complete_link(
                    adapter,
                    &user,
                    input.id,
                    &key,
                    input.recovery_code.as_deref(),
                )
                .await;
            state.record_provider(
                provider,
                "link",
                if result.is_ok() { "ok" } else { "refused" },
            );
            result?;
            Ok(Json(json!({"destination":details.destination})).into_response())
        }
        ("signup", None) => {
            let username = input.username.ok_or_else(invalid)?;
            auth::validate_username(&username, state.db_pool().name_policy())
                .map_err(ApiError::bad_request)?;
            let invitation = match invite_value(&state, &headers, "org", input.id)? {
                Some(org) => Some(auth_routes::invitation(&state, &headers, org).await?),
                None => None,
            };
            let request = SignupRequest {
                username,
                email: String::new(),
                password: String::new(),
                invite_token: invite_value(&state, &headers, "account", input.id)?,
                org_invite_token: None,
                question_key: input.question_key,
                answer: input.answer,
            };
            let result = accounts
                .provider_register(
                    signup(input.id, &key, adapter),
                    Registration {
                        request,
                        invitation,
                    },
                    input.acknowledged,
                )
                .await;
            state.record_provider(
                provider,
                "signup",
                if result.is_ok() { "ok" } else { "refused" },
            );
            let (auth, destination) = result?;
            Ok((
                [(
                    SET_COOKIE,
                    session_set_cookie_header(&auth.token, &state.config().cookie),
                )],
                Json(json!({"destination":destination})),
            )
                .into_response())
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ambiguous_callback_parameters_fail() {
        let id = Uuid::new_v4();
        let query = format!("state={id}.nonce&code=ok");
        assert_eq!(parameters(&query).unwrap().0, id);
        for suffix in [
            "&state=bad",
            "&%63ode=second",
            "&error=cancel",
            "&scope=a&scope=b",
        ] {
            assert!(parameters(&format!("{query}{suffix}")).is_err());
        }
        assert!(
            parameters(&format!("state={id}.nonce&error=cancel"))
                .unwrap()
                .2
                .is_none()
        );
    }
}
