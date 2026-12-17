//! Operator account queries. Private selectors stay in POST bodies.

use ankh_db::{AnkhDb, ParsedCursor, hash_secret, make_cursor};
use ankh_types::{
    AccountStateKind,
    admin::{ListUsersParams, ListUsersResponse, UserInspection, UserSummary, UserTargetRequest},
};
use axum::{Extension, Json};
use tokio_postgres::Row;
use uuid::Uuid;

use super::{
    AdminError, AdminResult, SysadminAuth,
    pagination::{clamp_limit, default_limit},
};
use crate::AnkhWebState;

/// Acquire a connection without exposing pool errors to the caller.
async fn connect(state: &AnkhWebState) -> AdminResult<AnkhDb> {
    state
        .db_pool()
        .get()
        .await
        .map_err(|_| AdminError::internal("database unavailable"))
}

/// Select the configured signup question key for the answer lookup.
fn question(state: &AnkhWebState) -> Option<&str> {
    state
        .config()
        .signup_question
        .as_ref()
        .map(|q| q.key.as_str())
}

/// Decode the user fields shared by list and inspection queries.
fn summary(row: &Row) -> AdminResult<UserSummary> {
    Ok(UserSummary {
        id: row.try_get::<_, Uuid>("id")?.to_string(),
        username: row.try_get("username")?,
        email: row.try_get("email")?,
        created_at: row.try_get("created_at")?,
        verified_at: row.try_get("verified_at")?,
        state: AccountStateKind::parse(row.try_get("account_state")?)
            .ok_or_else(|| AdminError::internal("unknown account state"))?,
        suspended_at: row.try_get("suspended_at")?,
        signup_answer: row.try_get("answer")?,
    })
}

/// Tell the caller how to recover from a malformed or mismatched cursor.
fn invalid_cursor() -> AdminError {
    AdminError::bad_request("restart the list without a cursor after changing filters")
}

/// A page stays valid when its boundary user is deleted. The digest covers
/// the sort direction and normalized filters, without exposing the address.
pub(super) async fn list(
    _: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
    Json(mut params): Json<ListUsersParams>,
) -> AdminResult<Json<ListUsersResponse>> {
    let cursor = params.cursor.take();
    params.email = params.email.map(|s| s.trim().to_lowercase());
    let limit = params.limit.unwrap_or_else(default_limit);
    if clamp_limit(limit) != limit {
        return Err(AdminError::bad_request("invalid page size"));
    }
    let filter = hash_secret(&serde_json::to_string(&params).map_err(|_| invalid_cursor())?);
    let after = cursor
        .as_deref()
        .map(|c| {
            let (digest, key) = c.split_once('.').ok_or_else(invalid_cursor)?;
            if digest != filter {
                return Err(invalid_cursor());
            }
            ParsedCursor::parse(key).ok_or_else(invalid_cursor)
        })
        .transpose()?;
    let (op, order) = if params.oldest_first {
        (">", "ASC")
    } else {
        ("<", "DESC")
    };
    let sql = format!(
        "SELECT u.id, n.name AS username, u.email, u.created_at, u.verified_at,
                u.account_state, u.suspended_at, a.answer
         FROM account_standing u JOIN namespaces n ON n.id=u.namespace_id
         LEFT JOIN signup_answers a ON a.user_id=u.id AND a.question_key=$1
         WHERE ($2::text IS NULL OR u.account_state=$2)
           AND ($3::text IS NULL OR strpos(u.email,$3)>0)
           AND ($4::timestamptz IS NULL OR (u.created_at,u.id) {op} ($4,$5::uuid))
         ORDER BY u.created_at {order}, u.id {order} LIMIT $6"
    );
    let rows = connect(&state)
        .await?
        .client()
        .query(
            &sql,
            &[
                &question(&state),
                &params.state.map(AccountStateKind::as_str),
                &params.email,
                &after.as_ref().map(|a| a.time),
                &after.as_ref().map(|a| a.id),
                &(limit + 1),
            ],
        )
        .await?;
    let limit = limit as usize;
    let next_cursor = if rows.len() > limit {
        let last = &rows[limit - 1];
        Some(format!(
            "{filter}.{}",
            make_cursor(&last.try_get("created_at")?, &last.try_get("id")?)
        ))
    } else {
        None
    };
    let users = rows
        .iter()
        .take(limit)
        .map(summary)
        .collect::<AdminResult<_>>()?;
    Ok(Json(ListUsersResponse { users, next_cursor }))
}

/// All subordinate facts refer to the UUID resolved in this statement.
pub(super) async fn inspect(
    _: SysadminAuth,
    Extension(state): Extension<AnkhWebState>,
    Json(target): Json<UserTargetRequest>,
) -> AdminResult<Json<UserInspection>> {
    let (id, email) = match (target.id, target.email) {
        (Some(id), None) => (
            Some(Uuid::parse_str(&id).map_err(|_| AdminError::bad_request("invalid user ID"))?),
            None,
        ),
        (None, Some(email)) if !email.trim().is_empty() => {
            (None, Some(email.trim().to_lowercase()))
        }
        _ => return Err(AdminError::bad_request("provide one UUID or email address")),
    };
    let row = connect(&state).await?.client().query_opt(
        "SELECT u.id, n.name AS username, u.email, u.created_at, u.verified_at,
            u.account_state, u.suspended_at, u.kind, u.waitlisted, a.answer,
            ARRAY(SELECT 'password' FROM password_credentials WHERE user_id=u.id
                  UNION SELECT authority FROM external_identities WHERE user_id=u.id ORDER BY 1) AS methods,
            (SELECT count(*) FROM sessions WHERE user_id=u.id AND revoked_at IS NULL AND expires_at>now()) AS web,
            (SELECT count(*) FROM device_sessions WHERE user_id=u.id AND revoked_at IS NULL AND expires_at>now()) AS devices,
            coalesce((SELECT jsonb_agg(jsonb_build_object('id',o.id,'name',ns.name) ORDER BY ns.name)
                FROM org_members m JOIN organizations o ON o.id=m.org_id
                JOIN namespaces ns ON ns.id=o.namespace_id
                WHERE m.user_id=u.id AND m.role='owner'),'[]') AS owned,
            coalesce((SELECT jsonb_agg(j ORDER BY j.created_at DESC,j.id DESC) FROM (
                SELECT id,kind,state,created_at FROM worker_jobs
                WHERE target=u.id AND kind NOT IN ('sample','edge')
                ORDER BY created_at DESC,id DESC LIMIT 10) j),'[]') AS notices
         FROM account_standing u JOIN namespaces n ON n.id=u.namespace_id
         LEFT JOIN signup_answers a ON a.user_id=u.id AND a.question_key=$3
         WHERE u.id=$1 OR u.email=$2",
        &[&id,&email,&question(&state)]
    ).await?.ok_or_else(||AdminError::not_found("account not found"))?;
    Ok(Json(UserInspection {
        user: summary(&row)?,
        kind: row.try_get("kind")?,
        waitlisted: row.try_get("waitlisted")?,
        sign_in_methods: row.try_get("methods")?,
        web_sessions: row.try_get("web")?,
        device_sessions: row.try_get("devices")?,
        owned_organizations: serde_json::from_value(row.try_get("owned")?)
            .map_err(|_| AdminError::internal("invalid ownership record"))?,
        notifications: serde_json::from_value(row.try_get("notices")?)
            .map_err(|_| AdminError::internal("invalid job record"))?,
    }))
}
