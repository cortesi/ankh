//! User operations.

use ankh_constants::ADMIN_LIST_MAX_LIMIT;
use ankh_names::normalize_name;
use chrono::Utc;
use tokio_postgres::Row;

use crate::{
    AccountError, AccountEvent, AnkhDb, Error, NamespaceId, NamespaceKind, ParsedCursor, Result,
    UserDetail, UserId, UserSummary, make_cursor,
    pg::account::{self, UserRef, account_from_row},
};

/// Columns that [`user_detail_from_row`] reads.
const USER_DETAIL_COLUMNS: &str = "u.id, u.namespace_id, n.name, u.email, u.created_at,
    u.account_state, u.verified_at, u.suspended_at, u.suspended_from,
    (SELECT MAX(s.touched_at) FROM sessions s WHERE s.email = u.email)";

/// Columns that [`user_summary_from_row`] reads.
const USER_SUMMARY_COLUMNS: &str = "u.id, u.namespace_id, n.name, u.email, u.created_at,
    u.account_state, u.verified_at, u.suspended_at, u.suspended_from";

/// Build a user detail from a row of [`USER_DETAIL_COLUMNS`].
fn user_detail_from_row(row: &Row) -> Result<UserDetail> {
    let state = account_from_row(row, 5)?;
    Ok(UserDetail {
        id: UserId(row.get(0)),
        namespace_id: NamespaceId(row.get(1)),
        username: row.get(2),
        email: row.get(3),
        created_at: row.get(4),
        verified_at: state.verified_at(),
        state,
        last_session_at: row.get(9),
    })
}

/// Build a user summary from a row of [`USER_SUMMARY_COLUMNS`].
fn user_summary_from_row(row: &Row) -> Result<UserSummary> {
    let state = account_from_row(row, 5)?;
    Ok(UserSummary {
        id: UserId(row.get(0)),
        namespace_id: NamespaceId(row.get(1)),
        username: row.get(2),
        email: row.get(3),
        created_at: row.get(4),
        verified_at: state.verified_at(),
        state,
    })
}

/// Adds a new user with a freshly hashed password.
///
/// Creates a namespace for the user atomically. The username must be valid
/// according to namespace naming rules.
pub async fn add_user(db: &mut AnkhDb, username: &str, email: &str, password: &str) -> Result<()> {
    // Validate namespace name
    if let Err(msg) = db.validate_namespace_name(username) {
        return Err(Error::InvalidNamespaceName(msg));
    }

    let normalized = normalize_name(username);

    let password_hash = db.hash_password(password)?;
    let kind = NamespaceKind::User.as_str();

    let tx = db.client.transaction().await?;

    // Create namespace first.
    let namespace_row = tx
        .query_opt(
            "INSERT INTO namespaces (name, kind) VALUES ($1, $2)
         ON CONFLICT (name) DO NOTHING
         RETURNING id",
            &[&normalized, &kind],
        )
        .await?;

    let namespace_id: uuid::Uuid = match namespace_row {
        Some(row) => row.get(0),
        None => return Err(Error::NamespaceExists(normalized)),
    };

    // Create user referencing the namespace.
    let inserted = tx
        .execute(
            "INSERT INTO users (email, namespace_id, password_hash) VALUES ($1, $2, $3)
         ON CONFLICT (email) DO NOTHING",
            &[&email, &namespace_id, &password_hash],
        )
        .await?;

    if inserted == 0 {
        return Err(Error::UserExists(email.to_owned()));
    }

    tx.commit().await?;

    Ok(())
}

/// Gets a user by their username (namespace name).
pub async fn get_user_by_name(db: &AnkhDb, username: &str) -> Result<UserDetail> {
    let normalized = normalize_name(username);

    let row = db
        .client
        .query_opt(
            format!(
                "SELECT {USER_DETAIL_COLUMNS} FROM users u
         JOIN namespaces n ON n.id = u.namespace_id
         WHERE n.name = $1"
            )
            .as_str(),
            &[&normalized],
        )
        .await?;

    let row = row.ok_or_else(|| Error::UserMissing(username.to_owned()))?;

    user_detail_from_row(&row)
}

/// Gets a user by their email address.
pub async fn get_user_by_email(db: &AnkhDb, email: &str) -> Result<UserDetail> {
    let row = db
        .client
        .query_opt(
            format!(
                "SELECT {USER_DETAIL_COLUMNS} FROM users u
         JOIN namespaces n ON n.id = u.namespace_id
         WHERE u.email = $1"
            )
            .as_str(),
            &[&email],
        )
        .await?;

    let row = row.ok_or_else(|| Error::UserMissing(email.to_owned()))?;

    user_detail_from_row(&row)
}

/// Removes a user identified by email, also deleting their personal namespace.
pub async fn delete_user(db: &AnkhDb, email: &str) -> Result<()> {
    // First get the namespace_id so we can clean it up after
    let row = db
        .client
        .query_opt("SELECT namespace_id FROM users WHERE email = $1", &[&email])
        .await?;

    let namespace_id: uuid::Uuid = match row {
        Some(r) => r.get(0),
        None => return Err(Error::UserMissing(email.to_owned())),
    };

    // Delete the user (cascades to sessions, tokens)
    db.client
        .execute("DELETE FROM users WHERE email = $1", &[&email])
        .await?;

    // Delete the orphaned namespace
    db.client
        .execute("DELETE FROM namespaces WHERE id = $1", &[&namespace_id])
        .await?;

    Ok(())
}

/// Updates the stored password hash for an existing user.
pub async fn set_password(db: &AnkhDb, email: &str, password: &str) -> Result<()> {
    let password_hash = db.hash_password(password)?;
    let updated = db
        .client
        .execute(
            "UPDATE users SET password_hash = $1 WHERE email = $2",
            &[&password_hash, &email],
        )
        .await?;

    if updated == 0 {
        return Err(Error::UserMissing(email.to_owned()));
    }

    Ok(())
}

/// Return true if the email address has been verified.
pub async fn is_email_verified(db: &AnkhDb, email: &str) -> Result<bool> {
    let state = account::account_state(db, UserRef::Email(email)).await?;
    Ok(state.verified_at().is_some())
}

/// Mark the email address as verified. A verified address keeps its first
/// verification time.
pub async fn mark_email_verified(db: &AnkhDb, email: &str) -> Result<()> {
    let event = AccountEvent::Verify { at: Utc::now() };
    match account::apply_account_event(db, UserRef::Email(email), event).await {
        Ok(_) => Ok(()),
        Err(AccountError::Db(error)) => Err(error),
        Err(AccountError::Refused(refusal)) => {
            unreachable!("the account state machine never refuses a verification: {refusal}")
        }
    }
}

/// Return true if the user is on the waitlist.
pub async fn is_user_waitlisted(db: &AnkhDb, email: &str) -> Result<bool> {
    let state = account::account_state(db, UserRef::Email(email)).await?;
    Ok(state.is_waitlisted())
}

/// Put the user on the waitlist, or release the user from it.
///
/// A suspended account refuses both with [`Error::PermissionDenied`].
pub async fn set_user_waitlisted(db: &AnkhDb, email: &str, waitlisted: bool) -> Result<()> {
    let event = if waitlisted {
        AccountEvent::Hold
    } else {
        AccountEvent::Release
    };
    match account::apply_account_event(db, UserRef::Email(email), event).await {
        Ok(_) => Ok(()),
        Err(AccountError::Db(error)) => Err(error),
        Err(AccountError::Refused(refusal)) => {
            Err(Error::PermissionDenied(format!("{email}: {refusal}")))
        }
    }
}

/// Gets a user by ID.
pub async fn get_user_by_id(db: &AnkhDb, id: UserId) -> Result<UserDetail> {
    let row = db
        .client
        .query_opt(
            format!(
                "SELECT {USER_DETAIL_COLUMNS} FROM users u
         JOIN namespaces n ON n.id = u.namespace_id
         WHERE u.id = $1"
            )
            .as_str(),
            &[&id.0],
        )
        .await?;

    let row = row.ok_or_else(|| Error::UserMissing(id.to_string()))?;

    user_detail_from_row(&row)
}

/// Lists users with cursor-based pagination.
pub async fn list_users(
    db: &AnkhDb,
    limit: i64,
    cursor: Option<&str>,
    email_filter: Option<&str>,
) -> Result<(Vec<UserSummary>, Option<String>)> {
    let limit = limit.clamp(1, ADMIN_LIST_MAX_LIMIT);
    let parsed = cursor
        .map(|c| {
            ParsedCursor::parse(c).ok_or_else(|| Error::UserMissing(format!("invalid cursor: {c}")))
        })
        .transpose()?;
    let filter_pattern = email_filter.map(|f| format!("%{f}%"));

    // Fetch one extra row to learn whether a further page exists without
    // emitting a cursor that points at an empty page.
    let fetch_limit = limit + 1;

    let rows = match (&parsed, &filter_pattern) {
        (Some(c), Some(fp)) => {
            db.client
                .query(
                    format!(
                        "SELECT {USER_SUMMARY_COLUMNS} FROM users u
             JOIN namespaces n ON n.id = u.namespace_id
             WHERE (u.created_at, u.id) < ($1, $2) AND u.email ILIKE $3
             ORDER BY u.created_at DESC, u.id DESC LIMIT $4"
                    )
                    .as_str(),
                    &[&c.time, &c.id, fp, &fetch_limit],
                )
                .await?
        }
        (Some(c), None) => {
            db.client
                .query(
                    format!(
                        "SELECT {USER_SUMMARY_COLUMNS} FROM users u
             JOIN namespaces n ON n.id = u.namespace_id
             WHERE (u.created_at, u.id) < ($1, $2)
             ORDER BY u.created_at DESC, u.id DESC LIMIT $3"
                    )
                    .as_str(),
                    &[&c.time, &c.id, &fetch_limit],
                )
                .await?
        }
        (None, Some(fp)) => {
            db.client
                .query(
                    format!(
                        "SELECT {USER_SUMMARY_COLUMNS} FROM users u
             JOIN namespaces n ON n.id = u.namespace_id
             WHERE u.email ILIKE $1 ORDER BY u.created_at DESC, u.id DESC LIMIT $2"
                    )
                    .as_str(),
                    &[fp, &fetch_limit],
                )
                .await?
        }
        (None, None) => {
            db.client
                .query(
                    format!(
                        "SELECT {USER_SUMMARY_COLUMNS} FROM users u
             JOIN namespaces n ON n.id = u.namespace_id
             ORDER BY u.created_at DESC, u.id DESC LIMIT $1"
                    )
                    .as_str(),
                    &[&fetch_limit],
                )
                .await?
        }
    };

    let has_more = rows.len() as i64 > limit;
    let users: Vec<UserSummary> = rows
        .iter()
        .take(limit as usize)
        .map(user_summary_from_row)
        .collect::<Result<_>>()?;

    let next_cursor = has_more
        .then(|| users.last().map(|u| make_cursor(&u.created_at, &u.id.0)))
        .flatten();

    Ok((users, next_cursor))
}

/// Deletes a user by ID, cascading to sessions and deleting the personal
/// namespace.
pub async fn delete_user_by_id(db: &AnkhDb, id: UserId) -> Result<()> {
    let row = db
        .client
        .query_opt(
            "SELECT email, namespace_id FROM users WHERE id = $1",
            &[&id.0],
        )
        .await?;

    let row = row.ok_or_else(|| Error::UserMissing(id.to_string()))?;
    let email: String = row.get(0);
    let namespace_id: uuid::Uuid = row.get(1);

    // Delete the user (cascades to sessions, tokens)
    db.client
        .execute("DELETE FROM users WHERE email = $1", &[&email])
        .await?;

    // Delete the orphaned namespace
    db.client
        .execute("DELETE FROM namespaces WHERE id = $1", &[&namespace_id])
        .await?;

    Ok(())
}
