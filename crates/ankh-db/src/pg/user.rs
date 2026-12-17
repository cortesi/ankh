//! User operations.

use ankh_constants::ADMIN_LIST_MAX_LIMIT;
use ankh_names::normalize_name;
use chrono::Utc;
use tokio_postgres::Row;
use uuid::Uuid;

use super::{ListQuery, parse_cursor};
use crate::{
    AccountError, AccountEvent, AnkhDb, Error, LOCKED_PASSWORD_HASH, NamespaceId, NamespaceKind,
    Result, UserDetail, UserId, UserSummary, make_cursor,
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
    let password_hash = db.hash_password(password)?;
    insert_user(db, username, email, password_hash.as_str()).await
}

/// Adds a new user without a password, with [`LOCKED_PASSWORD_HASH`].
///
/// Creates a namespace for the user atomically, as [`add_user`] does.
pub async fn add_user_without_password(db: &mut AnkhDb, username: &str, email: &str) -> Result<()> {
    insert_user(db, username, email, LOCKED_PASSWORD_HASH).await
}

/// Inserts a user with a stored password hash, and its namespace, in one
/// transaction.
async fn insert_user(
    db: &mut AnkhDb,
    username: &str,
    email: &str,
    password_hash: &str,
) -> Result<()> {
    if let Err(msg) = db.validate_namespace_name(username) {
        return Err(Error::InvalidNamespaceName(msg));
    }

    let normalized = normalize_name(username);
    let kind = NamespaceKind::User.as_str();

    let tx = db.client.transaction().await?;
    // Serialize default enrollment with retirement and audience checks.
    let initial = match db.config.initial_topic.as_deref() {
        Some(key) => {
            tx.query_opt(
                "SELECT key FROM email_topics
             WHERE key=$1 AND key <> 'users' AND retired_at IS NULL FOR SHARE",
                &[&key],
            )
            .await?
        }
        None => None,
    };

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
        .query_opt(
            "INSERT INTO users (email, namespace_id, password_hash) VALUES ($1, $2, $3)
         ON CONFLICT (email) DO NOTHING RETURNING id",
            &[&email, &namespace_id, &password_hash],
        )
        .await?;

    let row = inserted.ok_or_else(|| Error::UserExists(email.to_owned()))?;
    if let Some(topic) = initial {
        let user: Uuid = row.get(0);
        let key: &str = topic.get(0);
        tx.execute(
            "INSERT INTO email_subscriptions(user_id,topic,address,started_via)
             VALUES ($1,$2,$3,'default')",
            &[&user, &key, &email],
        )
        .await?;
    }

    tx.commit().await?;

    Ok(())
}

/// Return whether a user has no password: its stored hash is
/// [`LOCKED_PASSWORD_HASH`].
pub async fn password_locked(db: &AnkhDb, id: UserId) -> Result<bool> {
    let row = db
        .client
        .query_opt(
            "SELECT password_hash = $2 FROM users WHERE id = $1",
            &[&id.0, &LOCKED_PASSWORD_HASH],
        )
        .await?;
    let row = row.ok_or_else(|| Error::UserMissing(id.to_string()))?;
    Ok(row.get(0))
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

/// Removes a user identified by email and their personal namespace atomically.
pub async fn delete_user(db: &mut AnkhDb, email: &str) -> Result<()> {
    let tx = db.client.transaction().await?;

    let row = tx
        .query_opt(
            "DELETE FROM users WHERE email = $1 RETURNING namespace_id",
            &[&email],
        )
        .await?;

    let namespace_id: uuid::Uuid = match row {
        Some(r) => r.get(0),
        None => return Err(Error::UserMissing(email.to_owned())),
    };

    tx.execute("DELETE FROM namespaces WHERE id = $1", &[&namespace_id])
        .await?;

    tx.commit().await?;
    Ok(())
}

/// Updates the stored password hash for an existing user.
///
/// A user without a password gets one, and then signs in with it.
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
/// A suspended account refuses both, and a waitlisted account that is not
/// verified refuses a release, with [`Error::PermissionDenied`].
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
    let parsed = parse_cursor(cursor)?;
    let filter_pattern = email_filter.map(|f| format!("%{f}%"));

    // Fetch one extra row to learn whether a further page exists without
    // emitting a cursor that points at an empty page.
    let fetch_limit = limit + 1;

    let base = format!(
        "SELECT {USER_SUMMARY_COLUMNS} FROM users u JOIN namespaces n ON n.id = u.namespace_id"
    );
    let mut query = ListQuery::new(&base);
    if let Some(c) = &parsed {
        query.and_cursor("u.created_at", "u.id", c);
    }
    if let Some(fp) = &filter_pattern {
        query.and_param("u.email ILIKE {}", fp);
    }
    let rows = query
        .query(db, "u.created_at DESC, u.id DESC", &fetch_limit)
        .await?;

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

/// Deletes a user by ID and their personal namespace atomically.
pub async fn delete_user_by_id(db: &mut AnkhDb, id: UserId) -> Result<()> {
    let tx = db.client.transaction().await?;

    let row = tx
        .query_opt(
            "DELETE FROM users WHERE id = $1 RETURNING namespace_id",
            &[&id.0],
        )
        .await?;

    let namespace_id: uuid::Uuid = match row {
        Some(r) => r.get(0),
        None => return Err(Error::UserMissing(id.to_string())),
    };

    tx.execute("DELETE FROM namespaces WHERE id = $1", &[&namespace_id])
        .await?;

    tx.commit().await?;
    Ok(())
}
