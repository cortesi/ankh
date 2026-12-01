//! Account state operations.
//!
//! Each operation folds the stored columns into an [`AccountState`] with
//! [`AccountState::from_columns`], applies one event with [`transition`], and
//! writes the result. [`apply_account_event`] writes with a compare-and-set
//! on the columns that it read, so a concurrent change makes it read again.
//! [`suspend_user`] locks the user row in a transaction, because it also
//! revokes the sessions of the user.

use std::result;

use ankh_types::AccountStateKind;
use chrono::{DateTime, Utc};
use tokio_postgres::{GenericClient, Row};

use crate::{
    AccountError, AccountEvent, AccountState, AnkhDb, DeviceSessionId, Error, Result, UserId,
    account::transition,
};

/// Result of one applied account event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountChange {
    /// User whose state changed.
    pub user_id: UserId,
    /// User email address.
    pub email: String,
    /// State before the event.
    pub before: AccountState,
    /// State after the event. It equals `before` when the event changed
    /// nothing.
    pub after: AccountState,
}

/// Result of a suspension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suspension {
    /// Suspended user.
    pub user_id: UserId,
    /// User email address.
    pub email: String,
    /// State after the suspension.
    pub state: AccountState,
    /// Number of web sessions that the suspension deleted.
    pub web_sessions_revoked: u64,
    /// Device sessions that the suspension revoked.
    pub device_session_ids: Vec<DeviceSessionId>,
}

/// Column list that [`account_from_row`] reads, starting at `offset`.
pub const ACCOUNT_COLUMNS: &str =
    "u.account_state, u.verified_at, u.suspended_at, u.suspended_from";

/// Fold the four account columns of a row, starting at `offset`.
pub fn account_from_row(row: &Row, offset: usize) -> Result<AccountState> {
    let state: String = row.get(offset);
    let suspended_from: Option<String> = row.get(offset + 3);
    AccountState::from_columns(
        state.as_str(),
        row.get(offset + 1),
        row.get(offset + 2),
        suspended_from.as_deref(),
    )
}

/// Selector for the user that an account operation changes.
#[derive(Debug, Clone, Copy)]
pub enum UserRef<'a> {
    /// Select by email address.
    Email(&'a str),
    /// Select by user ID.
    Id(UserId),
}

impl UserRef<'_> {
    /// Return the name used in a missing-user error.
    fn missing(self) -> Error {
        match self {
            Self::Email(email) => Error::UserMissing(email.to_owned()),
            Self::Id(id) => Error::UserMissing(id.to_string()),
        }
    }
}

/// Read the ID, email, and account state of a user.
async fn load<C: GenericClient>(
    client: &C,
    user: UserRef<'_>,
    for_update: bool,
) -> Result<(UserId, String, AccountState)> {
    let lock = if for_update { " FOR UPDATE" } else { "" };
    let row = match user {
        UserRef::Email(email) => client
            .query_opt(
                format!(
                    "SELECT u.id, u.email, {ACCOUNT_COLUMNS} FROM users u WHERE u.email = $1{lock}"
                )
                .as_str(),
                &[&email],
            )
            .await?,
        UserRef::Id(id) => {
            client
                .query_opt(
                    format!(
                        "SELECT u.id, u.email, {ACCOUNT_COLUMNS} FROM users u WHERE u.id = $1{lock}"
                    )
                    .as_str(),
                    &[&id.0],
                )
                .await?
        }
    };
    let row = row.ok_or_else(|| user.missing())?;
    Ok((UserId(row.get(0)), row.get(1), account_from_row(&row, 2)?))
}

/// Return the account state of a user.
pub async fn account_state(db: &AnkhDb, user: UserRef<'_>) -> Result<AccountState> {
    Ok(load(&**db.client, user, false).await?.2)
}

/// Write `after` over `before`, and return whether the row still held
/// `before`.
async fn write_state<C: GenericClient>(
    client: &C,
    user_id: UserId,
    before: AccountState,
    after: AccountState,
) -> Result<bool> {
    let old = before.columns();
    let new = after.columns();
    let updated = client
        .execute(
            "UPDATE users
             SET account_state = $2, verified_at = $3, suspended_at = $4, suspended_from = $5
             WHERE id = $1
               AND account_state = $6
               AND verified_at IS NOT DISTINCT FROM $7
               AND suspended_at IS NOT DISTINCT FROM $8
               AND suspended_from IS NOT DISTINCT FROM $9",
            &[
                &user_id.0,
                &new.state.as_str(),
                &new.verified_at,
                &new.suspended_at,
                &new.suspended_from.map(AccountStateKind::as_str),
                &old.state.as_str(),
                &old.verified_at,
                &old.suspended_at,
                &old.suspended_from.map(AccountStateKind::as_str),
            ],
        )
        .await?;
    Ok(updated == 1)
}

/// Apply one event to the account of a user.
///
/// A refusal leaves the row unchanged. When another writer changes the row
/// between the read and the write, the operation reads the row again and
/// applies the event to the new state.
pub async fn apply_account_event(
    db: &AnkhDb,
    user: UserRef<'_>,
    event: AccountEvent,
) -> result::Result<AccountChange, AccountError> {
    loop {
        let (user_id, email, before) = load(&**db.client, user, false).await?;
        let after = transition(before, event)?;
        if after == before || write_state(&**db.client, user_id, before, after).await? {
            return Ok(AccountChange {
                user_id,
                email,
                before,
                after,
            });
        }
    }
}

/// Suspend a user, and revoke each web and device session of the user.
///
/// One transaction locks the user row, writes the suspended state, deletes
/// the web sessions, and revokes the device sessions. The caller dispatches
/// the revocation hooks after it returns.
pub async fn suspend_user(
    db: &mut AnkhDb,
    user: UserRef<'_>,
    at: DateTime<Utc>,
) -> result::Result<Suspension, AccountError> {
    let tx = db.client.transaction().await.map_err(Error::from)?;
    let (user_id, email, before) = load(&*tx, user, true).await?;
    let after = transition(before, AccountEvent::Suspend { at })?;
    write_state(&*tx, user_id, before, after).await?;
    let web_sessions_revoked = tx
        .execute("DELETE FROM sessions WHERE email = $1", &[&email])
        .await
        .map_err(Error::from)?;
    let device_session_ids = tx
        .query(
            "UPDATE device_sessions
             SET revoked_at = CURRENT_TIMESTAMP
             WHERE user_id = $1 AND revoked_at IS NULL
             RETURNING id",
            &[&user_id.0],
        )
        .await
        .map_err(Error::from)?
        .iter()
        .map(|row| DeviceSessionId(row.get(0)))
        .collect();
    tx.commit().await.map_err(Error::from)?;
    Ok(Suspension {
        user_id,
        email,
        state: after,
        web_sessions_revoked,
        device_session_ids,
    })
}
