//! Sign-in method storage. Only a trusted adapter can verify provider
//! assertions. Callers must authenticate the provider before linking or
//! issuing a session. Contact hints never participate in either operation.

use std::time::Duration;

use tokio_postgres::Transaction;

use super::session;
use crate::{Error, Result, SessionId, UserId};

/// Opaque external key after the provider adapter verifies the assertion.
#[derive(Clone, Copy)]
pub struct ProviderKey<'a> {
    /// Configured issuer identity, stable across secret rotations.
    pub authority: &'a str,
    /// Case-sensitive identifier at that issuer.
    pub subject: &'a str,
}

/// A change to methods that can supply fresh proof.
#[derive(Clone, Copy)]
pub enum MethodChange<'a> {
    /// Enroll a freshly verified external identity.
    Link(ProviderKey<'a>),
    /// Remove a linked identity.
    Unlink(ProviderKey<'a>),
    /// Remove the password from an account with a linked identity.
    RemovePassword,
}

/// Change one method under the account and browser locks. Only a current
/// proof can authorize a change. The caller owns audit and notifications.
/// A refusal leaves the methods intact.
pub async fn change_method_in(
    tx: &Transaction<'_>,
    user: UserId,
    session: SessionId,
    revision: i64,
    change: MethodChange<'_>,
) -> Result<()> {
    lock_person(tx, user, revision).await?;
    tx.query_opt(
        "SELECT id FROM sessions WHERE user_id=$1 AND id=$2
            AND expires_at>clock_timestamp() AND revoked_at IS NULL
            AND authenticated_revision=$3
            AND authenticated_at<=clock_timestamp()
            AND authenticated_at>clock_timestamp()-interval '5 minutes'
         FOR UPDATE",
        &[&user.0, &session.0, &revision],
    )
    .await?
    .ok_or(Error::InvalidCredentials)?;

    apply_method_in(tx, user, revision, change).await
}

/// Apply a method change after core has checked a fresh password or consumed
/// a recovery code and checked product policy in this transaction.
pub async fn apply_method_in(
    tx: &Transaction<'_>,
    user: UserId,
    revision: i64,
    change: MethodChange<'_>,
) -> Result<()> {
    lock_person(tx, user, revision).await?;
    let count = match change {
        MethodChange::Link(key) => {
            tx.execute(
                "INSERT INTO external_identities(user_id,authority,subject) VALUES ($1,$2,$3)
             ON CONFLICT DO NOTHING",
                &[&user.0, &key.authority, &key.subject],
            )
            .await?
        }
        MethodChange::Unlink(key) => {
            tx.execute(
                "DELETE FROM external_identities WHERE user_id=$1 AND authority=$2 AND subject=$3
             AND (EXISTS (SELECT FROM password_credentials WHERE user_id=$1)
               OR EXISTS (SELECT FROM external_identities WHERE user_id=$1
                          AND (authority,subject)<>($2,$3)))",
                &[&user.0, &key.authority, &key.subject],
            )
            .await?
        }
        MethodChange::RemovePassword => {
            tx.execute(
                "DELETE FROM password_credentials WHERE user_id=$1
             AND EXISTS (SELECT FROM external_identities WHERE user_id=$1)",
                &[&user.0],
            )
            .await?
        }
    };
    if count != 1 {
        return Err(Error::PermissionDenied(
            "sign-in method unavailable or required".into(),
        ));
    }
    invalidate_proofs_in(tx, user).await
}

/// The caller holds the user lock and changed a sign-in or recovery method.
pub async fn invalidate_proofs_in(tx: &Transaction<'_>, user: UserId) -> Result<()> {
    tx.execute(
        "UPDATE users SET credential_revision=credential_revision+1 WHERE id=$1",
        &[&user.0],
    )
    .await?;
    tx.execute(
        "UPDATE device_auth_grants SET consumed_at=clock_timestamp()
                WHERE user_id=$1 AND consumed_at IS NULL",
        &[&user.0],
    )
    .await?;
    Ok(())
}

/// Issue a browser session from a trusted provider proof. Bind the callback to
/// the original account and revision before looking up the external key again.
pub async fn issue_provider_session_in(
    tx: &Transaction<'_>,
    user: UserId,
    revision: i64,
    key: ProviderKey<'_>,
    ttl: Duration,
) -> Result<String> {
    lock_person(tx, user, revision).await?;
    tx.query_opt(
        "SELECT FROM external_identities WHERE user_id=$1 AND authority=$2 AND subject=$3",
        &[&user.0, &key.authority, &key.subject],
    )
    .await?
    .ok_or(Error::InvalidCredentials)?;
    session::issue(tx, user, None, ttl, "provider").await
}

/// Serialize enrollment and removal with reset, suspension, and global
/// sign-out.
async fn lock_person(tx: &Transaction<'_>, user: UserId, revision: i64) -> Result<()> {
    tx.query_opt(
        "SELECT id FROM users WHERE id=$1 AND kind='person' AND suspended_at IS NULL
        AND credential_revision=$2 FOR UPDATE",
        &[&user.0, &revision],
    )
    .await?
    .ok_or(Error::InvalidCredentials)?;
    Ok(())
}
