//! Account changes require fresh proof inside the transaction that commits
//! them.

use ankh_db::{
    MethodChange, ProviderKey, Session, UserDetail, UserId,
    jobs::{self, Purpose},
    operations,
};
use serde::Serialize;
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::{
    Accounts, Error, Result, authorize, provider_flow, recovery, rollout, validate_password,
};

#[cfg(test)]
mod tests;

/// Browser proof for a specific revocation. Provider assertions cannot
/// authorize changes to credentials or the contact address.
pub enum RevocationProof<'a> {
    /// Check the current session's password proof.
    Password,
    /// Consume an unused code.
    Code(&'a str),
    /// Consume the browser-bound challenge for the requested target.
    Provider {
        /// Pending challenge.
        id: Uuid,
        /// Secret from the original browser cookie.
        binding: &'a str,
    },
}

/// Public account settings, without provider subjects or recovery material.
#[derive(Serialize)]
pub struct SignInMethods {
    /// A password exists.
    pub password: bool,
    /// Linked provider names.
    pub providers: Vec<String>,
    /// Remaining usable codes.
    pub recovery_codes: i64,
    /// Product permits password removal.
    pub password_removal: bool,
}

/// Check recent password proof or spend a code in the caller's transaction.
pub(crate) async fn authorize_change(
    tx: &Transaction<'_>,
    session: &Session,
    code: Option<&str>,
    allow_last: bool,
) -> Result<UserDetail> {
    let user = authorize(tx, session, code.is_none()).await?;
    if let Some(code) = code {
        recovery::consume(tx, user.id, code, allow_last).await?;
    }
    Ok(user)
}

/// Check proof for the selected revocation and notify the verified address.
pub(crate) async fn authorize_revocation(
    tx: &Transaction<'_>,
    session: &Session,
    proof: RevocationProof<'_>,
    target: &str,
) -> Result<UserDetail> {
    match proof {
        RevocationProof::Password => authorize(tx, session, true).await,
        RevocationProof::Code(code) => authorize_change(tx, session, Some(code), false).await,
        RevocationProof::Provider { id, binding } => {
            let user = authorize(tx, session, false).await?;
            provider_flow::consume_revocation(tx, session, id, binding, target).await?;
            jobs::enqueue(tx, Purpose::SecurityNotice, user.id.0).await?;
            Ok(user)
        }
    }
}

/// Read the locked credential revision.
async fn revision(tx: &Transaction<'_>, user: UserId) -> Result<i64> {
    Ok(tx
        .query_one(
            "SELECT credential_revision FROM users WHERE id=$1",
            &[&user.0],
        )
        .await?
        .get(0))
}

/// List providers without disclosing account identifiers.
async fn linked(tx: &Transaction<'_>, user: UserId) -> Result<Vec<String>> {
    Ok(tx
        .query(
            "SELECT authority FROM external_identities WHERE user_id=$1 ORDER BY authority",
            &[&user.0],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect())
}

/// Recheck both the remaining credential and its rollout state under lock.
async fn require_alternative(
    tx: &Transaction<'_>,
    user: UserId,
    exclude: Option<&str>,
) -> Result<()> {
    if exclude.is_some() && operations::recoverable(tx, user).await? {
        return Ok(());
    }
    if recovery::available(tx, user).await? < 1 {
        return Err(Error::Invalid("save recovery codes first"));
    }
    for provider in linked(tx, user).await? {
        if Some(provider.as_str()) != exclude
            && matches!(provider.as_str(), "google" | "github")
            && rollout::returning(tx, &provider).await?
        {
            return Ok(());
        }
    }
    Err(Error::Invalid("keep an available sign-in method"))
}

impl Accounts {
    /// Return the current user's sign-in settings.
    pub async fn sign_in_methods(&self, session: &Session) -> Result<SignInMethods> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize(&tx, session, false).await?.id;
        let result = SignInMethods {
            password: operations::recoverable(&tx, user).await?,
            providers: linked(&tx, user).await?,
            recovery_codes: recovery::available(&tx, user).await?,
            password_removal: rollout::password_removal(&tx).await?,
        };
        tx.commit().await?;
        Ok(result)
    }

    /// Invalidate stale proofs on a credential change.
    pub(crate) async fn method_changed_in(
        &self,
        tx: &Transaction<'_>,
        id: UserId,
        event: &'static str,
    ) -> Result<()> {
        ankh_db::invalidate_proofs_in(tx, id).await?;
        self.method_notice(tx, id, event).await
    }

    /// Audit and queue the notice in the same transaction.
    async fn method_notice(
        &self,
        tx: &Transaction<'_>,
        id: UserId,
        event: &'static str,
    ) -> Result<()> {
        self.audit(tx, event, id).await?;
        jobs::enqueue(tx, Purpose::SecurityNotice, id.0).await?;
        Ok(())
    }

    /// The provider flow verifies the callback, enrollment control and browser
    /// binding.
    pub(crate) async fn link_provider_in(
        &self,
        tx: &Transaction<'_>,
        session: &Session,
        revision: i64,
        authority: &str,
        subject: &str,
        code: Option<&str>,
    ) -> Result<()> {
        let user = authorize_change(tx, session, code, false).await?.id;
        ankh_db::apply_method_in(
            tx,
            user,
            revision,
            MethodChange::Link(ProviderKey { authority, subject }),
        )
        .await?;
        self.method_notice(tx, user, "user.link_provider").await
    }

    /// Disconnect only a provider that belongs to the current account.
    pub async fn unlink_provider(
        &self,
        session: &Session,
        provider: &str,
        code: Option<&str>,
    ) -> Result<()> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize_change(&tx, session, code, false).await?.id;
        let subject: String = tx
            .query_opt(
                "SELECT subject FROM external_identities
             WHERE user_id=$1 AND authority=$2 FOR UPDATE",
                &[&user.0, &provider],
            )
            .await?
            .ok_or(Error::Missing)?
            .get(0);
        require_alternative(&tx, user, Some(provider)).await?;
        let key = ProviderKey {
            authority: provider,
            subject: &subject,
        };
        ankh_db::apply_method_in(
            &tx,
            user,
            revision(&tx, user).await?,
            MethodChange::Unlink(key),
        )
        .await?;
        self.method_notice(&tx, user, "user.unlink_provider")
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Enroll the first password with an unused recovery code.
    pub async fn enroll_password(
        &self,
        session: &Session,
        password: &str,
        code: &str,
    ) -> Result<()> {
        validate_password(password).map_err(Error::Invalid)?;
        let hash = self.pool.config().password_hashing.hash(password).await?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize_change(&tx, session, Some(code), false).await?.id;
        if operations::recoverable(&tx, user).await? {
            return Err(Error::Stale);
        }
        operations::replace_password(&tx, user, &hash).await?;
        self.method_changed_in(&tx, user, "user.enroll_password")
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Preserve a working provider, usable codes and legacy desktop
    /// compatibility.
    pub async fn remove_password(&self, session: &Session, code: Option<&str>) -> Result<()> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize_change(&tx, session, code, false).await?.id;
        if !rollout::password_removal(&tx).await? {
            return Err(Error::Invalid("password removal unavailable"));
        }
        require_alternative(&tx, user, None).await?;
        ankh_db::apply_method_in(
            &tx,
            user,
            revision(&tx, user).await?,
            MethodChange::RemovePassword,
        )
        .await?;
        self.method_notice(&tx, user, "user.remove_password")
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
