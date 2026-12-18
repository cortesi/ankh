//! Administrative account transitions and invitations.

use ankh_constants::USER_INVITE_TTL;
use ankh_db::{
    AccountChange, AccountEvent, AccountStateKind, UserDetail, UserRef,
    jobs::{self, Purpose},
    operations, transition,
};
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::{
    Accounts, Error, Namespace, Operator, ProductChange, Result, Revocation, normalize_email,
    validate_email,
};

/// Release and the durable notice queued for a real transition.
pub struct Release {
    /// Before and after state under the account lock.
    pub change: AccountChange,
    /// No notice on a retry or a no-op.
    pub notice_id: Option<Uuid>,
}

/// Invitation to a new user or a release of an existing account.
pub enum Invitation {
    /// The worker can now issue the link.
    Queued(Uuid),
    /// Existing user, including a possible no-op.
    Existing(Release),
}

/// Authorize the authenticated operator against current settings.
pub async fn check_operator(tx: &Transaction<'_>, actor: Operator) -> Result<()> {
    if !operations::operator(tx, actor.id).await? {
        return Err(Error::Operator);
    }
    Ok(())
}

/// Apply one release, reused by administrative invitations and product
/// admission.
async fn release_locked(
    tx: &Transaction<'_>,
    actor: Operator,
    user: &UserDetail,
) -> Result<Release> {
    let after = transition(user.state, AccountEvent::Release)?;
    let change = operations::write_state(tx, user, after).await?;
    let notice_id = if change.before != change.after {
        Some(jobs::enqueue(tx, Purpose::Release, user.id.0).await?)
    } else {
        None
    };
    actor.audit(tx, "user.release", user.id).await?;
    Ok(Release { change, notice_id })
}

impl Accounts {
    /// Provision an active operator test account without a password or mail.
    pub async fn create_test(
        &self,
        actor: Operator,
        username: &str,
        email: &str,
    ) -> Result<UserDetail> {
        let email = normalize_email(email);
        validate_email(&email).map_err(Error::Invalid)?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        check_operator(&tx, actor).await?;
        operations::lock_signup(&tx).await?;
        let id = operations::insert_user_in(
            &tx,
            self.pool.config(),
            username,
            &email,
            operations::InitialCredential::OperatorTest,
        )
        .await?;
        let user = operations::lock(&tx, UserRef::Id(id))
            .await?
            .ok_or(Error::Missing)?;
        let verified = transition(
            user.state,
            AccountEvent::Verify {
                at: operations::now(&tx).await?,
            },
        )?;
        let after = transition(verified, AccountEvent::Release)?;
        operations::write_state(&tx, &user, after).await?;
        actor.audit(&tx, "user.create", id).await?;
        tx.commit().await?;
        Ok(UserDetail {
            verified_at: after.verified_at(),
            state: after,
            ..user
        })
    }

    /// Release only the UUID and state the operator previewed.
    pub async fn release(
        &self,
        actor: Operator,
        target: UserRef<'_>,
        expected: Option<AccountStateKind>,
    ) -> Result<Release> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let release = self.release_in(&tx, actor, target).await?;
        if expected.is_some_and(|state| state != release.change.before.kind()) {
            return Err(Error::Stale);
        }
        tx.commit().await?;
        Ok(release)
    }

    /// Compose admission with product writes on the same connection and user
    /// lock.
    pub async fn release_in(
        &self,
        tx: &Transaction<'_>,
        actor: Operator,
        target: UserRef<'_>,
    ) -> Result<Release> {
        check_operator(tx, actor).await?;
        let user = operations::lock(tx, target).await?.ok_or(Error::Missing)?;
        release_locked(tx, actor, &user).await
    }

    /// Create a new invitation, or release an existing account when allowed.
    pub async fn invite(
        &self,
        actor: Operator,
        email: &str,
        allow_release: bool,
    ) -> Result<Invitation> {
        let email = normalize_email(email);
        validate_email(&email).map_err(Error::Invalid)?;
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        check_operator(&tx, actor).await?;
        operations::lock_signup(&tx).await?;
        let result = if let Some(user) = operations::lock(&tx, UserRef::Email(&email)).await? {
            if !allow_release {
                return Err(Error::SeparateAdmission);
            }
            let release = release_locked(&tx, actor, &user).await?;
            actor.audit(&tx, "user.invite", user.id).await?;
            Invitation::Existing(release)
        } else {
            let id = operations::invite(&tx, &email, USER_INVITE_TTL).await?;
            let job = jobs::enqueue(&tx, Purpose::WaitlistInvite, id).await?;
            operations::audit(&tx, actor.request_id, Some(actor.id.0), "user.invite", None).await?;
            Invitation::Queued(job)
        };
        tx.commit().await?;
        Ok(result)
    }

    /// Block access, including pending authorizations, before returning.
    pub async fn suspend(
        &self,
        actor: Operator,
        target: UserRef<'_>,
    ) -> Result<(AccountChange, Revocation)> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        check_operator(&tx, actor).await?;
        let user = operations::lock(&tx, target).await?.ok_or(Error::Missing)?;
        let after = transition(
            user.state,
            AccountEvent::Suspend {
                at: operations::now(&tx).await?,
            },
        )?;
        let change = operations::write_state(&tx, &user, after).await?;
        let revoked = self.revoke_in(&tx, user.id).await?;
        self.apply(
            &tx,
            ProductChange::NamespaceStatus {
                namespace: &Namespace::from(&user),
                suspended: true,
            },
        )
        .await?;
        actor.audit(&tx, "user.suspend", user.id).await?;
        tx.commit().await?;
        Ok((change, revoked))
    }

    /// Restore current standing without reactivating credentials or grants.
    pub async fn reinstate(&self, actor: Operator, target: UserRef<'_>) -> Result<AccountChange> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        check_operator(&tx, actor).await?;
        let user = operations::lock(&tx, target).await?.ok_or(Error::Missing)?;
        let after = transition(user.state, AccountEvent::Reinstate)?;
        let change = operations::write_state(&tx, &user, after).await?;
        self.apply(
            &tx,
            ProductChange::NamespaceStatus {
                namespace: &Namespace::from(&user),
                suspended: false,
            },
        )
        .await?;
        actor.audit(&tx, "user.reinstate", user.id).await?;
        tx.commit().await?;
        Ok(change)
    }
}
