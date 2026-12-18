//! Account operations shared by HTTP handlers and product transactions.

#![expect(
    clippy::multiple_inherent_impl,
    reason = "Each account workflow keeps its Accounts methods beside its transaction helpers"
)]

mod access;
pub use access::DeviceActor;
mod administration;
mod credentials;
mod deletion;
mod error;
pub mod methods;
mod organizations;
pub mod provider_adapter;
pub mod provider_flow;
pub mod provider_signup;
pub mod recovery;
mod registration;
pub mod rollout;
#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, result, sync::Arc};

pub use administration::{Invitation, Release};
use ankh_db::{
    AnkhDbPool, DeviceSessionId, NamespaceId, Session, SysadminId, UserDetail, UserId, UserRef,
    operations,
};
use ankh_types::SignupQuestion;
use async_trait::async_trait;
pub use deletion::{ClosurePreview, Deletion};
pub use error::{Error, Result};
pub use registration::{Registration, normalize_email, validate_email, validate_password};
use serde::Serialize;
use tokio_postgres::Transaction;
use uuid::Uuid;

/// Immutable namespace identity captured before a mutation can remove it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Namespace {
    /// Database identity, stable across renames.
    pub id: NamespaceId,
    /// Name at the time of the change, for reserved-name checks.
    pub name: String,
}

impl From<&UserDetail> for Namespace {
    fn from(user: &UserDetail) -> Self {
        Self {
            id: user.namespace_id,
            name: user.username.clone(),
        }
    }
}

/// Product work that must succeed before Ankh can commit a change.
pub enum ProductChange<'a> {
    /// A suspension or reinstatement changed eligibility.
    NamespaceStatus {
        /// Namespace to reconcile.
        namespace: &'a Namespace,
        /// New suspension status.
        suspended: bool,
    },
    /// The membership has been removed.
    MemberRemoved {
        /// Organization namespace.
        namespace: &'a Namespace,
        /// Departing account.
        user_id: UserId,
    },
    /// End access for only these devices.
    DevicesRevoked {
        /// Personal and organization namespaces.
        namespaces: &'a [Namespace],
        /// Account that held the devices.
        user_id: UserId,
        /// Device sessions that were live before the update.
        session_ids: &'a [DeviceSessionId],
    },
    /// Record cleanup before cascades can remove the targets.
    DeleteNamespace {
        /// Locked namespace.
        namespace: &'a Namespace,
        /// Personal account, absent for an organization.
        user_id: Option<UserId>,
    },
}

/// Product queries and writes. Implementations must use only the supplied
/// transaction. Queue external work for dispatch after commit.
#[async_trait]
pub trait ProductAdapter: Send + Sync {
    /// Apply one change before commit.
    async fn apply(
        &self,
        _tx: &Transaction<'_>,
        _change: ProductChange<'_>,
    ) -> result::Result<(), String> {
        Ok(())
    }
    /// Count affected resources in a read-only transaction.
    async fn preview(
        &self,
        _tx: &Transaction<'_>,
        _namespace_id: NamespaceId,
    ) -> result::Result<BTreeMap<String, i64>, String> {
        Ok(BTreeMap::new())
    }
}

/// Products without dependent resources can use this adapter.
pub struct DefaultAdapter;

#[async_trait]
impl ProductAdapter for DefaultAdapter {}

/// Administrative identity and the trusted request ID.
#[derive(Clone, Copy)]
pub struct Operator {
    /// Authenticated operator.
    pub id: SysadminId,
    /// Server-issued correlation ID.
    pub request_id: Uuid,
}

impl Operator {
    /// Record a committed change without recording free text or addresses.
    pub async fn audit(
        &self,
        tx: &Transaction<'_>,
        action: &'static str,
        user_id: UserId,
    ) -> Result<()> {
        operations::audit(tx, self.request_id, Some(self.id.0), action, Some(user_id)).await?;
        Ok(())
    }
}

/// Session returned only after the transaction succeeds.
pub struct SignIn {
    /// Current identity.
    pub user: UserDetail,
    /// Raw cookie value. Never log this field.
    pub token: String,
}

/// Revocations and their original targets.
#[derive(Debug)]
pub struct Revocation {
    /// User that owned the sessions.
    pub user_id: UserId,
    /// Deleted web session count.
    pub web_sessions: u64,
    /// Revoked device sessions.
    pub session_ids: Vec<DeviceSessionId>,
    /// Personal and organization namespaces present at revocation.
    pub namespaces: Vec<Namespace>,
}

/// Account service with one product policy and database pool.
#[derive(Clone)]
pub struct Accounts {
    /// Pool shared with product transactions.
    pool: AnkhDbPool,
    /// Required product writes.
    adapter: Arc<dyn ProductAdapter>,
    /// Question displayed to waitlisted applicants.
    question: Option<SignupQuestion>,
    /// Whether signup can consume organization invitations.
    organization_invites: bool,
    /// Trusted request correlation ID, when supplied by the caller.
    request_id: Option<Uuid>,
}

impl Accounts {
    /// Configure account operations for one product.
    #[must_use]
    pub fn new(
        pool: AnkhDbPool,
        adapter: Arc<dyn ProductAdapter>,
        question: Option<SignupQuestion>,
    ) -> Self {
        Self {
            pool,
            adapter,
            question,
            organization_invites: true,
            request_id: None,
        }
    }

    /// Select whether outstanding organization invitations may be honored.
    #[must_use]
    pub fn with_organization_invites(mut self, enabled: bool) -> Self {
        self.organization_invites = enabled;
        self
    }

    /// Bind this service to one server-generated request identifier.
    #[must_use]
    pub fn for_request(&self, request_id: Uuid) -> Self {
        Self {
            request_id: Some(request_id),
            ..self.clone()
        }
    }

    /// Dispatch required work inside the owning transaction.
    pub async fn apply(&self, tx: &Transaction<'_>, change: ProductChange<'_>) -> Result<()> {
        self.adapter
            .apply(tx, change)
            .await
            .map_err(|_| Error::Product)
    }

    /// Snapshot namespace membership and enqueue evictions before deletion.
    pub async fn devices_revoked_in(
        &self,
        tx: &Transaction<'_>,
        user_id: UserId,
        session_ids: Vec<DeviceSessionId>,
    ) -> Result<Revocation> {
        let namespaces = operations::namespaces(tx, user_id)
            .await?
            .into_iter()
            .map(|(id, name)| Namespace { id, name })
            .collect::<Vec<_>>();
        if !session_ids.is_empty() {
            self.apply(
                tx,
                ProductChange::DevicesRevoked {
                    namespaces: &namespaces,
                    user_id,
                    session_ids: &session_ids,
                },
            )
            .await?;
        }
        Ok(Revocation {
            user_id,
            web_sessions: 0,
            session_ids,
            namespaces,
        })
    }

    /// Invalidate all outstanding password proofs, session channels and pending
    /// grants.
    async fn revoke_in(&self, tx: &Transaction<'_>, user_id: UserId) -> Result<Revocation> {
        let (web_sessions, ids) = operations::revoke(tx, user_id).await?;
        let mut revoked = self.devices_revoked_in(tx, user_id, ids).await?;
        revoked.web_sessions = web_sessions;
        Ok(revoked)
    }

    /// Record an action performed by the account holder.
    async fn audit(
        &self,
        tx: &Transaction<'_>,
        action: &'static str,
        user_id: UserId,
    ) -> Result<()> {
        operations::audit(
            tx,
            self.request_id.unwrap_or_else(Uuid::new_v4),
            Some(user_id.0),
            action,
            Some(user_id),
        )
        .await?;
        Ok(())
    }
}

/// Revalidate the session after obtaining the user lock. Use database time
/// after any lock wait to enforce the five-minute boundary.
async fn authorize(tx: &Transaction<'_>, session: &Session, recent: bool) -> Result<UserDetail> {
    let user = operations::lock(tx, UserRef::Id(session.user_id))
        .await?
        .ok_or(Error::Unauthorized)?;
    if user.state.is_suspended() {
        return Err(Error::Suspended);
    }
    match operations::session_proof(tx, session.user_id, session.id).await? {
        None => Err(Error::Unauthorized),
        Some(false) if recent => Err(Error::ReauthRequired),
        Some(_) => Ok(user),
    }
}
