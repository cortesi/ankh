//! Revoke access and commit product cleanup in the same transaction.

use ankh_db::{
    DeviceSession, DeviceSessionId, NamespaceId, NamespaceStatusUpdate, Session, UserRef,
    operations,
};

use crate::{
    Accounts, Error, Namespace, Operator, ProductChange, Result, Revocation,
    administration::check_operator,
    methods::{self, RevocationProof},
};

/// A browser can sign out a device on the same account. A device can only
/// sign itself out. An operator must still have access under the lock.
pub enum DeviceActor<'a> {
    /// The current website session.
    Browser(&'a Session),
    /// A verified device bearer.
    Device(&'a DeviceSession),
    /// The authenticated operator.
    Admin(Operator),
}

impl Accounts {
    /// Recheck ownership and capture the original targets before releasing the
    /// lock.
    pub async fn revoke_device(
        &self,
        actor: DeviceActor<'_>,
        id: DeviceSessionId,
    ) -> Result<Revocation> {
        self.revoke_device_with(actor, id, RevocationProof::Password)
            .await
    }

    /// Require action-specific proof for a browser revoking a device.
    pub async fn revoke_device_with(
        &self,
        actor: DeviceActor<'_>,
        id: DeviceSessionId,
        proof: RevocationProof<'_>,
    ) -> Result<Revocation> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user_id = match actor {
            DeviceActor::Browser(session) => {
                methods::authorize_revocation(&tx, session, proof, &format!("device:{}", id.0))
                    .await?
                    .id
            }
            DeviceActor::Device(device) => {
                if device.id != id {
                    return Err(Error::Unauthorized);
                }
                operations::lock(&tx, UserRef::Id(device.user_id))
                    .await?
                    .ok_or(Error::Unauthorized)?
                    .id
            }
            DeviceActor::Admin(op) => {
                check_operator(&tx, op).await?;
                let row = tx
                    .query_opt("SELECT user_id FROM device_sessions WHERE id=$1", &[&id.0])
                    .await?
                    .ok_or(Error::Missing)?;
                operations::lock(&tx, UserRef::Id(ankh_db::UserId(row.get(0))))
                    .await?
                    .ok_or(Error::Missing)?
                    .id
            }
        };
        match ankh_db::revoke_device_session_in(&tx, id, user_id).await {
            Err(ankh_db::Error::DeviceSessionMissing(_)) => {
                return Err(if matches!(actor, DeviceActor::Device(_)) {
                    Error::Unauthorized
                } else {
                    Error::Missing
                });
            }
            other => other?,
        }
        let revoked = self.devices_revoked_in(&tx, user_id, vec![id]).await?;
        if let DeviceActor::Admin(op) = actor {
            op.audit(&tx, "device_session.revoke", user_id).await?;
        } else {
            self.audit(&tx, "device_session.revoke", user_id).await?;
        }
        tx.commit().await?;
        Ok(revoked)
    }

    /// Apply a namespace change once even when a client retries.
    pub async fn namespace_status(
        &self,
        actor: Operator,
        id: NamespaceId,
        suspended: bool,
    ) -> Result<NamespaceStatusUpdate> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        check_operator(&tx, actor).await?;
        let previous: bool = tx
            .query_opt(
                "SELECT status='suspended' FROM namespaces WHERE id=$1 FOR UPDATE",
                &[&id.0],
            )
            .await?
            .ok_or(Error::Missing)?
            .get(0);
        let update = ankh_db::set_namespace_suspended_in(&tx, id, suspended).await?;
        if previous != suspended {
            let namespace = Namespace {
                id,
                name: update.name.clone(),
            };
            self.apply(
                &tx,
                ProductChange::NamespaceStatus {
                    namespace: &namespace,
                    suspended,
                },
            )
            .await?;
            let action = if suspended {
                "namespace.suspend"
            } else {
                "namespace.reinstate"
            };
            operations::audit(&tx, actor.request_id, Some(actor.id.0), action, None).await?;
        }
        tx.commit().await?;
        Ok(update)
    }
}
