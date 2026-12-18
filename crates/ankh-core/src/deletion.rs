//! Deletion previews and atomic account closure.

use std::collections::BTreeMap;

use ankh_db::{DeviceSessionId, Session, SessionId, UserId, UserRef, operations, topics};
use serde::Serialize;
use tokio_postgres::IsolationLevel;

use crate::{
    Accounts, Error, Namespace, Operator, ProductChange, Result, Revocation,
    administration::check_operator, methods,
};

/// Resources affected by account closure at the time of the preview.
#[derive(Serialize)]
pub struct ClosurePreview {
    /// Organizations requiring transfer or explicit deletion.
    pub owned: Vec<Namespace>,
    /// Other memberships that closure would end.
    pub memberships: Vec<Namespace>,
    /// Public web session identifiers.
    pub web_sessions: Vec<SessionId>,
    /// Public device session identifiers.
    pub device_sessions: Vec<DeviceSessionId>,
    /// Counts supplied by the product.
    pub product: BTreeMap<String, i64>,
}

/// Original identifiers available to optional post-commit listeners.
pub struct Deletion {
    /// Device and membership targets from before the cascade.
    pub revocation: Revocation,
    /// Removed personal namespace.
    pub namespace: Namespace,
}

impl Accounts {
    /// Preview closure for the signed-in account.
    pub async fn preview_closure(&self, session: &Session) -> Result<ClosurePreview> {
        self.preview(session.user_id, Some(session.id), None).await
    }

    /// Preview deletion by UUID for an operator.
    pub async fn preview_deletion(&self, actor: Operator, id: UserId) -> Result<ClosurePreview> {
        self.preview(id, None, Some(actor)).await
    }

    /// Share a consistent, read-only snapshot with the product preview.
    async fn preview(
        &self,
        id: UserId,
        session: Option<SessionId>,
        actor: Option<Operator>,
    ) -> Result<ClosurePreview> {
        let mut db = self.pool.get().await?;
        let tx = db
            .client_mut()
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await?;
        if let Some(actor) = actor
            && !operations::can_inspect(&tx, actor.id).await?
        {
            return Err(Error::Operator);
        }
        let namespace = operations::preview_target(&tx, id, session)
            .await?
            .ok_or(Error::Missing)?;
        let mut owned = Vec::new();
        let mut memberships = Vec::new();
        for (id, name, owner) in operations::memberships(&tx, id).await? {
            let group = if owner { &mut owned } else { &mut memberships };
            group.push(Namespace { id, name });
        }
        let (web_sessions, device_sessions) = operations::sessions(&tx, id).await?;
        let mut product = self
            .adapter
            .preview(&tx, namespace)
            .await
            .map_err(|_| Error::Product)?;
        for (name, count) in operations::deletion_counts(&tx, id).await? {
            product.insert(name.to_owned(), count);
        }
        tx.commit().await?;
        Ok(ClosurePreview {
            owned,
            memberships,
            web_sessions,
            device_sessions,
            product,
        })
    }

    /// Close the signed-in account after a recent proof.
    pub async fn close(&self, session: &Session) -> Result<Deletion> {
        self.close_with(session, None).await
    }

    /// Accept the last recovery code for permanent closure.
    pub async fn close_with(&self, session: &Session, code: Option<&str>) -> Result<Deletion> {
        self.delete_as(session.user_id, Some(session), None, code)
            .await
    }

    /// Delete an account after checking the current operator.
    pub async fn delete(&self, actor: Operator, id: UserId) -> Result<Deletion> {
        self.delete_as(id, None, Some(actor), None).await
    }

    /// Lock topics before the account and retain every identifier until cleanup
    /// is queued.
    async fn delete_as(
        &self,
        id: UserId,
        session: Option<&Session>,
        actor: Option<Operator>,
        code: Option<&str>,
    ) -> Result<Deletion> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        if let Some(actor) = actor {
            check_operator(&tx, actor).await?;
        }
        topics::lock_subscriptions_in(&tx, id).await?;
        let user = match session {
            Some(session) => methods::authorize_change(&tx, session, code, true).await?,
            None => operations::lock(&tx, UserRef::Id(id))
                .await?
                .ok_or(Error::Missing)?,
        };
        if !operations::can_delete(&tx, &user).await? {
            return Err(Error::Owner);
        }
        let namespace = Namespace::from(&user);
        let revocation = self.revoke_in(&tx, id).await?;
        self.apply(
            &tx,
            ProductChange::DeleteNamespace {
                namespace: &namespace,
                user_id: Some(id),
            },
        )
        .await?;
        operations::delete(&tx, &user).await?;
        if let Some(actor) = actor {
            actor.audit(&tx, "user.delete", id).await?;
        } else {
            self.audit(&tx, "user.close", id).await?;
        }
        tx.commit().await?;
        Ok(Deletion {
            revocation,
            namespace,
        })
    }
}
