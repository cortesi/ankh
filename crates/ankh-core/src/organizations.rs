//! Capture the namespace and queue product cleanup in the membership
//! transaction.

use ankh_constants::ORG_INVITE_TTL;
use ankh_db::{self, OrgId, OrgInvite, Session, UserId, operations};
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::{
    Accounts, Error, Namespace, Operator, ProductChange, Result, administration::check_operator,
    authorize,
};

impl Accounts {
    /// Verify the browser session, account and role in the invitation
    /// transaction.
    pub async fn invite_to_organization(
        &self,
        session: &Session,
        org: OrgId,
        email: &str,
    ) -> Result<OrgInvite> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize(&tx, session, false).await?;
        if user.state.inactive_state().is_some() {
            return Err(Error::Unauthorized);
        }
        if user.namespace_id.0 == org.0 {
            return Err(Error::Invalid(
                "Personal organizations cannot have additional members",
            ));
        }
        let invite =
            ankh_db::queue_org_invite_in(&tx, org, email, Some(user.id), ORG_INVITE_TTL).await?;
        operations::audit(
            &tx,
            self.request_id.unwrap_or_else(Uuid::new_v4),
            Some(user.id.0),
            "org.invite.create",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(invite)
    }

    /// Issue an invitation as the current owner on the operator's behalf.
    pub async fn invite_as_operator(
        &self,
        actor: Operator,
        org: OrgId,
        email: &str,
    ) -> Result<OrgInvite> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        check_operator(&tx, actor).await?;
        let invite = ankh_db::queue_org_invite_in(&tx, org, email, None, ORG_INVITE_TTL).await?;
        operations::audit(
            &tx,
            actor.request_id,
            Some(actor.id.0),
            "org.invite.create",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(invite)
    }

    /// Remove a member, or leave when the target is the requesting member.
    pub async fn remove_member(
        &self,
        session: &Session,
        org: OrgId,
        member: UserId,
    ) -> Result<Namespace> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        let user = authorize(&tx, session, false).await?;
        if user.state.is_waitlisted() {
            return Err(Error::Unauthorized);
        }
        if user.namespace_id.0 == org.0 {
            return Err(Error::Invalid(
                "Personal organizations cannot have additional members",
            ));
        }
        let namespace = self.remove_in(&tx, org, member, Some(user.id)).await?;
        operations::audit(
            &tx,
            self.request_id.unwrap_or_else(Uuid::new_v4),
            Some(user.id.0),
            "org.member.remove",
            Some(member),
        )
        .await?;
        tx.commit().await?;
        Ok(namespace)
    }

    /// Remove a member with an independent operator credential.
    pub async fn remove_member_as_operator(
        &self,
        actor: Operator,
        org: OrgId,
        member: UserId,
    ) -> Result<Namespace> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        check_operator(&tx, actor).await?;
        let namespace = self.remove_in(&tx, org, member, None).await?;
        actor.audit(&tx, "org.member.remove", member).await?;
        tx.commit().await?;
        Ok(namespace)
    }

    /// Capture the locked namespace and queue product cleanup before commit.
    async fn remove_in(
        &self,
        tx: &Transaction<'_>,
        org: OrgId,
        member: UserId,
        requester: Option<UserId>,
    ) -> Result<Namespace> {
        let (id, name) = ankh_db::lock_organization(tx, org).await?;
        let namespace = Namespace { id, name };
        ankh_db::remove_org_member_in(tx, org, member, requester).await?;
        self.apply(
            tx,
            ProductChange::MemberRemoved {
                namespace: &namespace,
                user_id: member,
            },
        )
        .await?;
        Ok(namespace)
    }

    /// Queue product cleanup before cascading deletion can erase its targets.
    pub async fn delete_organization(&self, actor: Operator, org: OrgId) -> Result<Namespace> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        check_operator(&tx, actor).await?;
        let (id, name) = ankh_db::lock_organization(&tx, org).await?;
        let namespace = Namespace { id, name };
        self.apply(
            &tx,
            ProductChange::DeleteNamespace {
                namespace: &namespace,
                user_id: None,
            },
        )
        .await?;
        ankh_db::delete_org_in(&tx, org).await?;
        operations::audit(&tx, actor.request_id, Some(actor.id.0), "org.delete", None).await?;
        tx.commit().await?;
        Ok(namespace)
    }
}
