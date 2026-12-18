//! Product-local provider policy. Read it again in the transaction granting
//! access.

use ankh_db::{UserId, hash_secret, operations};
use ankh_types::admin::{ProviderChange, ProviderChangeResult, ProviderStatus};
use serde::Serialize;
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::{Accounts, Error, Operator, Result, administration::check_operator};

/// Operations controlled independently for each provider.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Authenticate a linked identity.
    SignIn,
    /// Connect to an existing account.
    Link,
    /// Enroll a new account.
    Signup,
}

/// Effective capabilities for the current browser. Recheck on the server before
/// use.
#[derive(Serialize)]
pub struct Control {
    /// Canonical provider.
    pub provider: String,
    /// Returning login.
    pub sign_in: bool,
    /// Link to an existing account.
    pub link: bool,
    /// Create a new account.
    pub signup: bool,
}

/// Reject the password policy row and unregistered providers.
fn validate(provider: &str) -> Result<()> {
    match provider {
        "google" | "github" => Ok(()),
        _ => Err(Error::Invalid("unknown provider")),
    }
}

/// Check a public or invited operation against the client's private cookie.
pub async fn check(
    tx: &Transaction<'_>,
    provider: &str,
    action: Action,
    user: Option<UserId>,
    invite: Option<&str>,
    subject: Option<&str>,
) -> Result<()> {
    check_hashed(
        tx,
        provider,
        action,
        user,
        invite.map(hash_secret).as_deref(),
        subject,
    )
    .await
}

/// Check the invitation digest saved in a browser-bound pending transaction.
/// A missing subject is only valid before exchanging the authorization code.
pub async fn check_hashed(
    tx: &Transaction<'_>,
    provider: &str,
    action: Action,
    user: Option<UserId>,
    invite: Option<&str>,
    subject: Option<&str>,
) -> Result<()> {
    validate(provider)?;
    let row = tx
        .query_one(
            "SELECT sign_in,link,signup FROM provider_controls WHERE provider=$1 FOR SHARE",
            &[&provider],
        )
        .await?;
    if row.get::<_, bool>(match action {
        Action::SignIn => 0,
        Action::Link => 1,
        Action::Signup => 2,
    }) {
        return Ok(());
    }
    let hash = invite.ok_or(Error::Unauthorized)?;
    let row = tx
        .query_opt(
            "SELECT user_id,subject_hash FROM provider_invitations
         WHERE provider=$1 AND token_hash=$2 AND expires_at>clock_timestamp() FOR SHARE",
            &[&provider, &hash],
        )
        .await?
        .ok_or(Error::Unauthorized)?;
    let target: Option<Uuid> = row.get(0);
    if subject.is_some_and(|s| hash_secret(s) != row.get::<_, String>(1)) {
        return Err(Error::Unauthorized);
    }
    let allowed = match action {
        Action::Signup => target.is_none() && user.is_none(),
        Action::Link => target.is_some() && target == user.map(|u| u.0),
        Action::SignIn => subject.is_none() || (target.is_some() && target == user.map(|u| u.0)),
    };
    if allowed {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}

/// Check whether a provider can serve as a permanent sign-in method.
pub async fn returning(tx: &Transaction<'_>, provider: &str) -> Result<bool> {
    validate(provider)?;
    Ok(tx
        .query_one(
            "SELECT sign_in FROM provider_controls WHERE provider=$1 FOR SHARE",
            &[&provider],
        )
        .await?
        .get(0))
}

/// Lock the product-wide removal policy through commit.
pub async fn password_removal(tx: &Transaction<'_>) -> Result<bool> {
    Ok(tx
        .query_one(
            "SELECT removal FROM provider_controls WHERE provider='password' FOR SHARE",
            &[],
        )
        .await?
        .get(0))
}

impl Accounts {
    /// Return public sign-in capabilities, including temporary browser access.
    pub async fn provider_controls(&self, invite: Option<&str>) -> Result<Vec<Control>> {
        let db = self.pool.get().await?;
        let rows = db.client().query(
            "SELECT p.provider,p.sign_in OR i.user_id IS NOT NULL,p.link OR i.user_id IS NOT NULL,
             p.signup OR (i.token_hash IS NOT NULL AND i.user_id IS NULL)
             FROM provider_controls p LEFT JOIN provider_invitations i
             ON p.provider=i.provider AND i.token_hash=$1 AND i.expires_at>clock_timestamp()
             WHERE p.provider<>'password' ORDER BY p.provider",
            &[&invite.map(hash_secret)],
        ).await?;
        Ok(rows
            .into_iter()
            .map(|r| Control {
                provider: r.get(0),
                sign_in: r.get(1),
                link: r.get(2),
                signup: r.get(3),
            })
            .collect())
    }

    /// Inspect public policy and count users affected by provider removal.
    pub async fn provider_status(&self) -> Result<Vec<ProviderStatus>> {
        let db = self.pool.get().await?;
        let rows = db
            .client()
            .query(
                "SELECT p.provider,p.sign_in,p.link,p.signup,p.removal,
                (SELECT count(*) FROM external_identities e WHERE e.authority=p.provider
                 AND NOT EXISTS(SELECT FROM password_credentials c WHERE c.user_id=e.user_id)
                 AND NOT EXISTS(SELECT FROM external_identities alt JOIN provider_controls a
                     ON a.provider=alt.authority AND a.sign_in
                     WHERE alt.user_id=e.user_id AND alt.authority<>e.authority))
             FROM provider_controls p ORDER BY p.provider",
                &[],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| ProviderStatus {
                provider: r.get(0),
                sign_in: r.get(1),
                link: r.get(2),
                signup: r.get(3),
                removal: r.get(4),
                dependent: r.get(5),
            })
            .collect())
    }

    /// Apply one change with its immutable audit record.
    pub async fn change_provider(
        &self,
        actor: Operator,
        change: ProviderChange,
    ) -> Result<ProviderChangeResult> {
        let mut db = self.pool.get().await?;
        let tx = db.client_mut().transaction().await?;
        check_operator(&tx, actor).await?;
        let mut token = None;
        let event = match change {
            ProviderChange::Set {
                provider,
                sign_in,
                link,
                signup,
            } => {
                validate(&provider)?;
                if !sign_in && (link || signup) {
                    return Err(Error::Invalid("enable sign-in before enrollment"));
                }
                tx.execute(
                    "UPDATE provider_controls SET sign_in=$2,link=$3,signup=$4 WHERE provider=$1",
                    &[&provider, &sign_in, &link, &signup],
                )
                .await?;
                tx.execute(
                    "DELETE FROM provider_invitations WHERE provider=$1",
                    &[&provider],
                )
                .await?;
                tx.execute(
                    "DELETE FROM provider_flows WHERE provider=$1 AND
                    (invite_hash IS NOT NULL OR NOT $2 OR (intent='link' AND NOT $3) OR (intent='signup' AND NOT $4))",
                    &[&provider,&sign_in,&link,&signup],
                ).await?;
                format!("provider.{provider}.signin_{sign_in}.link_{link}.signup_{signup}")
            }
            ProviderChange::PasswordRemoval { enabled } => {
                tx.execute(
                    "UPDATE provider_controls SET removal=$1 WHERE provider='password'",
                    &[&enabled],
                )
                .await?;
                format!("password.removal.{enabled}")
            }
            ProviderChange::Invite {
                provider,
                subject,
                user_id,
            } => {
                validate(&provider)?;
                if subject.trim().is_empty() || subject.len() > 255 {
                    return Err(Error::Invalid("supply the exact provider subject"));
                }
                if let Some(id) = user_id
                    && tx
                        .query_opt(
                            "SELECT id FROM users WHERE id=$1 AND kind='person' FOR SHARE",
                            &[&id],
                        )
                        .await?
                        .is_none()
                {
                    return Err(Error::Invalid("select an ordinary test account"));
                }
                let secret = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO provider_invitations(token_hash,provider,user_id,subject_hash,expires_at)
                    VALUES($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')",
                    &[&hash_secret(&secret),&provider,&user_id,&hash_secret(&subject)],
                ).await?;
                token = Some(secret);
                format!("provider.{provider}.invite")
            }
        };
        operations::audit(&tx, actor.request_id, Some(actor.id.0), &event, None).await?;
        tx.commit().await?;
        Ok(ProviderChangeResult { token })
    }
}

#[cfg(test)]
mod tests;
