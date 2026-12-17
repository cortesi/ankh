//! Browser-bound actions. The request ID is public. A different, HttpOnly
//! secret binds each tab's request to the browser that opened it.

use ankh_constants::DEVICE_AUTH_GRANT_TTL;
use ankh_types::{DeviceAuthorizationRequest, DevicePlatform};
use chrono::{DateTime, Utc};
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::{
    AnkhDb, DeviceAuthGrantRequest, Error, OrgInvite, Result, Session, hash_secret,
    pg::{device, org},
};

/// A request ID scoped to the configured product origin and binding secret.
pub struct Action {
    /// Public identifier used to resume the action after sign-in.
    request: Uuid,
    /// Product origin where the browser began this action.
    origin: String,
    /// Digest of the browser's secret cookie for this action.
    binding_digest: String,
}

/// Public device metadata and a proof of the displayed account, when eligible.
pub struct DeviceDisplay {
    /// Name supplied by the application.
    pub device_name: String,
    /// Platform supplied by the application.
    pub platform: DevicePlatform,
    /// Current device limit status.
    pub at_limit: bool,
    /// Opaque proof for the confirmation POST.
    pub confirmation: Option<String>,
}

/// Parameters for the fixed loopback callback after approval or cancellation.
pub struct Callback {
    /// Port from the original application request.
    pub port: i32,
    /// One-time grant. Cancellation returns no grant.
    pub code: Option<String>,
    /// State from the application.
    pub state: String,
}

impl Action {
    /// Combine a request ID with the binding presented by the browser.
    pub fn new(request: Uuid, origin: &str, binding: &str) -> Self {
        Self {
            request,
            origin: origin.to_owned(),
            binding_digest: hash_secret(binding),
        }
    }

    /// Start one attempt or reopen it without changing the original binding
    /// or deadline. Only the first browser receives the binding cookie.
    pub async fn begin_device(
        &self,
        db: &AnkhDb,
        input: &DeviceAuthorizationRequest,
        deadline: Option<DateTime<Utc>>,
    ) -> Result<Uuid> {
        let port = i32::from(input.redirect_port);
        let platform = input.platform.as_str();
        let inserted = db.client.execute(
            "INSERT INTO pending_actions
             (request,product_origin,binding_digest,destination,code_challenge,redirect_port,client_state,device_name,platform,expires_at)
             SELECT $1,$2,$3,'/authorize-device',$4,$5,$6,$7,$8,
                    least($9::timestamptz, clock_timestamp()+interval '15 minutes')
             WHERE $9::timestamptz IS NULL OR $9>clock_timestamp()
             ON CONFLICT (product_origin,code_challenge,client_state) DO NOTHING",
            &[&self.request,&self.origin,&self.binding_digest,&input.code_challenge,&port,
            &input.state,&input.device_name,&platform,&deadline]
        ).await?;
        if inserted == 1 {
            return Ok(self.request);
        }
        // A separate statement sees a concurrent insert after it commits.
        let existing = db
            .client
            .query_opt(
                "SELECT request FROM pending_actions
             WHERE product_origin=$1 AND code_challenge=$2 AND client_state=$3
             AND redirect_port=$4 AND device_name=$5 AND platform=$6
             AND consumed_at IS NULL AND expires_at>clock_timestamp()
             AND ($7::timestamptz IS NULL OR $7>clock_timestamp())",
                &[
                    &self.origin,
                    &input.code_challenge,
                    &input.state,
                    &port,
                    &input.device_name,
                    &platform,
                    &deadline,
                ],
            )
            .await?
            .ok_or(Error::InvalidCredentials)?;
        Ok(existing.get(0))
    }

    /// Return the current device details. Do not change the request on GET.
    pub async fn display(
        &self,
        db: &AnkhDb,
        session: Option<&Session>,
        limit: Option<u32>,
    ) -> Result<DeviceDisplay> {
        let row=db.client.query_opt(
            "SELECT device_name, platform FROM pending_actions WHERE request=$1 AND product_origin=$2
                AND binding_digest=$3 AND destination='/authorize-device' AND consumed_at IS NULL AND expires_at>clock_timestamp()",
            &[&self.request,&self.origin,&self.binding_digest]
        ).await?.ok_or(Error::InvalidCredentials)?;
        let mut display = DeviceDisplay {
            device_name: row.get(0),
            platform: DevicePlatform::parse_db(row.get(1)),
            at_limit: false,
            confirmation: None,
        };
        if let Some(session) = session {
            let row = db
                .client
                .query_opt(
                    "SELECT credential_revision,address_revision,
                   (SELECT count(*) FROM device_sessions WHERE user_id=u.id AND revoked_at IS NULL
                       AND expires_at>clock_timestamp())
                 FROM users u JOIN sessions s ON s.user_id=u.id
                 WHERE u.id=$1 AND s.id=$2 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
                    AND u.verified_at IS NOT NULL AND NOT u.waitlisted AND u.suspended_at IS NULL",
                    &[&session.user_id.0, &session.id.0],
                )
                .await?;
            if let Some(row) = row {
                display.at_limit = limit.is_some_and(|max| row.get::<_, i64>(2) >= i64::from(max));
                if !display.at_limit {
                    display.confirmation = Some(self.proof(session, row.get(0), row.get(1)));
                }
            }
        }
        Ok(display)
    }

    /// Bind confirmation to the displayed session and both account revisions.
    /// A new login or a credential change requires a new display.
    fn proof(&self, session: &Session, credential: i64, address: i64) -> String {
        hash_secret(&format!(
            "device:{}:{}:{}:{}:{credential}:{address}",
            self.request, session.id, session.user_id, self.binding_digest
        ))
    }

    /// Consume the action and issue its grant together. A stale proof rolls
    /// the transaction back so the browser can show the current account.
    pub async fn confirm(
        &self,
        db: &mut AnkhDb,
        session: &Session,
        confirmation: &str,
        limit: Option<u32>,
    ) -> Result<Callback> {
        let tx = db.client.transaction().await?;
        let user = tx
            .query_opt(
                "SELECT credential_revision,address_revision FROM users WHERE id=$1 FOR UPDATE",
                &[&session.user_id.0],
            )
            .await?
            .ok_or(Error::InvalidCredentials)?;
        if hash_secret(confirmation) != hash_secret(&self.proof(session, user.get(0), user.get(1)))
        {
            return Err(Error::InvalidCredentials);
        }
        if let Some(max) = limit {
            let count: i64 = tx
                .query_one(
                    "SELECT count(*) FROM device_sessions WHERE user_id=$1 AND revoked_at IS NULL
                    AND expires_at>clock_timestamp()",
                    &[&session.user_id.0],
                )
                .await?
                .get(0);
            if count >= i64::from(max) {
                return Err(Error::DeviceSessionLimitReached(
                    session.user_id.to_string(),
                ));
            }
        }
        let action=tx.query_opt(
            "UPDATE pending_actions SET consumed_at=clock_timestamp() WHERE request=$1 AND product_origin=$2 AND binding_digest=$3
             AND destination='/authorize-device' AND consumed_at IS NULL AND expires_at>clock_timestamp()
             RETURNING code_challenge,redirect_port,client_state,device_name,platform",
            &[&self.request,&self.origin,&self.binding_digest]
        ).await?.ok_or(Error::InvalidCredentials)?;
        let port = action.get(1);
        let grant = device::authorize_device_in(
            &tx,
            session.id,
            DeviceAuthGrantRequest {
                user_id: session.user_id,
                code_challenge: action.get(0),
                redirect_port: port,
                state: action.get(2),
                device_name: action.get(3),
                platform: DevicePlatform::parse_db(action.get(4)),
                ttl: DEVICE_AUTH_GRANT_TTL,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(Callback {
            port,
            code: Some(grant.code),
            state: action.get(2),
        })
    }

    /// Cancel only a live device request. Retain it until expiry so another
    /// tab cannot restart the same attempt with the original entry URL.
    pub async fn cancel_device(&self, db: &AnkhDb) -> Result<Callback> {
        let row = db.client.query_opt(
            "UPDATE pending_actions SET consumed_at=clock_timestamp()
             WHERE request=$1 AND product_origin=$2 AND binding_digest=$3
             AND destination='/authorize-device' AND consumed_at IS NULL AND expires_at>clock_timestamp()
             RETURNING redirect_port,client_state",
            &[&self.request,&self.origin,&self.binding_digest]
        ).await?.ok_or(Error::InvalidCredentials)?;
        Ok(Callback {
            port: row.get(0),
            state: row.get(1),
            code: None,
        })
    }

    /// Trade the original invitation token for a browser-bound reference.
    pub async fn begin_invitation(&self, db: &AnkhDb, token: &str) -> Result<()> {
        db.client.query_opt(
            "INSERT INTO pending_actions (request,product_origin,binding_digest,destination,invite_digest,expires_at)
             SELECT $1,$2,$3,'/accept-org-invite',token_hash,least(expires_at,clock_timestamp()+interval '15 minutes')
             FROM org_invites WHERE token_hash=$4 AND revoked_at IS NULL AND accepted_at IS NULL
             AND expires_at>clock_timestamp() RETURNING request",
            &[&self.request,&self.origin,&self.binding_digest,&hash_secret(token)]
        ).await?.ok_or(Error::InvalidCredentials)?;
        Ok(())
    }

    /// Resolve an invitation in the initiating browser.
    pub async fn invitation(self, db: &AnkhDb) -> Result<OrgInvitation> {
        let row=db.client.query_opt(
            "SELECT invite_digest FROM pending_actions WHERE request=$1 AND product_origin=$2 AND binding_digest=$3
             AND destination='/accept-org-invite' AND expires_at>clock_timestamp()",
            &[&self.request,&self.origin,&self.binding_digest]
        ).await?.ok_or(Error::InvalidCredentials)?;
        Ok(OrgInvitation {
            action: self,
            token_digest: row.get(0),
        })
    }

    /// Return a live local confirmation page. The session must still belong
    /// to the verified account. An invitation must still match its address.
    pub async fn verification_step(
        &self,
        db: &AnkhDb,
        session: &Session,
        allow_invites: bool,
    ) -> Result<Option<String>> {
        let row = db
            .client
            .query_opt(
                "SELECT a.destination
             FROM pending_actions a
             JOIN sessions s ON s.id=$4 AND s.user_id=$5
             JOIN users u ON u.id=s.user_id
             WHERE a.request=$1 AND a.product_origin=$2 AND a.binding_digest=$3
               AND a.expires_at>clock_timestamp() AND a.consumed_at IS NULL
               AND s.expires_at>clock_timestamp() AND s.revoked_at IS NULL
               AND u.suspended_at IS NULL AND u.verified_at IS NOT NULL
               AND (a.destination='/authorize-device' OR
                    ($6 AND a.destination='/accept-org-invite' AND EXISTS (
                        SELECT FROM org_invites i
                        WHERE i.token_hash=a.invite_digest AND i.email=u.email
                          AND i.accepted_at IS NULL AND i.revoked_at IS NULL
                          AND i.expires_at>clock_timestamp())))",
                &[
                    &self.request,
                    &self.origin,
                    &self.binding_digest,
                    &session.id.0,
                    &session.user_id.0,
                    &allow_invites,
                ],
            )
            .await?;
        Ok(row.map(|row| format!("{}?request={}", row.get::<_, &str>(0), self.request)))
    }
}

/// A browser-bound invitation. Recheck it in the membership transaction.
pub struct OrgInvitation {
    /// Browser action consumed when the user accepts the invitation.
    action: Action,
    /// Digest used to look up the original invitation.
    pub token_digest: String,
}

impl OrgInvitation {
    /// Fetch the invitation for display.
    pub async fn details(&self, db: &AnkhDb) -> Result<OrgInvite> {
        org::get_org_invite_by_digest(db, self.token_digest.clone()).await
    }

    /// Accept with a valid session of the invited account.
    pub async fn accept(&self, db: &mut AnkhDb, session: &Session) -> Result<()> {
        let tx = db.client.transaction().await?;
        org::accept_invite_in(&tx, self.token_digest.clone(), session.user_id).await?;
        tx.query_opt("SELECT id FROM sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE",
            &[&session.id.0,&session.user_id.0]).await?.ok_or(Error::InvalidCredentials)?;
        self.consume(&tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Consume the browser action with registration or membership creation.
    pub async fn consume(&self, tx: &Transaction<'_>) -> Result<()> {
        tx.query_opt(
            "DELETE FROM pending_actions WHERE request=$1 AND product_origin=$2 AND binding_digest=$3
               AND destination='/accept-org-invite' AND invite_digest=$4 AND expires_at>clock_timestamp() RETURNING request",
            &[&self.action.request,&self.action.origin,&self.action.binding_digest,&self.token_digest]
        ).await?.ok_or(Error::InvalidCredentials)?;
        Ok(())
    }
}
