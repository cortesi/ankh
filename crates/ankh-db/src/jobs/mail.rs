//! Account notifications. Lock the target first on enqueue and dispatch.
use ankh_constants::{EMAIL_VERIFICATION_TTL, PASSWORD_RESET_TTL};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio_postgres::{Client, Row, Transaction};
use uuid::Uuid;

use super::{Lease, budget, enabled, lease};
use crate::{Error, Result, fill_random, hash_secret};

/// Account notifications use separate generations per target and purpose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    /// Verify the current address.
    Verify,
    /// Reset a password.
    Reset,
    /// Notify a newly released user.
    Release,
    /// Join an organization.
    Invite,
    /// Register off the waitlist.
    WaitlistInvite,
    /// Confirm a new address.
    ConfirmEmail,
    /// Alert the previous address.
    EmailChanged,
    /// Alert the current address.
    PasswordChanged,
}

impl Purpose {
    /// Match database labels without accepting arbitrary handler names.
    fn key(self) -> &'static str {
        match self {
            Self::Verify => "verify",
            Self::Reset => "reset",
            Self::Release => "release",
            Self::Invite => "invite",
            Self::WaitlistInvite => "waitlist_invite",
            Self::ConfirmEmail => "confirm_email",
            Self::EmailChanged => "email_changed",
            Self::PasswordChanged => "password_changed",
        }
    }

    /// Only account action links live in the token table.
    fn token_kind(self) -> Option<&'static str> {
        match self {
            Self::Verify => Some("email_verification"),
            Self::Reset => Some("password_reset"),
            Self::ConfirmEmail => Some("email_change"),
            _ => None,
        }
    }

    /// Decode a constrained database value.
    fn parse(key: &str) -> Result<Self> {
        [
            Self::Verify,
            Self::Reset,
            Self::Release,
            Self::Invite,
            Self::WaitlistInvite,
            Self::ConfirmEmail,
            Self::EmailChanged,
            Self::PasswordChanged,
        ]
        .into_iter()
        .find(|purpose| purpose.key() == key)
        .ok_or_else(|| Error::Migration("unknown mail purpose".into()))
    }
}

/// Dispatch material held only in memory. Never log this value.
pub struct Mail {
    /// Claim to complete after the provider responds.
    pub lease: Lease,
    /// Template and action.
    pub purpose: Purpose,
    /// Recipient address.
    pub address: String,
    /// Fresh link secret for actions.
    pub token: String,
    /// Organization name for an invitation.
    pub organization: Option<String>,
}

/// Queue a notification against the user or invitation UUID.
pub async fn enqueue(tx: &Transaction<'_>, purpose: Purpose, target: Uuid) -> Result<Uuid> {
    insert(tx, purpose, target, None).await
}

/// Queue a confirmation or a notice to the old address.
pub async fn enqueue_address(
    tx: &Transaction<'_>,
    purpose: Purpose,
    target: Uuid,
    address: &str,
) -> Result<Uuid> {
    insert(tx, purpose, target, Some(address)).await
}

/// Lock the same target as the account operation and its token consumer.
async fn lock(tx: &Transaction<'_>, purpose: Purpose, target: Uuid) -> Result<Option<Row>> {
    let sql=match purpose {
        Purpose::Invite=>"SELECT i.email, n.name AS organization
          FROM org_invites i JOIN organizations o ON o.id=i.org_id
          JOIN namespaces n ON o.namespace_id=n.id
          WHERE i.id=$1 AND i.expires_at>clock_timestamp()
          AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND n.status='active'
          FOR UPDATE OF i",
        Purpose::WaitlistInvite=>"SELECT email FROM invites i
          WHERE i.id=$1 AND expires_at>clock_timestamp()
            AND NOT EXISTS (SELECT FROM users u WHERE u.email=i.email)
          FOR UPDATE OF i",
        _=>"SELECT email, address_revision, credential_revision, verified_at IS NOT NULL AS verified,
          account_state FROM account_standing WHERE id=$1 FOR UPDATE",
    };
    Ok(tx.query_opt(sql, &[&target]).await?)
}

/// Supersede pending requests under the target lock. A committed submission
/// still records its outcome but cannot return to the queue.
async fn insert(
    tx: &Transaction<'_>,
    purpose: Purpose,
    target: Uuid,
    destination: Option<&str>,
) -> Result<Uuid> {
    if matches!(purpose, Purpose::ConfirmEmail | Purpose::EmailChanged) != destination.is_some() {
        return Err(Error::PermissionDenied(
            "invalid notification destination".into(),
        ));
    }
    let row = lock(tx, purpose, target)
        .await?
        .ok_or_else(|| Error::UserMissing(target.to_string()))?;
    let (address, credential) = if matches!(purpose, Purpose::Invite | Purpose::WaitlistInvite) {
        (None, None)
    } else {
        (
            Some(row.get::<_, i64>("address_revision")),
            Some(row.get::<_, i64>("credential_revision")),
        )
    };
    let ttl = match purpose {
        Purpose::Reset | Purpose::ConfirmEmail => PASSWORD_RESET_TTL,
        _ => EMAIL_VERIFICATION_TTL,
    }
    .as_secs() as i64;
    if let Some(kind) = purpose.token_kind() {
        tx.execute(
            "DELETE FROM tokens WHERE user_id=$1 AND kind=$2",
            &[&target, &kind],
        )
        .await?;
    }
    tx.execute(
        "UPDATE worker_jobs SET superseded=true,destination=NULL,
        state=CASE WHEN state='queued' THEN 'cancelled' ELSE state END,
        reason=CASE WHEN state='queued' THEN 'superseded' ELSE reason END
        WHERE kind=$1 AND target=$2 AND state IN ('queued','running')",
        &[&purpose.key(), &target],
    )
    .await?;
    Ok(tx.query_one("INSERT INTO worker_jobs(kind,target,expires_at,address_revision,
         credential_revision,destination) VALUES($1,$2,clock_timestamp()+$3::bigint*interval '1 second',
         $4,$5,$6) RETURNING id",&[&purpose.key(),&target,&ttl,&address,&credential,&destination]).await?.get(0))
}

/// Revalidate the original destination, credential generation and standing.
fn destination(purpose: Purpose, job: &Row, row: &Row) -> Option<String> {
    let current: String = row.get("email");
    if matches!(purpose, Purpose::Invite | Purpose::WaitlistInvite) {
        return Some(current);
    }
    if job.get::<_, i64>("address_revision") != row.get::<_, i64>("address_revision")
        || (matches!(purpose, Purpose::Reset | Purpose::ConfirmEmail)
            && job.get::<_, i64>("credential_revision") != row.get::<_, i64>("credential_revision"))
    {
        return None;
    }
    let standing: &str = row.get("account_state");
    match purpose {
        Purpose::Verify if row.get("verified") => None,
        Purpose::Release if standing != "active" => None,
        Purpose::ConfirmEmail if standing == "suspended" => None,
        Purpose::ConfirmEmail | Purpose::EmailChanged => job.get("destination"),
        _ => Some(current),
    }
}

/// Install only a digest. Link lifetime cannot exceed request lifetime.
async fn issue(tx: &Transaction<'_>, purpose: Purpose, claim: &Lease) -> Result<String> {
    let mut bytes = [0_u8; 32];
    fill_random(&mut bytes)?;
    let secret = URL_SAFE_NO_PAD.encode(bytes);
    let digest = hash_secret(&secret);
    if let Some(kind) = purpose.token_kind() {
        tx.execute(
            "DELETE FROM tokens WHERE user_id=$1 AND kind=$2",
            &[&claim.target, &kind],
        )
        .await?;
        tx.execute(
            "INSERT INTO tokens(token_hash,user_id,kind,expires_at,destination,address_revision,credential_revision)
          SELECT $2,target,$3,expires_at,destination,address_revision,
                 CASE WHEN $3<>'email_verification' THEN credential_revision END
            FROM worker_jobs WHERE id=$1",
            &[&claim.id, &digest, &kind],
        )
        .await?;
    } else if purpose == Purpose::Invite {
        tx.execute(
            "UPDATE org_invites SET token_hash=$1 WHERE id=$2",
            &[&digest, &claim.target],
        )
        .await?;
    } else if purpose == Purpose::WaitlistInvite {
        tx.execute(
            "UPDATE invites SET token_hash=$1 WHERE id=$2",
            &[&digest, &claim.target],
        )
        .await?;
    }
    Ok(secret)
}

/// Bound submissions independently of topic traffic. Reserve a separate
/// recovery lane so a signup or broadcast cannot exhaust password resets.
async fn reserve(tx: &Transaction<'_>, purpose: Purpose, address: &str) -> Result<bool> {
    let lane = if purpose == Purpose::Reset {
        "recovery"
    } else {
        "account"
    };
    Ok(budget(tx, lane, 1000).await?
        && budget(tx, &format!("{lane}/{}", hash_secret(address)), 10).await?)
}

/// Expired claims are ambiguous, even if the process exited before sending.
async fn candidate(tx: &Transaction<'_>) -> Result<Option<Row>> {
    tx.execute(
        "UPDATE worker_jobs SET state='uncertain',reason='expired lease',lease=NULL,
        lease_until=NULL,destination=NULL WHERE expires_at IS NOT NULL AND state='running'
        AND lease_until<=clock_timestamp()",
        &[],
    )
    .await?;
    tx.execute(
        "UPDATE worker_jobs SET state='cancelled',reason='stale',destination=NULL
        WHERE state='queued' AND expires_at<=clock_timestamp()",
        &[],
    )
    .await?;
    Ok(tx
        .query_opt(
            "SELECT id,kind,target FROM worker_jobs
        WHERE state='queued' AND expires_at IS NOT NULL AND next_attempt<=clock_timestamp()
        AND attempts<6 ORDER BY (kind='reset') DESC,next_attempt,id LIMIT 1",
            &[],
        )
        .await?)
}

/// Prepare a single account message. The caller must drop the connection
/// before submitting. A rejected budget reservation consumes no attempt.
pub async fn claim_mail(db: &mut Client) -> Result<Option<Mail>> {
    let mut tx = db.transaction().await?;
    if !enabled(&tx).await? {
        return Ok(None);
    }
    let Some(candidate) = candidate(&tx).await? else {
        tx.commit().await?;
        return Ok(None);
    };
    let id: Uuid = candidate.get("id");
    let purpose = Purpose::parse(candidate.get("kind"))?;
    let target = lock(&tx, purpose, candidate.get("target")).await?;
    let Some(job) = tx
        .query_opt(
            "SELECT * FROM worker_jobs WHERE id=$1 AND state='queued'
       AND next_attempt<=clock_timestamp() AND expires_at>clock_timestamp() FOR UPDATE",
            &[&id],
        )
        .await?
    else {
        tx.commit().await?;
        return Ok(None);
    };
    let mut address = target
        .as_ref()
        .and_then(|row| destination(purpose, &job, row));
    if purpose == Purpose::ConfirmEmail
        && tx
            .query_opt("SELECT FROM users WHERE email=$1", &[&address])
            .await?
            .is_some()
    {
        address = None;
    }
    let Some(address) = address else {
        tx.execute(
            "UPDATE worker_jobs SET state='cancelled',reason='stale',destination=NULL WHERE id=$1",
            &[&id],
        )
        .await?;
        tx.commit().await?;
        return Ok(None);
    };
    let reservation = tx.transaction().await?;
    if !reserve(&reservation, purpose, &address).await? {
        reservation.rollback().await?;
        tx.execute(
            "UPDATE worker_jobs SET next_attempt=clock_timestamp()+interval '1 minute',
          reason='budget' WHERE id=$1",
            &[&id],
        )
        .await?;
        tx.commit().await?;
        return Ok(None);
    }
    reservation.commit().await?;
    let claim = lease(&tx, id).await?;
    let token = issue(&tx, purpose, &claim).await?;
    let organization = target.and_then(|row| row.try_get("organization").ok());
    tx.commit().await?;
    Ok(Some(Mail {
        lease: claim,
        purpose,
        address,
        token,
        organization,
    }))
}
