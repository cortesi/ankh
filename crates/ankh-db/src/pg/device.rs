//! Device authorization and session operations.

use std::time::Duration;

use ankh_constants::{ADMIN_LIST_MAX_LIMIT, DEVICE_AUTH_GRANT_MAX_ATTEMPTS, DEVICE_SESSION_TTL};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use tokio_postgres::{GenericClient, Transaction};

use super::{ListQuery, parse_cursor};
use crate::{
    AnkhDb, AnkhDbPool, CreatedDeviceAuthGrant, CreatedDeviceSession, DeviceAuthGrant,
    DeviceAuthGrantId, DeviceAuthGrantRequest, DevicePlatform, DeviceSession, DeviceSessionId,
    DeviceSessionStatus, DeviceSessionSummary, Error, Result, SessionId, UserDetail, UserId,
    fill_random, hash_secret, make_cursor, operations,
    pg::user::{USER_DETAIL_COLUMNS, user_detail_from_row},
};

/// Number of random bytes used for auth codes and session tokens.
const TOKEN_BYTES: usize = 32;

/// Generate a base64url-encoded random string.
fn random_base64_url(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    fill_random(&mut buf)?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

/// Compute the PKCE S256 challenge for the supplied verifier.
fn pkce_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let digest = hasher.finalize();
    URL_SAFE_NO_PAD.encode(digest)
}

/// Maximum allowed verification attempts as stored in the database.
fn max_grant_attempts() -> i32 {
    i32::try_from(DEVICE_AUTH_GRANT_MAX_ATTEMPTS).unwrap_or(i32::MAX)
}

/// Build a device auth grant from a database row.
fn device_grant_from_row(row: &tokio_postgres::Row) -> DeviceAuthGrant {
    let platform: String = row.get(6);
    DeviceAuthGrant {
        id: DeviceAuthGrantId(row.get(0)),
        user_id: UserId(row.get(1)),
        code_challenge: row.get(2),
        state: row.get(3),
        redirect_port: row.get(4),
        device_name: row.get(5),
        platform: DevicePlatform::parse_db(platform.as_str()),
        attempts: row.get(7),
        created_at: row.get(8),
        expires_at: row.get(9),
        consumed_at: row.get(10),
    }
}

/// Build a device session from a database row.
fn device_session_from_row(row: &tokio_postgres::Row) -> DeviceSession {
    let platform: String = row.get(3);
    DeviceSession {
        id: DeviceSessionId(row.get(0)),
        user_id: UserId(row.get(1)),
        device_name: row.get(2),
        platform: DevicePlatform::parse_db(platform.as_str()),
        created_at: row.get(4),
        last_used_at: row.get(5),
        expires_at: row.get(6),
        revoked_at: row.get(7),
    }
}

/// Create a device auth grant for a user.
pub async fn create_device_auth_grant(
    db: &AnkhDb,
    request: DeviceAuthGrantRequest<'_>,
) -> Result<CreatedDeviceAuthGrant> {
    create_grant(&**db.client, request).await
}

/// Lock the user before checking the authorizing cookie. Neither a stale
/// cookie nor a session belonging to another account can issue a grant.
pub async fn authorize_device_in(
    tx: &Transaction<'_>,
    session_id: SessionId,
    request: DeviceAuthGrantRequest<'_>,
) -> Result<CreatedDeviceAuthGrant> {
    let (user, _) = lock_user(tx, request.user_id).await?;
    require_active(&user)?;
    tx.query_opt(
        "SELECT id FROM sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL
                  AND expires_at>clock_timestamp() FOR UPDATE",
        &[&session_id.0, &request.user_id.0],
    )
    .await?
    .ok_or(Error::InvalidCredentials)?;
    create_grant(tx, request).await
}

/// Issue a new one-time grant only to an existing account.
async fn create_grant<C: GenericClient>(
    client: &C,
    request: DeviceAuthGrantRequest<'_>,
) -> Result<CreatedDeviceAuthGrant> {
    let code = random_base64_url(TOKEN_BYTES)?;
    let code_hash = hash_secret(code.as_str());
    let ttl_seconds: i64 = request.ttl.as_secs().try_into().unwrap_or(i64::MAX);

    let row = client
        .query_opt(
            "INSERT INTO device_auth_grants
                (user_id, code_hash, code_challenge, state, redirect_port, device_name, platform, expires_at)
             SELECT $1, $2, $3, $4, $5, $6, $7,
                clock_timestamp() + ($8::BIGINT * INTERVAL '1 second')
             FROM users WHERE id=$1 AND suspended_at IS NULL FOR UPDATE
             RETURNING id",
            &[
                &request.user_id.0,
                &code_hash,
                &request.code_challenge,
                &request.state,
                &request.redirect_port,
                &request.device_name,
                &request.platform.as_str(),
                &ttl_seconds,
            ],
        )
        .await?;

    let row = row.ok_or_else(|| Error::UserMissing(request.user_id.to_string()))?;
    let id: uuid::Uuid = row.get(0);

    Ok(CreatedDeviceAuthGrant {
        id: DeviceAuthGrantId(id),
        code,
    })
}

/// Consume a device auth grant and validate the PKCE verifier.
pub async fn consume_device_auth_grant(
    db: &mut AnkhDb,
    code: &str,
    code_verifier: &str,
) -> Result<DeviceAuthGrant> {
    let code_hash = hash_secret(code);
    let tx = db.client.transaction().await?;

    let outcome = consume(&tx, &code_hash, code_verifier).await;
    tx.commit().await?;
    outcome
}

/// Recheck user eligibility before issuing. A failed verifier must still
/// consume an attempt. A failed insert rolls back the grant consumption.
pub async fn exchange_device_auth_grant(
    db: &mut AnkhDb,
    code: &str,
    verifier: &str,
    ttl: Duration,
    limit: Option<u32>,
) -> Result<(CreatedDeviceSession, UserDetail)> {
    let code_hash = hash_secret(code);
    let tx = db.client.transaction().await?;
    let row = tx
        .query_opt(
            "SELECT user_id FROM device_auth_grants WHERE code_hash=$1",
            &[&code_hash],
        )
        .await?
        .ok_or_else(|| Error::DeviceAuthGrantMissing(code_hash.clone()))?;
    let (user, _) = lock_user(&tx, UserId(row.get(0))).await?;
    let grant = match consume(&tx, &code_hash, verifier).await {
        Ok(grant) => grant,
        Err(error) => {
            tx.commit().await?;
            return Err(error);
        }
    };
    if grant.user_id != user.id {
        return Err(Error::InvalidCredentials);
    }
    require_active(&user)?;
    let session = insert_device(
        &tx,
        user.id,
        &grant.device_name,
        &grant.platform,
        ttl,
        limit,
        "grant",
    )
    .await?;
    tx.commit().await?;
    Ok((session, user))
}

/// Lock by ID before looking at grants or counting device sessions.
async fn lock_user(tx: &Transaction<'_>, id: UserId) -> Result<(UserDetail, bool)> {
    let row = tx
        .query_opt(
            &format!(
                "SELECT {USER_DETAIL_COLUMNS}, u.kind='operator_test' AS operator_test
         FROM users u JOIN namespaces n ON n.id=u.namespace_id WHERE u.id=$1 FOR UPDATE OF u"
            ),
            &[&id.0],
        )
        .await?
        .ok_or_else(|| Error::UserMissing(id.to_string()))?;
    Ok((user_detail_from_row(&row)?, row.get("operator_test")))
}

/// Only active accounts may authorize devices.
fn require_active(user: &UserDetail) -> Result<()> {
    if let Some(inactive) = user.state.inactive_state() {
        return Err(Error::AccountInactive(inactive));
    }
    Ok(())
}

/// Consume only on success or once the failed attempt limit is reached.
async fn consume(tx: &Transaction<'_>, code_hash: &str, verifier: &str) -> Result<DeviceAuthGrant> {
    let row = tx
        .query_opt(
            "SELECT id, user_id, code_challenge, state, redirect_port, device_name, platform,
                attempts, created_at, expires_at, consumed_at, expires_at<=clock_timestamp()
         FROM device_auth_grants WHERE code_hash=$1 FOR UPDATE",
            &[&code_hash],
        )
        .await?
        .ok_or_else(|| Error::DeviceAuthGrantMissing(code_hash.into()))?;
    let mut grant = device_grant_from_row(&row);
    if grant.consumed_at.is_some() {
        return Err(Error::DeviceAuthGrantConsumed(code_hash.into()));
    }
    if row.get(11) {
        return Err(Error::DeviceAuthGrantExpired(code_hash.into()));
    }
    if grant.attempts >= max_grant_attempts() {
        return Err(Error::DeviceAuthGrantAttemptsExceeded(code_hash.into()));
    }
    if grant.code_challenge != pkce_challenge(verifier) {
        tx.execute(
            "UPDATE device_auth_grants SET attempts=attempts+1,
            consumed_at=CASE WHEN attempts+1 >= $2 THEN clock_timestamp() END WHERE id=$1",
            &[&grant.id.0, &max_grant_attempts()],
        )
        .await?;
        return Err(Error::DeviceAuthGrantInvalidVerifier(code_hash.into()));
    }
    let row = tx
        .query_opt(
            "UPDATE device_auth_grants SET consumed_at=clock_timestamp()
        WHERE id=$1 AND expires_at>clock_timestamp() RETURNING consumed_at",
            &[&grant.id.0],
        )
        .await?
        .ok_or_else(|| Error::DeviceAuthGrantExpired(code_hash.into()))?;
    grant.consumed_at = Some(row.get(0));
    Ok(grant)
}

/// Sign in an installed password-based device client. Recheck the proof and
/// standing under the same lock that serializes password resets and issuance.
pub async fn legacy_device_login(
    pool: &AnkhDbPool,
    identifier: &str,
    password: &str,
    name: &str,
    platform: &DevicePlatform,
    limit: Option<u32>,
) -> Result<(CreatedDeviceSession, String)> {
    let proof = operations::verify(pool, identifier, password).await?;
    let mut db = pool.get().await?;
    let tx = db.client_mut().transaction().await?;
    let user = operations::lock_proof(&tx, proof).await?;
    require_active(&user)?;
    let created = insert_device(
        &tx,
        user.id,
        name,
        platform,
        DEVICE_SESSION_TTL,
        limit,
        "legacy_password",
    )
    .await?;
    tx.commit().await?;
    Ok((created, user.email))
}

/// Create a device session for the supplied user.
///
/// With `limit` set, the user must have fewer active device sessions than
/// `limit`. With `limit` unset, the count is not checked.
pub async fn create_device_session(
    db: &mut AnkhDb,
    user_id: UserId,
    device_name: &str,
    platform: &DevicePlatform,
    ttl: Duration,
    limit: Option<u32>,
    operator: bool,
) -> Result<CreatedDeviceSession> {
    let tx = db.client.transaction().await?;
    let (user, test) = lock_user(&tx, user_id).await?;
    if operator && !test {
        return Err(Error::PermissionDenied(
            "device issuance requires an operator test account".into(),
        ));
    }
    if operator || user.state.is_suspended() {
        require_active(&user)?;
    }
    let method = if operator { "operator" } else { "fixture" };
    let result = insert_device(&tx, user_id, device_name, platform, ttl, limit, method).await?;
    tx.commit().await?;
    Ok(result)
}

/// Check the configured count after locking the account.
async fn insert_device(
    tx: &Transaction<'_>,
    user_id: UserId,
    device_name: &str,
    platform: &DevicePlatform,
    ttl: Duration,
    limit: Option<u32>,
    method: &str,
) -> Result<CreatedDeviceSession> {
    let token = random_base64_url(TOKEN_BYTES)?;
    let token_hash = hash_secret(token.as_str());
    let ttl_seconds: i64 = ttl.as_secs().try_into().unwrap_or(i64::MAX);

    if let Some(limit) = limit {
        let active_count: i64 = tx
            .query_one(
                "SELECT COUNT(*)
                 FROM device_sessions
                 WHERE user_id = $1
                   AND revoked_at IS NULL
                   AND expires_at > clock_timestamp()",
                &[&user_id.0],
            )
            .await?
            .get(0);
        if active_count >= i64::from(limit) {
            return Err(Error::DeviceSessionLimitReached(user_id.to_string()));
        }
    }

    let row = tx
        .query_one(
            "INSERT INTO device_sessions
                (user_id, token_hash, device_name, platform, issuance_method,expires_at)
             VALUES ($1, $2, $3, $4,$6,
                clock_timestamp() + ($5::BIGINT * INTERVAL '1 second'))
             RETURNING id, user_id, device_name, platform, created_at, last_used_at, expires_at, revoked_at",
            &[
                &user_id.0,
                &token_hash,
                &device_name,
                &platform.as_str(),
                &ttl_seconds,&method,
            ],
        )
        .await?;

    let session = device_session_from_row(&row);
    Ok(CreatedDeviceSession { session, token })
}

/// Validate a device session token, extend its life, and return session
/// metadata.
///
/// A valid use sets `last_used_at` to now and `expires_at` to now plus
/// [`DEVICE_SESSION_TTL`], in one update. A session of a suspended user is
/// refused as revoked.
pub async fn validate_device_session(db: &AnkhDb, token: &str) -> Result<DeviceSession> {
    let token_hash = hash_secret(token);
    let seconds = i64::try_from(DEVICE_SESSION_TTL.as_secs()).unwrap_or(i64::MAX);
    let row=db.client.query_opt(
        "UPDATE device_sessions d SET last_used_at=clock_timestamp(),
             expires_at=clock_timestamp()+$2::bigint*interval '1 second'
         FROM users u WHERE d.token_hash=$1 AND d.user_id=u.id AND u.suspended_at IS NULL
           AND d.revoked_at IS NULL AND d.expires_at>clock_timestamp()
         RETURNING d.id,d.user_id,d.device_name,d.platform,d.created_at,d.last_used_at,d.expires_at,d.revoked_at",
        &[&token_hash,&seconds]).await?;
    if let Some(row) = row {
        return Ok(device_session_from_row(&row));
    }
    let row=db.client.query_opt(
        "SELECT revoked_at IS NULL AND expires_at<=clock_timestamp() FROM device_sessions WHERE token_hash=$1",
        &[&token_hash]).await?;
    Err(match row {
        None => Error::DeviceSessionMissing(token_hash),
        Some(row) if row.get(0) => Error::DeviceSessionExpired(token_hash),
        Some(_) => Error::DeviceSessionRevoked(token_hash),
    })
}

/// List active device sessions for a given user.
pub async fn list_device_sessions_for_user(
    db: &AnkhDb,
    user_id: UserId,
) -> Result<Vec<DeviceSession>> {
    let rows = db
        .client
        .query(
            "SELECT id, user_id, device_name, platform, created_at, last_used_at, expires_at, revoked_at
             FROM device_sessions
             WHERE user_id = $1
               AND revoked_at IS NULL
               AND expires_at > clock_timestamp()
             ORDER BY created_at DESC, id DESC",
            &[&user_id.0],
        )
        .await?;

    Ok(rows.iter().map(device_session_from_row).collect())
}

/// Get a device session by ID.
pub async fn get_device_session(db: &AnkhDb, id: DeviceSessionId) -> Result<DeviceSession> {
    let row = db
        .client
        .query_opt(
            "SELECT id, user_id, device_name, platform, created_at, last_used_at, expires_at, revoked_at
             FROM device_sessions
             WHERE id = $1",
            &[&id.0],
        )
        .await?;

    row.as_ref()
        .map(device_session_from_row)
        .ok_or_else(|| Error::DeviceSessionMissing(id.to_string()))
}

/// Revoke a device session belonging to the supplied user.
pub async fn revoke_device_session(
    db: &AnkhDb,
    id: DeviceSessionId,
    user_id: UserId,
) -> Result<()> {
    revoke_device_session_in(db.client(), id, user_id).await
}

/// Revoke a device in the same transaction as product cleanup.
pub async fn revoke_device_session_in<C: GenericClient>(
    client: &C,
    id: DeviceSessionId,
    user_id: UserId,
) -> Result<()> {
    let updated = client
        .execute(
            "UPDATE device_sessions
             SET revoked_at = clock_timestamp()
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
            &[&id.0, &user_id.0],
        )
        .await?;

    if updated == 0 {
        return Err(Error::DeviceSessionMissing(id.to_string()));
    }

    Ok(())
}

/// Revoke all device sessions for the supplied user.
pub async fn revoke_all_device_sessions(db: &mut AnkhDb, user_id: UserId) -> Result<u64> {
    let tx = db.client.transaction().await?;
    tx.execute(
        "UPDATE users SET credential_revision=credential_revision+1 WHERE id=$1",
        &[&user_id.0],
    )
    .await?;
    tx.execute(
        "UPDATE device_auth_grants SET consumed_at=clock_timestamp()
                WHERE user_id=$1 AND consumed_at IS NULL",
        &[&user_id.0],
    )
    .await?;
    let updated = tx
        .execute(
            "UPDATE device_sessions SET revoked_at=clock_timestamp()
                WHERE user_id=$1 AND revoked_at IS NULL",
            &[&user_id.0],
        )
        .await?;
    tx.commit().await?;
    Ok(updated)
}

/// List device sessions with cursor-based pagination.
pub async fn list_device_sessions(
    db: &AnkhDb,
    limit: i64,
    cursor: Option<&str>,
    user_id: Option<UserId>,
    status: Option<DeviceSessionStatus>,
) -> Result<(Vec<DeviceSessionSummary>, Option<String>)> {
    let limit = limit.clamp(1, ADMIN_LIST_MAX_LIMIT);
    let parsed = parse_cursor(cursor)?;

    // Fetch one extra row to learn whether a further page exists without
    // emitting a cursor that points at an empty page.
    let fetch_limit = limit + 1;

    let mut query = ListQuery::new(
        "SELECT s.id, u.id, u.email, s.device_name, s.platform,
                s.created_at, s.last_used_at, s.expires_at, s.revoked_at
         FROM device_sessions s JOIN users u ON s.user_id = u.id",
    );
    if let Some(c) = &parsed {
        query.and_cursor("s.created_at", "s.id", c);
    }
    if let Some(uid) = &user_id {
        query.and_param("u.id = {}", &uid.0);
    }
    match status {
        Some(DeviceSessionStatus::Active) => {
            query.and_raw("s.revoked_at IS NULL AND s.expires_at > clock_timestamp()");
        }
        Some(DeviceSessionStatus::Revoked) => query.and_raw("s.revoked_at IS NOT NULL"),
        Some(DeviceSessionStatus::Expired) => {
            query.and_raw("s.revoked_at IS NULL AND s.expires_at <= clock_timestamp()");
        }
        None => {}
    }

    let rows = query
        .query(db, "s.created_at DESC, s.id DESC", &fetch_limit)
        .await?;

    let has_more = rows.len() as i64 > limit;
    let sessions: Vec<DeviceSessionSummary> = rows
        .iter()
        .take(limit as usize)
        .map(|row| {
            let platform: String = row.get(4);
            Ok(DeviceSessionSummary {
                id: DeviceSessionId(row.get(0)),
                user_id: UserId(row.get(1)),
                user_email: row.get(2),
                device_name: row.get(3),
                platform: DevicePlatform::parse_db(platform.as_str()),
                created_at: row.get(5),
                last_used_at: row.get(6),
                expires_at: row.get(7),
                revoked_at: row.get(8),
            })
        })
        .collect::<Result<_>>()?;

    let next_cursor = has_more
        .then(|| sessions.last().map(|s| make_cursor(&s.created_at, &s.id.0)))
        .flatten();

    Ok((sessions, next_cursor))
}

/// Revoke a device session by ID.
pub async fn revoke_device_session_by_id(db: &AnkhDb, id: DeviceSessionId) -> Result<()> {
    let updated = db
        .client
        .execute(
            "UPDATE device_sessions SET revoked_at = clock_timestamp()
             WHERE id = $1 AND revoked_at IS NULL",
            &[&id.0],
        )
        .await?;

    if updated == 0 {
        return Err(Error::DeviceSessionMissing(id.to_string()));
    }

    Ok(())
}
