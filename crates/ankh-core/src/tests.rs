//! Account tests use the real schema, password verifier and one-slot test pool.

use std::sync::Arc;

use ankh_db::{
    AccountStateKind, DevicePlatform, Session, TokenKind, UserRef,
    create_pg_pool_with_max_size_and_config, hash_secret, operations,
    test_support::{FreshDb, default_postgres_port, with_fresh_db},
};
use ankh_testdata::{
    ALICE, ALICE_SESSION_TOKEN, BOB, PENDING_ORG_INVITE, SESSION_TTL, seed_identities,
};
use ankh_types::{SignupAnswer, SignupQuestion, SignupRequest};
use async_trait::async_trait;
use tokio::sync::Barrier;
use tokio_postgres::Transaction;
use uuid::Uuid;

use super::{
    Accounts, DefaultAdapter, Error, Operator, ProductAdapter, ProductChange, Registration,
};

/// A valid new password distinct from migrated passwords.
const PASSWORD: &str = "orbit pebble violet";

/// Use the seeded operator for administrative writes.
async fn operator(db: &FreshDb) -> Operator {
    let id = db
        .get()
        .await
        .unwrap()
        .list_sysadmins(1, None)
        .await
        .unwrap()
        .0[0]
        .id;
    Operator {
        id,
        request_id: Uuid::new_v4(),
    }
}

/// Use real operators and credentials but no product resources.
fn service(db: &FreshDb) -> Accounts {
    Accounts::new(db.pool().clone(), Arc::new(DefaultAdapter), None)
}

/// A second connection pool allows races without changing the one-slot fixture.
fn peer(db: &FreshDb) -> Accounts {
    let pool = create_pg_pool_with_max_size_and_config(
        format!(
            "host=localhost port={} dbname={}",
            default_postgres_port(),
            db.database_name()
        ),
        1,
        db.pool().config().clone(),
    )
    .unwrap();
    Accounts::new(pool, Arc::new(DefaultAdapter), None)
}

/// Get a freshly authenticated cookie using a username.
async fn login(db: &FreshDb) -> Session {
    let success = service(db)
        .authenticate(ALICE.username, ALICE.password)
        .await
        .unwrap();
    db.get()
        .await
        .unwrap()
        .get_session(&success.token)
        .await
        .unwrap()
}

/// Construct a fresh registration.
fn signup(username: &str, email: &str) -> Registration {
    Registration {
        request: SignupRequest {
            username: username.into(),
            email: email.into(),
            password: PASSWORD.into(),
            invite_token: None,
            org_invite_token: None,
            question_key: None,
            answer: None,
        },
        invitation: None,
    }
}

/// The final mandatory product write can fail after revocations have been
/// persisted.
struct RejectDeletion;

#[async_trait]
impl ProductAdapter for RejectDeletion {
    async fn apply(&self, tx: &Transaction<'_>, change: ProductChange<'_>) -> Result<(), String> {
        match change {
            ProductChange::DevicesRevoked {
                namespaces,
                session_ids,
                ..
            } => {
                assert_eq!(session_ids.len(), 1);
                assert_eq!(namespaces.len(), 2);
            }
            ProductChange::DeleteNamespace {
                user_id: Some(id), ..
            } => {
                let row = tx
                    .query_one("SELECT count(*) FROM sessions WHERE user_id=$1", &[&id.0])
                    .await
                    .unwrap();
                assert_eq!(row.get::<_, i64>(0), 0);
                return Err("forced rollback".into());
            }
            _ => {}
        }
        Ok(())
    }
}

#[tokio::test]
async fn deletion_rechecks_owner_and_rolls_back_adapter_failure() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let accounts = service(&fresh);
        let actor = operator(&fresh).await;
        let alice = login(&fresh).await;
        fresh
            .get()
            .await?
            .create_org("second-group", None, alice.user_id)
            .await?;
        assert_eq!(
            accounts.preview_closure(&alice).await.unwrap().owned.len(),
            2
        );
        assert!(matches!(accounts.close(&alice).await, Err(Error::Owner)));
        let bob = accounts
            .authenticate(BOB.email, BOB.password)
            .await
            .unwrap();
        let id = bob.user.id;
        let device = fresh
            .get()
            .await?
            .create_device_session(id, "laptop", &DevicePlatform::Macos, SESSION_TTL)
            .await?;
        let preview = accounts.preview_deletion(actor, id).await.unwrap();
        assert_eq!(preview.memberships.len(), 1);
        assert_eq!(preview.device_sessions, vec![device.session.id]);
        let failing = Accounts::new(fresh.pool().clone(), Arc::new(RejectDeletion), None);
        assert!(matches!(
            failing.delete(actor, id).await,
            Err(Error::Product)
        ));
        let session = fresh.get().await?.get_session(&bob.token).await?;
        assert!(
            fresh
                .get()
                .await?
                .get_device_session(device.session.id)
                .await?
                .revoked_at
                .is_none()
        );
        let removed = accounts.close(&session).await.unwrap();
        assert_eq!(removed.revocation.namespaces.len(), 2);
        assert_eq!(removed.revocation.session_ids, vec![device.session.id]);
        assert!(fresh.get().await?.get_user_by_id(id).await.is_err());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn release_guard_and_verification_race() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let accounts = service(&fresh);
        let other = peer(&fresh);
        let actor = operator(&fresh).await;
        let (user, first, second) = {
            let db = fresh.get().await?;
            db.set_user_waitlisted(BOB.email, true).await?;
            (
                db.get_user_by_email(BOB.email).await?,
                db.create_token(BOB.email, TokenKind::EmailVerification, SESSION_TTL)
                    .await?,
                db.create_token(BOB.email, TokenKind::EmailVerification, SESSION_TTL)
                    .await?,
            )
        };
        let barrier = Barrier::new(2);
        let (left, right) = tokio::join!(
            async {
                barrier.wait().await;
                accounts.verify_email(&first).await
            },
            async {
                barrier.wait().await;
                other.verify_email(&second).await
            }
        );
        assert!(matches!(
            (left, right),
            (Ok(_), Err(Error::Token)) | (Err(Error::Token), Ok(_))
        ));
        let target = UserRef::Id(user.id);
        assert!(matches!(
            accounts
                .release(actor, target, Some(AccountStateKind::Active))
                .await,
            Err(Error::Stale)
        ));
        let changed = accounts
            .release(actor, target, Some(AccountStateKind::VerifiedWaitlisted))
            .await
            .unwrap();
        assert!(changed.notice_id.is_some());
        assert!(
            accounts
                .release(actor, target, None)
                .await
                .unwrap()
                .notice_id
                .is_none()
        );
        let count = fresh
            .get()
            .await?
            .client()
            .query_one("SELECT count(*) FROM worker_jobs WHERE kind='release'", &[])
            .await?;
        assert_eq!(count.get::<_, i64>(0), 1);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn signup_answer_hold_invitation_and_settings() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let question = SignupQuestion {
            key: "listen".into(),
            prompt: "Listen?".into(),
            help: None,
            limit: 2,
            required: true,
        };
        let accounts = Accounts::new(
            fresh.pool().clone(),
            Arc::new(DefaultAdapter),
            Some(question.clone()),
        );
        fresh.get().await?.set_waitlist_enabled(true).await?;
        assert_eq!(
            accounts.waitlist_status().await.unwrap().question,
            Some(question.clone())
        );
        let mut request = signup("carol", "carol@example.com");
        assert!(matches!(
            accounts
                .register(signup("carol", "carol@example.com"))
                .await,
            Err(Error::Stale)
        ));
        request.request.question_key = Some("listen".into());
        request.request.answer = Some("  🌙🌕  ".into());
        let result = accounts.register(request).await.unwrap();
        assert!(result.user.state.is_waitlisted());
        let session = fresh.get().await?.get_session(&result.token).await?;
        assert_eq!(
            accounts.signup_answer(&session).await.unwrap().answer,
            "🌙🌕"
        );
        let clear = SignupAnswer {
            question_key: "listen".into(),
            answer: "  ".into(),
        };
        assert!(matches!(
            accounts.save_signup_answer(&session, &clear).await,
            Err(Error::Invalid(_))
        ));
        let optional = Accounts::new(
            fresh.pool().clone(),
            Arc::new(DefaultAdapter),
            Some(SignupQuestion {
                required: false,
                ..question
            }),
        );
        optional.save_signup_answer(&session, &clear).await.unwrap();
        assert!(
            optional
                .signup_answer(&session)
                .await
                .unwrap()
                .answer
                .is_empty()
        );
        let mut invited = signup("invitee", PENDING_ORG_INVITE.email);
        invited.request.org_invite_token = Some(PENDING_ORG_INVITE.token.into());
        assert!(
            !accounts
                .register(invited)
                .await
                .unwrap()
                .user
                .state
                .is_waitlisted()
        );
        fresh
            .get()
            .await?
            .client()
            .execute("DELETE FROM ankh_settings", &[])
            .await?;
        assert!(
            accounts
                .register(signup("nobody", "nobody@example.com"))
                .await
                .is_err()
        );
        assert!(fresh.get().await?.get_user_by_name("nobody").await.is_err());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn operator_conversion_and_stale_login_proofs() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let accounts = service(&fresh);
        let actor = operator(&fresh).await;
        let user = accounts
            .create_test(actor, "tester", "tester@example.com")
            .await
            .unwrap();
        let device = fresh
            .get()
            .await?
            .create_operator_device_session(
                user.id,
                "laptop",
                &DevicePlatform::Macos,
                SESSION_TTL,
                None,
            )
            .await?;
        assert!(accounts.authenticate(&user.email, PASSWORD).await.is_err());
        accounts.request_password_reset(&user.email).await.unwrap();
        let link = fresh
            .get()
            .await?
            .create_token(&user.email, TokenKind::PasswordReset, SESSION_TTL)
            .await?;
        assert!(accounts.validate_reset_token(&link).await.unwrap());
        let revoked = accounts.reset_password(&link, PASSWORD).await.unwrap();
        assert_eq!(revoked.session_ids, vec![device.session.id]);
        assert!(!accounts.validate_reset_token(&link).await.unwrap());
        assert!(
            fresh
                .get()
                .await?
                .create_operator_device_session(
                    user.id,
                    "another",
                    &DevicePlatform::Macos,
                    SESSION_TTL,
                    None
                )
                .await
                .is_err()
        );
        let peer = peer(&fresh);
        let proof = operations::verify(&peer.pool, &user.email, PASSWORD).await?;
        accounts.suspend(actor, UserRef::Id(user.id)).await.unwrap();
        accounts
            .reinstate(actor, UserRef::Id(user.id))
            .await
            .unwrap();
        assert_stale(&peer, proof).await?;
        let proof = operations::verify(&peer.pool, &user.email, PASSWORD).await?;
        accounts.delete(actor, user.id).await.unwrap();
        let replacement = accounts
            .register(signup("tester", &user.email))
            .await
            .unwrap();
        assert_ne!(user.id, replacement.user.id);
        assert_stale(&peer, proof).await?;
        Ok(())
    })
    .await
}

/// Stop sign-in between proof preparation and the user lock, then resume on a
/// second connection.
async fn assert_stale(peer: &Accounts, proof: operations::PasswordProof) -> ankh_db::Result<()> {
    let mut db = peer.pool.get().await?;
    let tx = db.client_mut().transaction().await?;
    assert!(matches!(
        operations::lock_proof(&tx, proof).await,
        Err(ankh_db::Error::InvalidCredentials)
    ));
    tx.rollback().await?;
    Ok(())
}

#[tokio::test]
async fn recent_proof_rotation_revocation_and_address_reuse() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let accounts = service(&fresh);
        let imported = fresh.get().await?.get_session(ALICE_SESSION_TOKEN).await?;
        assert!(matches!(
            accounts.revoke_all(&imported).await,
            Err(Error::ReauthRequired)
        ));
        let cookie = accounts
            .reauthenticate(&imported, ALICE.password)
            .await
            .unwrap();
        assert!(
            fresh
                .get()
                .await?
                .get_session(ALICE_SESSION_TOKEN)
                .await
                .is_err()
        );
        let session = fresh.get().await?.get_session(&cookie).await?;
        let proof = operations::verify(fresh.pool(), ALICE.email, ALICE.password).await?;
        let (new_cookie, _) = accounts.change_password(&session, PASSWORD).await.unwrap();
        assert_stale(&peer(&fresh), proof).await?;
        let session = fresh.get().await?.get_session(&new_cookie).await?;
        let address = "new-alice@example.com";
        let job = accounts
            .request_email_change(&session, address)
            .await
            .unwrap();
        let old_reset = fresh
            .get()
            .await?
            .create_token(ALICE.email, TokenKind::PasswordReset, SESSION_TTL)
            .await?;
        let token = Uuid::new_v4().to_string();
        fresh
            .get()
            .await?
            .client()
            .execute(
                "INSERT INTO tokens(token_hash,user_id,kind,address_revision,
                 credential_revision,expires_at,destination)
             SELECT $1,target,'email_change',address_revision,credential_revision,
                     expires_at,destination FROM worker_jobs WHERE id=$2",
                &[&hash_secret(&token), &job],
            )
            .await?;
        accounts.confirm_email_change(&token).await.unwrap();
        assert!(matches!(
            accounts.confirm_email_change(&token).await,
            Err(Error::Token)
        ));
        assert!(fresh.get().await?.get_session(&new_cookie).await.is_err());
        assert_eq!(
            fresh.get().await?.get_user_by_email(address).await?.id,
            session.user_id
        );
        let replacement = accounts
            .register(signup("another", ALICE.email))
            .await
            .unwrap();
        assert_ne!(replacement.user.id, session.user_id);
        assert!(matches!(
            accounts.reset_password(&old_reset, PASSWORD).await,
            Err(Error::Token)
        ));
        let current = fresh.get().await?.get_session(&replacement.token).await?;
        fresh
            .get()
            .await?
            .client()
            .execute(
                "UPDATE sessions SET authenticated_at=clock_timestamp()-interval '5 minutes'
             WHERE id=$1",
                &[&current.id.0],
            )
            .await?;
        assert!(matches!(
            accounts.revoke_all(&current).await,
            Err(Error::ReauthRequired)
        ));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn resend_cooldown_tracks_the_request_and_worker_outcome() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let accounts = service(&fresh);
        let other = peer(&fresh);
        let signup = accounts
            .register(signup("carol", "carol@example.com"))
            .await
            .unwrap();
        let session = fresh.get().await?.get_session(&signup.token).await?;
        let status = accounts.verification_status(&session).await.unwrap();
        assert_eq!(status.state, "queued");
        assert!(status.resend_after_seconds > 0);
        assert!(matches!(
            accounts.resend_verification(&session).await,
            Err(Error::Cooldown)
        ));
        fresh
            .get()
            .await?
            .client()
            .execute(
                "UPDATE worker_jobs SET state='uncertain',
              created_at=clock_timestamp()-interval '1 day' WHERE target=$1",
                &[&session.user_id.0],
            )
            .await?;
        let status = accounts.verification_status(&session).await.unwrap();
        assert_eq!(status.state, "uncertain");
        assert_eq!(status.resend_after_seconds, 0);
        let (left, right) = tokio::join!(
            accounts.resend_verification(&session),
            other.resend_verification(&session)
        );
        assert!(matches!(
            (left, right),
            (Ok(Some(_)), Err(Error::Cooldown)) | (Err(Error::Cooldown), Ok(Some(_)))
        ));
        Ok(())
    })
    .await
}

/// A failed audit must roll back all writes, including the new credential,
/// pending grant, and delivery job.
#[tokio::test]
async fn recovery_invalidates_grants_and_proofs_only_on_commit() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let accounts = service(&fresh);
        let session = login(&fresh).await;
        let proof = operations::verify(fresh.pool(), ALICE.email, ALICE.password).await?;
        let link = {
            let db = fresh.get().await?;
            db.create_device_auth_grant(ankh_db::DeviceAuthGrantRequest {
                user_id: session.user_id,
                code_challenge: "challenge",
                state: "state",
                redirect_port: 52700,
                device_name: "test",
                platform: DevicePlatform::Macos,
                ttl: SESSION_TTL,
            })
            .await?;
            db.client()
                .batch_execute(
                    "ALTER TABLE account_audit ADD CONSTRAINT reject_reset
                    CHECK (action <> 'user.reset_password') NOT VALID",
                )
                .await?;
            db.create_token(ALICE.email, TokenKind::PasswordReset, SESSION_TTL)
                .await?
        };
        assert!(matches!(
            accounts.reset_password(&link, PASSWORD).await,
            Err(Error::Database(_))
        ));
        {
            let db = fresh.get().await?;
            db.verify_credentials(ALICE.email, ALICE.password).await?;
            db.peek_token(&link, TokenKind::PasswordReset).await?;
            let row = db
                .client()
                .query_one(
                    "SELECT consumed_at IS NULL,
                  NOT EXISTS(SELECT FROM worker_jobs WHERE kind='password_changed')
                   FROM device_auth_grants WHERE user_id=$1",
                    &[&session.user_id.0],
                )
                .await?;
            assert!(row.get::<_, bool>(0) && row.get::<_, bool>(1));
            db.client()
                .batch_execute("ALTER TABLE account_audit DROP CONSTRAINT reject_reset")
                .await?;
        }
        accounts.reset_password(&link, PASSWORD).await.unwrap();
        assert_stale(&peer(&fresh), proof).await?;
        let db = fresh.get().await?;
        db.verify_credentials(ALICE.email, PASSWORD).await?;
        let row = db
            .client()
            .query_one(
                "SELECT consumed_at IS NOT NULL,
                EXISTS(SELECT FROM worker_jobs WHERE kind='password_changed')
               FROM device_auth_grants WHERE user_id=$1",
                &[&session.user_id.0],
            )
            .await?;
        assert!(row.get::<_, bool>(0) && row.get::<_, bool>(1));
        Ok(())
    })
    .await
}

/// Concurrent registration cannot claim a second name with the same invitation.
#[tokio::test]
async fn invitation_is_single_use_and_respects_product_admission() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let accounts = service(&fresh);
        let other = peer(&fresh);
        let actor = operator(&fresh).await;
        let email = "single@example.com";
        fresh.get().await?.set_waitlist_enabled(true).await?;
        assert!(matches!(
            accounts.invite(actor, email, false).await.unwrap(),
            super::Invitation::Queued(_)
        ));
        let token = Uuid::new_v4().to_string();
        fresh
            .get()
            .await?
            .client()
            .execute(
                "UPDATE invites SET token_hash=$1 WHERE email=$2",
                &[&hash_secret(&token), &email],
            )
            .await?;
        let mut left = signup("single-a", email);
        left.request.invite_token = Some(token.clone());
        let mut right = signup("single-b", email);
        right.request.invite_token = Some(token);
        let result = tokio::join!(accounts.register(left), other.register(right));
        let user = match result {
            (Ok(success), Err(Error::Invite)) | (Err(Error::Invite), Ok(success)) => success.user,
            _ => panic!("one registration must consume the invitation"),
        };
        assert_eq!(user.state.kind(), AccountStateKind::Unverified);
        assert!(matches!(
            accounts.invite(actor, email, false).await,
            Err(Error::SeparateAdmission)
        ));
        let count = fresh
            .get()
            .await?
            .client()
            .query_one(
                "SELECT count(*) FROM namespaces WHERE name IN ('single-a','single-b')",
                &[],
            )
            .await?;
        assert_eq!(count.get::<_, i64>(0), 1);
        Ok(())
    })
    .await
}
