//! DB tests for the account states, the schema upgrade, and session lifetimes.

#[cfg(test)]
mod tests {
    //! These run against the workspace Postgres (`cargo xtask db start`).

    use std::{future::Future, time::Duration};

    use ankh_constants::DEVICE_SESSION_TTL;
    use ankh_db::{
        AccountError, AccountEvent, AccountState, AccountTransitionError, AnkhDb, AnkhDbPool,
        DevicePlatform, Error, LOCKED_PASSWORD_HASH, Result as DbResult, Standing, UserId, UserRef,
        test_support::with_fresh_db,
    };
    use chrono::{DateTime, TimeZone, Utc};
    use tokio::runtime::Builder as TokioRuntimeBuilder;

    /// Password used for fixture users.
    const PASSWORD: &str = "correct-horse-battery";
    /// A TTL for fixtures that must not expire mid-test.
    const LONG_TTL: Duration = Duration::from_secs(3_600);

    /// Drive an async test body on a current-thread runtime.
    fn block_on<F: Future>(future: F) -> F::Output {
        TokioRuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread runtime")
            .block_on(future)
    }

    /// Seed hook that inserts nothing.
    async fn no_seed(_pool: AnkhDbPool) -> DbResult<()> {
        Ok(())
    }

    /// Return a fixed test time.
    fn at(n: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000 + n, 0)
            .single()
            .expect("valid test time")
    }

    /// Add a user and return its ID.
    async fn add_user(db: &mut AnkhDb, username: &str, email: &str) -> DbResult<UserId> {
        db.add_user(username, email, PASSWORD).await?;
        Ok(db.get_user_by_email(email).await?.id)
    }

    /// Return the stored account state of a user.
    async fn state(db: &AnkhDb, email: &str) -> DbResult<AccountState> {
        db.account_state(UserRef::Email(email)).await
    }

    /// Proves the old account methods drive the state machine, and the
    /// stored state folds back to what they wrote.
    #[test]
    fn waitlist_and_verification_drive_the_state() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let email = "alice@example.com";
            add_user(&mut db, "alice", email).await?;
            assert_eq!(
                state(&db, email).await?,
                AccountState::Standing(Standing::Unverified)
            );

            db.set_user_waitlisted(email, true).await?;
            assert_eq!(
                state(&db, email).await?,
                AccountState::Standing(Standing::UnverifiedWaitlisted)
            );
            assert!(db.is_user_waitlisted(email).await?);

            db.mark_email_verified(email).await?;
            let verified_at = db
                .get_user_by_email(email)
                .await?
                .verified_at
                .expect("verified");
            assert_eq!(
                state(&db, email).await?,
                AccountState::Standing(Standing::VerifiedWaitlisted { verified_at })
            );

            // A second verification keeps the first time.
            db.mark_email_verified(email).await?;
            db.set_user_waitlisted(email, false).await?;
            let user = db.get_user_by_email(email).await?;
            assert_eq!(
                user.state,
                AccountState::Standing(Standing::Active { verified_at })
            );
            assert_eq!(user.verified_at, Some(verified_at));
            assert!(db.is_email_verified(email).await?);
            assert!(!db.is_user_waitlisted(email).await?);

            // An active user goes back on the waitlist.
            db.set_user_waitlisted(email, true).await?;
            assert!(db.is_user_waitlisted(email).await?);

            let (users, _) = db.list_users(10, None, None).await?;
            assert_eq!(
                users[0].state,
                AccountState::Standing(Standing::VerifiedWaitlisted { verified_at })
            );
            assert!(matches!(
                db.set_user_waitlisted("ghost@example.com", true).await,
                Err(Error::UserMissing(_))
            ));
            Ok(())
        }))
    }

    /// Proves a suspension revokes every session in one step, refuses a
    /// second suspension, and a reinstatement restores the prior standing
    /// but no session.
    #[test]
    fn suspend_revokes_sessions_and_reinstate_restores_state() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let email = "alice@example.com";
            let alice = add_user(&mut db, "alice", email).await?;
            add_user(&mut db, "bob", "bob@example.com").await?;
            db.mark_email_verified(email).await?;
            let active = state(&db, email).await?;

            let web = db.signin(email, PASSWORD, LONG_TTL).await?;
            let bob_web = db.signin("bob@example.com", PASSWORD, LONG_TTL).await?;
            let first = db
                .create_device_session(alice, "Laptop", &DevicePlatform::Macos, LONG_TTL)
                .await?;
            let second = db
                .create_device_session(alice, "Desktop", &DevicePlatform::Linux, LONG_TTL)
                .await?;

            let suspension = db
                .suspend_user(UserRef::Id(alice), at(5))
                .await
                .expect("suspend");
            assert_eq!(suspension.email, email);
            assert_eq!(suspension.web_sessions_revoked, 1);
            let mut revoked = suspension.device_session_ids.clone();
            revoked.sort_by_key(|id| id.0);
            let mut expected = vec![first.session.id, second.session.id];
            expected.sort_by_key(|id| id.0);
            assert_eq!(revoked, expected);
            assert_eq!(
                state(&db, email).await?,
                AccountState::Suspended {
                    suspended_at: at(5),
                    prior: active.standing(),
                }
            );

            assert!(matches!(
                db.get_session(&web).await,
                Err(Error::SessionMissing(_))
            ));
            assert_eq!(db.get_session(&bob_web).await?.email, "bob@example.com");
            assert!(matches!(
                db.validate_device_session(&first.token).await,
                Err(Error::DeviceSessionRevoked(_))
            ));

            // Refusals leave the state unchanged.
            assert!(matches!(
                db.suspend_user(UserRef::Email(email), at(6)).await,
                Err(AccountError::Refused(
                    AccountTransitionError::AlreadySuspended
                ))
            ));
            assert!(matches!(
                db.set_user_waitlisted(email, true).await,
                Err(Error::PermissionDenied(_))
            ));
            assert!(state(&db, email).await?.is_suspended());

            let change = db
                .apply_account_event(UserRef::Id(alice), AccountEvent::Reinstate)
                .await
                .expect("reinstate");
            assert_eq!(change.after, active);
            assert_eq!(state(&db, email).await?, active);
            assert!(matches!(
                db.validate_device_session(&second.token).await,
                Err(Error::DeviceSessionRevoked(_))
            ));
            assert!(matches!(
                db.apply_account_event(UserRef::Email(email), AccountEvent::Reinstate)
                    .await,
                Err(AccountError::Refused(AccountTransitionError::NotSuspended))
            ));
            Ok(())
        }))
    }

    /// Proves a device session of a suspended user is refused even when the
    /// session row itself is not revoked.
    #[test]
    fn device_session_of_suspended_user_is_refused() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let email = "alice@example.com";
            let alice = add_user(&mut db, "alice", email).await?;
            let created = db
                .create_device_session(alice, "Laptop", &DevicePlatform::Macos, LONG_TTL)
                .await?;
            db.client()
                .execute(
                    "UPDATE users SET suspended_at=now() WHERE id=$1",
                    &[&alice.0],
                )
                .await?;
            assert!(matches!(
                db.create_device_session(alice, "Second", &DevicePlatform::Macos, LONG_TTL)
                    .await,
                Err(Error::AccountInactive(_))
            ));
            assert!(matches!(
                db.validate_device_session(&created.token).await,
                Err(Error::DeviceSessionRevoked(_))
            ));
            Ok(())
        }))
    }

    /// Proves each valid use extends a device session to the full TTL.
    #[test]
    fn device_session_use_extends_expiry() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let created = db
                .create_device_session(
                    alice,
                    "Laptop",
                    &DevicePlatform::Macos,
                    Duration::from_secs(60),
                )
                .await?;
            let before = Utc::now();
            let session = db.validate_device_session(&created.token).await?;
            let ttl = chrono::Duration::from_std(DEVICE_SESSION_TTL).expect("ttl fits");
            assert!(session.expires_at >= before + ttl - chrono::Duration::minutes(1));
            assert!(session.expires_at > created.session.expires_at);
            assert_eq!(
                db.get_device_session(created.session.id).await?.expires_at,
                session.expires_at
            );
            Ok(())
        }))
    }

    /// Proves a web session revoked by ID no longer authenticates.
    #[test]
    fn revoked_web_session_is_refused() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let token = db.signin("alice@example.com", PASSWORD, LONG_TTL).await?;
            let (sessions, _) = db.list_sessions(10, None, Some(alice), None).await?;
            db.revoke_session_by_id(sessions[0].id).await?;
            assert!(matches!(
                db.get_session(&token).await,
                Err(Error::SessionMissing(_))
            ));
            assert!(matches!(
                db.touch_session_if_stale(&token, Duration::from_secs(60))
                    .await,
                Err(Error::SessionMissing(_))
            ));
            Ok(())
        }))
    }

    /// Proves the schema upgrades a version 1 `users` table: each old
    /// combination folds into its state, the old columns go, and the
    /// constraint refuses an inconsistent row.
    #[test]
    fn schema_upgrades_version_one_users() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            db.client()
                .batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
                .await?;
            db.client().batch_execute(ankh_db::schema_sql()).await?;
            db.client()
                .batch_execute(
                    "DROP TABLE users CASCADE;
                     CREATE TABLE users (
                         id UUID UNIQUE NOT NULL DEFAULT gen_random_uuid(),
                         email TEXT PRIMARY KEY,
                         namespace_id UUID NOT NULL UNIQUE REFERENCES namespaces(id),
                         password_hash TEXT NOT NULL,
                         waitlist_status TEXT NOT NULL DEFAULT 'active'
                             CHECK (waitlist_status IN ('active', 'waitlisted')),
                         email_verified_at TIMESTAMPTZ,
                         created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                     );
                     INSERT INTO namespaces (name, kind)
                         VALUES ('uuu', 'user'), ('uwu', 'user'), ('vwv', 'user'), ('aaa', 'user');
                     INSERT INTO users (email, namespace_id, password_hash, waitlist_status,
                                        email_verified_at)
                     SELECT n.name || '@example.com', n.id, '!',
                            CASE WHEN n.name IN ('uwu', 'vwv') THEN 'waitlisted' ELSE 'active' END,
                            CASE WHEN n.name IN ('vwv', 'aaa')
                                 THEN TIMESTAMPTZ '2027-01-15 00:00:00+00' END
                     FROM namespaces n;",
                )
                .await?;

            // The historical importer was idempotent. Refuse to run a current
            // upgrade directly against a version 1 database.
            db.client().batch_execute("INSERT INTO ankh_schema_version VALUES (1); INSERT INTO ankh_settings(id) VALUES(1)").await?;
            assert!(db.bootstrap().await.is_err());
            db.client().batch_execute(ankh_db::schema_sql()).await?;
            db.client().batch_execute(ankh_db::schema_sql()).await?;

            let verified_at = Utc
                .with_ymd_and_hms(2027, 1, 15, 0, 0, 0)
                .single()
                .expect("valid time");
            let expected = [
                (
                    "uuu@example.com",
                    AccountState::Standing(Standing::Unverified),
                ),
                (
                    "uwu@example.com",
                    AccountState::Standing(Standing::UnverifiedWaitlisted),
                ),
                (
                    "vwv@example.com",
                    AccountState::Standing(Standing::VerifiedWaitlisted { verified_at }),
                ),
                (
                    "aaa@example.com",
                    AccountState::Standing(Standing::Active { verified_at }),
                ),
            ];
            for (email, expected) in expected {
                let row = db
                    .client()
                    .query_one("SELECT account_state FROM users WHERE email=$1", &[&email])
                    .await?;
                assert_eq!(
                    row.get::<_, String>(0),
                    serde_json::to_value(expected.kind())
                        .unwrap()
                        .as_str()
                        .unwrap(),
                    "{email}"
                );
            }

            let old_columns: i64 = db
                .client()
                .query_one(
                    "SELECT COUNT(*) FROM information_schema.columns
                     WHERE table_schema = current_schema() AND table_name = 'users'
                       AND column_name IN ('waitlist_status', 'email_verified_at')",
                    &[],
                )
                .await?
                .get(0);
            assert_eq!(old_columns, 0);

            assert!(
                db.client()
                    .execute(
                        "UPDATE users SET account_state = 'active', verified_at = NULL
                         WHERE email = 'aaa@example.com'",
                        &[],
                    )
                    .await
                    .is_err(),
                "the constraint refuses an active state without a verification time"
            );
            Ok(())
        }))
    }

    /// Proves a test account has no password row, refuses each
    /// password sign-in as invalid credentials, and gets a password from a
    /// reset; creation keeps the checks of `add_user`.
    #[test]
    fn user_without_password_is_locked() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let email = "tester@example.com";
            db.add_user_without_password("tester", email).await?;
            let tester = db.get_user_by_email(email).await?;
            assert_eq!(tester.username, "tester");
            assert_eq!(tester.state, AccountState::Standing(Standing::Unverified));
            let stored = db
                .client()
                .query_one(
                    "SELECT kind,NOT EXISTS (SELECT FROM password_credentials WHERE user_id=u.id)
                 FROM users u WHERE email=$1",
                    &[&email],
                )
                .await?;
            assert_eq!(stored.get::<_, &str>(0), "operator_test");
            assert!(stored.get::<_, bool>(1));
            assert!(db.password_locked(tester.id).await?);

            for password in ["", LOCKED_PASSWORD_HASH, PASSWORD] {
                assert!(matches!(
                    db.signin(email, password, LONG_TTL).await,
                    Err(Error::InvalidCredentials)
                ));
                assert!(matches!(
                    db.verify_credentials("tester", password).await,
                    Err(Error::InvalidCredentials)
                ));
            }

            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            assert!(!db.password_locked(alice).await?);
            assert!(matches!(
                db.password_locked(UserId(uuid::Uuid::nil())).await,
                Err(Error::UserMissing(_))
            ));

            assert!(matches!(
                db.add_user_without_password("other", email).await,
                Err(Error::UserExists(_))
            ));
            assert!(matches!(
                db.add_user_without_password("tester", "other@example.com")
                    .await,
                Err(Error::NamespaceExists(_))
            ));
            assert!(matches!(
                db.add_user_without_password("-bad name-", "bad@example.com")
                    .await,
                Err(Error::InvalidNamespaceName(_))
            ));

            db.set_password(email, PASSWORD).await?;
            assert!(!db.password_locked(tester.id).await?);
            db.signin(email, PASSWORD, LONG_TTL).await?;
            Ok(())
        }))
    }
}
