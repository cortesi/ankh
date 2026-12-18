//! Credential races on independent connections. Each writer waits until the
//! issuer blocks on its row lock before committing a conflicting change.

#[cfg(test)]
mod tests {
    //! Cases use independent Postgres connections.
    use std::{future::Future, time::Duration};

    use ankh_db::{
        AccountState, AnkhDb, DeviceAuthGrantRequest, DevicePlatform, Error, MethodChange,
        ProviderKey, Result, TokenKind, UserId, change_method_in, issue_provider_session_in, jobs,
        test_support::{FreshDb, default_postgres_port, with_fresh_db},
    };
    use chrono::Utc;
    use tokio::runtime::Builder;
    use tokio_postgres::{Client, Config, NoTls, Transaction};

    /// Fixture password.
    const PASSWORD: &str = "a deliberately unique test password";
    /// Fixture contact.
    const EMAIL: &str = "race@example.test";
    /// Long enough for an unexpired test credential.
    const TTL: Duration = Duration::from_secs(3600);
    /// A local fake provider's verified assertion.
    const KEY: ProviderKey<'static> = ProviderKey {
        authority: "fake",
        subject: "Example",
    };

    /// Run on a new, private database.
    fn run<F: Future<Output = Result<()>>>(scenario: impl FnOnce(FreshDb) -> F) -> Result<()> {
        Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(with_fresh_db(|_| async { Ok(()) }, scenario))
    }

    /// A separate connection permits a real row lock conflict with the pool of
    /// one.
    async fn competitor(fresh: &FreshDb) -> Result<Client> {
        let (client, connection) = Config::new()
            .host("localhost")
            .port(default_postgres_port())
            .dbname(fresh.database_name())
            .connect(NoTls)
            .await?;
        tokio::spawn(async move { connection.await.unwrap() });
        Ok(client)
    }

    /// Wait until the other client reaches the specific row lock.
    async fn blocked(tx: &Transaction<'_>, pid: i32) -> Result<()> {
        for _ in 0..2000 {
            if tx
                .query_one("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", &[&pid])
                .await?
                .get::<_, bool>(0)
            {
                return Ok(());
            }
        }
        panic!("the other connection never waited for the account lock")
    }

    /// Process id of the current connection.
    async fn pid(client: &Client) -> Result<i32> {
        Ok(client
            .query_one("SELECT pg_backend_pid()", &[])
            .await?
            .get(0))
    }

    /// Return an active account.
    async fn person(db: &mut AnkhDb) -> Result<UserId> {
        db.add_user("alice", EMAIL, PASSWORD).await?;
        db.mark_email_verified(EMAIL).await?;
        Ok(db.get_user_by_email(EMAIL).await?.id)
    }

    #[test]
    fn standing_projection_matches_every_rust_state() -> Result<()> {
        run(async |fresh| {
            let mut db = fresh.get().await?;
            let id = person(&mut db).await?;
            for verified in [true, false] {
                for waitlisted in [true, false] {
                    for suspended in [true, false] {
                        let verified_at = verified.then(Utc::now);
                        let suspended_at = suspended.then(Utc::now);
                        db.client()
                            .execute(
                                "UPDATE users SET verified_at=$2,waitlisted=$3,suspended_at=$4
                        WHERE id=$1",
                                &[&id.0, &verified_at, &waitlisted, &suspended_at],
                            )
                            .await?;
                        let row = db
                            .client()
                            .query_one(
                                "SELECT account_state FROM account_standing WHERE id=$1",
                                &[&id.0],
                            )
                            .await?;
                        let expected =
                            AccountState::from_facts(verified_at, waitlisted, suspended_at);
                        assert_eq!(row.get::<_, &str>(0), expected.kind().as_str());
                    }
                }
            }
            assert!(
                db.client()
                    .execute("UPDATE account_standing SET waitlisted=true", &[])
                    .await
                    .is_err()
            );
            Ok(())
        })
    }

    #[test]
    fn stale_password_cannot_cross_reset_suspension_or_recreation() -> Result<()> {
        run(async |fresh| {
            let mut writer = competitor(&fresh).await?;
            let mut db = fresh.get().await?;
            person(&mut db).await?;
            let issuer = pid(db.client()).await?;
            for change in [
                "UPDATE users SET credential_revision=credential_revision+1",
                "UPDATE users SET suspended_at=now()",
                "UPDATE users SET address_revision=address_revision+1",
                "DELETE FROM users; INSERT INTO users(email,namespace_id,kind)
                SELECT 'race@example.test',id,'operator_test' FROM namespaces WHERE name='alice'",
            ] {
                db.client()
                    .execute("UPDATE users SET suspended_at=NULL", &[])
                    .await?;
                let tx = writer.transaction().await?;
                tx.batch_execute(change).await?;
                let task = tokio::spawn(async move {
                    let result = db.signin(EMAIL, PASSWORD, TTL).await;
                    (db, result)
                });
                blocked(&tx, issuer).await?;
                tx.commit().await?;
                let (connection, result) = task.await.unwrap();
                db = connection;
                assert!(matches!(result, Err(Error::InvalidCredentials)));
                assert!(db.list_sessions(10, None, None, None).await?.0.is_empty());
            }
            Ok(())
        })
    }

    #[test]
    fn operator_rotation_and_test_conversion_serialize_with_login() -> Result<()> {
        run(async |fresh| {
            let mut writer = competitor(&fresh).await?;
            let mut db = fresh.get().await?;
            db.add_sysadmin(EMAIL, PASSWORD).await?;
            db.add_user_without_password("operator", EMAIL).await?;
            db.mark_email_verified(EMAIL).await?;
            let user = db.get_user_by_email(EMAIL).await?.id;
            let issuer = pid(db.client()).await?;
            let hash = fresh
                .pool()
                .config()
                .password_hashing
                .hash("replacement passphrase")
                .await?;
            let tx = writer.transaction().await?;
            tx.execute("UPDATE sysadmins SET password_hash=$1", &[&hash])
                .await?;
            let task = tokio::spawn(async move {
                let result = db.sysadmin_login(EMAIL, PASSWORD, TTL).await;
                (db, result)
            });
            blocked(&tx, issuer).await?;
            tx.commit().await?;
            let (mut db, result) = task.await.unwrap();
            assert!(matches!(result, Err(Error::InvalidCredentials)));
            let tx = writer.transaction().await?;
            tx.execute(
                "UPDATE users SET kind='person',credential_revision=credential_revision+1",
                &[],
            )
            .await?;
            tx.execute(
                "INSERT INTO password_credentials (user_id,password_hash) VALUES ($1,$2)",
                &[&user.0, &hash],
            )
            .await?;
            let task = tokio::spawn(async move {
                db.create_operator_device_session(
                    user,
                    "device",
                    &DevicePlatform::Linux,
                    TTL,
                    Some(1),
                )
                .await
            });
            blocked(&tx, issuer).await?;
            tx.commit().await?;
            assert!(matches!(
                task.await.unwrap(),
                Err(Error::PermissionDenied(_))
            ));
            Ok(())
        })
    }

    #[test]
    fn last_sign_in_method_survives_concurrent_removals() -> Result<()> {
        run(async |fresh| {
            let mut db = fresh.get().await?;
            let user = person(&mut db).await?;
            let cookie = db.signin(EMAIL, PASSWORD, TTL).await?;
            let first = db.get_session(&cookie).await?;
            let reset = db
                .create_token(EMAIL, TokenKind::PasswordReset, TTL)
                .await?;
            let tx = db.client_mut().transaction().await?;
            change_method_in(&tx, user, first.id, 1, MethodChange::Link(KEY)).await?;
            tx.commit().await?;
            assert!(
                db.peek_token(&reset, TokenKind::PasswordReset)
                    .await
                    .is_err()
            );
            let tx = db.client_mut().transaction().await?;
            let other = ProviderKey {
                subject: "example",
                ..KEY
            };
            assert!(
                issue_provider_session_in(&tx, user, 2, other, TTL)
                    .await
                    .is_err()
            );
            assert!(
                issue_provider_session_in(&tx, user, 1, KEY, TTL)
                    .await
                    .is_err()
            );
            assert!(
                change_method_in(&tx, user, first.id, 2, MethodChange::RemovePassword)
                    .await
                    .is_err()
            );
            let cookie = issue_provider_session_in(&tx, user, 2, KEY, TTL).await?;
            tx.commit().await?;
            let session = db.get_session(&cookie).await?;
            assert_eq!(session.user_id, user);
            assert_eq!(session.email, EMAIL);

            let tx = db.client_mut().transaction().await?;
            assert!(matches!(
                change_method_in(&tx, user, session.id, 2, MethodChange::RemovePassword).await,
                Err(Error::InvalidCredentials)
            ));
            tx.rollback().await?;
            let token = db.signin(EMAIL, PASSWORD, TTL).await?;
            let session = db.get_session(&token).await?;
            let mut second = competitor(&fresh).await?;
            let issuer = pid(&second).await?;
            let tx = db.client_mut().transaction().await?;
            change_method_in(&tx, user, session.id, 2, MethodChange::RemovePassword).await?;
            let task = tokio::spawn(async move {
                let rival = second.transaction().await?;
                change_method_in(&rival, user, session.id, 2, MethodChange::Unlink(KEY)).await
            });
            blocked(&tx, issuer).await?;
            tx.commit().await?;
            assert!(matches!(
                task.await.unwrap(),
                Err(Error::InvalidCredentials)
            ));
            assert!(db.set_password(EMAIL, PASSWORD).await.is_err());
            let tx = db.client_mut().transaction().await?;
            let cookie = issue_provider_session_in(&tx, user, 3, KEY, TTL).await?;
            tx.commit().await?;
            let session = db.get_session(&cookie).await?;
            let tx = db.client_mut().transaction().await?;
            assert!(matches!(
                change_method_in(&tx, user, session.id, 3, MethodChange::Unlink(KEY)).await,
                Err(Error::InvalidCredentials)
            ));
            assert!(matches!(
                ankh_db::apply_method_in(&tx, user, 3, MethodChange::Unlink(KEY)).await,
                Err(Error::PermissionDenied(_))
            ));
            tx.rollback().await?;
            Ok(())
        })
    }

    #[test]
    fn exchange_persists_failed_attempts_and_rolls_back_failed_issuance() -> Result<()> {
        run(async |fresh| {
            let mut db = fresh.get().await?;
            let user = person(&mut db).await?;
            let web = db.signin(EMAIL, PASSWORD, TTL).await?;
            let session = db.get_session(&web).await?;
            let request = DeviceAuthGrantRequest {
                user_id: user,
                code_challenge: "-h3fMaFx46QpbqSYNy5y8dFicxDubLWG6tjHbsu4rcw",
                state: "state",
                redirect_port: 49152,
                device_name: "Laptop",
                platform: DevicePlatform::Linux,
                ttl: TTL,
            };
            let grant = db.authorize_device(session.id, request.clone()).await?;
            let code = &grant.code;
            let verifier = "test-device-verifier";
            assert!(matches!(
                db.exchange_device_auth_grant(code, "wrong", TTL, Some(1))
                    .await,
                Err(Error::DeviceAuthGrantInvalidVerifier(_))
            ));
            assert!(matches!(
                db.exchange_device_auth_grant(code, verifier, TTL, Some(0))
                    .await,
                Err(Error::DeviceSessionLimitReached(_))
            ));
            let row = db
                .client()
                .query_one(
                    "SELECT attempts,consumed_at IS NULL FROM device_auth_grants WHERE id=$1",
                    &[&grant.id.0],
                )
                .await?;
            assert_eq!(row.get::<_, i32>(0), 1);
            assert!(row.get::<_, bool>(1));
            let (created, owner) = db
                .exchange_device_auth_grant(code, verifier, TTL, Some(1))
                .await?;
            assert_eq!(created.session.user_id, owner.id);
            assert_eq!(owner.id, user);
            assert!(matches!(
                db.exchange_device_auth_grant(code, verifier, TTL, Some(1))
                    .await,
                Err(Error::DeviceAuthGrantConsumed(_))
            ));
            db.revoke_session_by_id(session.id).await?;
            assert!(matches!(
                db.authorize_device(session.id, request).await,
                Err(Error::InvalidCredentials)
            ));
            Ok(())
        })
    }

    #[test]
    fn owned_organizations_block_both_deletion_selectors() -> Result<()> {
        run(async |fresh| {
            let mut db = fresh.get().await?;
            let user = person(&mut db).await?;
            let org = db.create_org("owned", None, user).await?;
            assert!(matches!(
                db.delete_user_by_id(user).await,
                Err(Error::OrgOwner)
            ));
            assert!(matches!(db.delete_user(EMAIL).await, Err(Error::OrgOwner)));
            assert_eq!(db.get_org_owner(org).await?.user_id, user);
            Ok(())
        })
    }

    #[test]
    fn expiration_obeys_pause_and_leaves_live_credentials_alone() -> Result<()> {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            db.add_user("alice", EMAIL, PASSWORD).await?;
            let token = db.create_session(EMAIL, TTL).await?;
            db.client()
                .batch_execute(
                    "INSERT INTO sessions(token_hash,user_id,expires_at)
                SELECT 'expired-' || i, u.id, now()-interval '1 day'
                FROM users u CROSS JOIN generate_series(1,129) i;
                UPDATE worker_control SET paused=true",
                )
                .await?;
            assert_eq!(jobs::expire(db.client_mut()).await?, 0);
            db.client()
                .batch_execute("UPDATE worker_control SET paused=false")
                .await?;
            assert_eq!(jobs::expire(db.client_mut()).await?, 128);
            assert_eq!(jobs::expire(db.client_mut()).await?, 1);
            assert_eq!(jobs::expire(db.client_mut()).await?, 0);
            assert_eq!(db.get_session(&token).await?.email, EMAIL);
            Ok(())
        })
    }
}
