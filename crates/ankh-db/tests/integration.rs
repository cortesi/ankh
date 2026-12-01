//! DB-layer integration tests exercising `AnkhDb` against a fresh Postgres
//! database.

#[cfg(test)]
mod tests {
    //! These run against the workspace Postgres (`cargo xtask db start`);
    //! `cargo xtask test` provisions it automatically.

    use std::{collections::HashSet, future::Future, time::Duration};

    use ankh_db::{
        ANKH_SCHEMA_VERSION, AnkhDb, AnkhDbPool, DeviceAuthGrantRequest, DevicePlatform, Error,
        OrgId, OrgRole, Result as DbResult, TokenKind, UserId, test_support::with_fresh_db,
    };
    use tokio::runtime::Builder as TokioRuntimeBuilder;
    use uuid::Uuid;

    /// PKCE verifier and its matching S256 challenge (shared with the web
    /// router tests).
    const PKCE_VERIFIER: &str = "test-device-verifier";
    /// Precomputed S256 challenge for [`PKCE_VERIFIER`].
    const PKCE_CHALLENGE: &str = "-h3fMaFx46QpbqSYNy5y8dFicxDubLWG6tjHbsu4rcw";
    /// Password used for fixture users (longer than the minimum policy length).
    const PASSWORD: &str = "correct-horse-battery";
    /// A generous TTL for fixtures that should not expire mid-test.
    const LONG_TTL: Duration = Duration::from_secs(3_600);

    /// Drive an async test body on a current-thread runtime.
    ///
    /// `ankh-db` deliberately depends on tokio without the `macros` feature, so
    /// tests use an explicit runtime rather than `#[tokio::test]`.
    fn block_on<F: Future>(future: F) -> F::Output {
        TokioRuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread runtime")
            .block_on(future)
    }

    /// Seed hook that inserts nothing; tests create exactly the rows they need.
    async fn no_seed(_pool: AnkhDbPool) -> DbResult<()> {
        Ok(())
    }

    /// Add a user and return its ID.
    async fn add_user(db: &mut AnkhDb, username: &str, email: &str) -> DbResult<UserId> {
        db.add_user(username, email, PASSWORD).await?;
        Ok(db.get_user_by_email(email).await?.id)
    }

    #[test]
    fn user_signup_login_and_session_lifecycle() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            add_user(&mut db, "alice", "alice@example.com").await?;

            // Unverified by default, then verified after marking.
            let user = db.get_user_by_email("alice@example.com").await?;
            assert_eq!(user.username, "alice");
            assert!(user.verified_at.is_none());
            db.mark_email_verified("alice@example.com").await?;
            assert!(
                db.get_user_by_email("alice@example.com")
                    .await?
                    .verified_at
                    .is_some()
            );

            // Wrong password is rejected.
            assert!(matches!(
                db.signin("alice@example.com", "wrong-password", LONG_TTL)
                    .await,
                Err(Error::InvalidCredentials)
            ));

            // Sign in, observe the session, then delete it.
            let token = db.signin("alice@example.com", PASSWORD, LONG_TTL).await?;
            assert_eq!(db.get_session(&token).await?.email, "alice@example.com");
            db.touch_session(&token).await?;
            db.delete_session(&token).await?;
            assert!(matches!(
                db.get_session(&token).await,
                Err(Error::SessionMissing(_))
            ));
            Ok(())
        }))
    }

    #[test]
    fn org_create_enforces_single_owner() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let bob = add_user(&mut db, "bob", "bob@example.com").await?;

            let org = db.create_org("team-one", Some("Team One"), alice).await?;
            assert_eq!(db.get_org_owner(org).await?.user_id, alice);
            assert_eq!(db.list_orgs_for_user(alice).await?.len(), 1);

            // A second owner violates the one-owner-per-org constraint.
            assert!(
                db.add_org_member(org, bob, OrgRole::Owner, Some(alice))
                    .await
                    .is_err(),
                "schema must reject a second owner"
            );
            Ok(())
        }))
    }

    #[test]
    fn org_membership_role_change_and_ownership_transfer() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let bob = add_user(&mut db, "bob", "bob@example.com").await?;
            let org = db.create_org("team-one", None, alice).await?;

            db.add_org_member(org, bob, OrgRole::Member, Some(alice))
                .await?;
            assert_eq!(db.get_org_member(org, bob).await?.role, OrgRole::Member);

            db.set_org_member_role(org, bob, OrgRole::Admin).await?;
            assert_eq!(db.get_org_member(org, bob).await?.role, OrgRole::Admin);

            db.transfer_org_ownership(org, bob).await?;
            assert_eq!(db.get_org_owner(org).await?.user_id, bob);
            assert_ne!(db.get_org_member(org, alice).await?.role, OrgRole::Owner);
            Ok(())
        }))
    }

    #[test]
    fn org_invite_replaces_expired_pending_invite_and_rejects_duplicates() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let org = db.create_org("team-one", None, alice).await?;

            // Create an immediately-expired invite, then re-invite the same
            // email.
            let expired = db
                .create_org_invite_with_token(
                    org,
                    "invitee@example.com",
                    alice,
                    Duration::ZERO,
                    "expired-org-invite-token",
                )
                .await?;
            let fresh = db
                .create_org_invite_with_token(
                    org,
                    "invitee@example.com",
                    alice,
                    LONG_TTL,
                    "fresh-org-invite-token",
                )
                .await?;
            assert_ne!(expired.id, fresh.id);
            assert_eq!(fresh.org_id, org);
            assert_eq!(fresh.email, "invitee@example.com");
            assert_eq!(fresh.invited_by, alice);
            assert!(fresh.expires_at > fresh.created_at);
            assert!(fresh.accepted_at.is_none());
            assert!(fresh.revoked_at.is_none());
            assert!(fresh.accepted_by.is_none());

            let invite = db.get_org_invite("fresh-org-invite-token").await?;
            assert_eq!(invite, fresh);

            // While an active invite exists, re-inviting fails with
            // OrgInviteAlreadyPending.
            let dup = db
                .create_org_invite_with_token(
                    org,
                    "invitee@example.com",
                    alice,
                    LONG_TTL,
                    "another-token",
                )
                .await;
            assert!(matches!(dup, Err(Error::OrgInviteAlreadyPending(_))));

            // Inviting an existing member fails with AlreadyOrgMember.
            let member_err = db
                .create_org_invite_with_token(
                    org,
                    "alice@example.com",
                    alice,
                    LONG_TTL,
                    "member-token",
                )
                .await;
            assert!(matches!(
                member_err,
                Err(Error::AlreadyOrgMember(user_id, err_org_id))
                    if user_id == alice.to_string() && err_org_id == org.to_string()
            ));

            Ok(())
        }))
    }

    #[test]
    fn org_invite_errors_do_not_leak_raw_token() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let org = db.create_org("team-one", None, alice).await?;

            let missing_token = "secret-missing-org-invite-token";
            let missing_err = db
                .get_org_invite(missing_token)
                .await
                .expect_err("unknown invite token must fail");
            assert!(matches!(missing_err, Error::OrgInviteNotFound(_)));
            assert!(
                !missing_err.to_string().contains(missing_token),
                "OrgInviteNotFound must not contain raw token: {missing_err}"
            );

            let expired_token = "secret-expired-org-invite-token";
            db.create_org_invite_with_token(
                org,
                "expired@example.com",
                alice,
                Duration::ZERO,
                expired_token,
            )
            .await?;
            let expired_err = db
                .get_org_invite(expired_token)
                .await
                .expect_err("expired invite token must fail");
            assert!(matches!(expired_err, Error::OrgInviteExpired(_)));
            assert!(
                !expired_err.to_string().contains(expired_token),
                "OrgInviteExpired must not contain raw token: {expired_err}"
            );

            Ok(())
        }))
    }

    #[test]
    fn org_create_and_add_member_map_missing_foreign_keys() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let missing_user = UserId(Uuid::new_v4());
            let missing_org = OrgId(Uuid::new_v4());

            // Creating an org with a missing owner returns UserMissing and
            // rolls back namespace.
            let create_err = db
                .create_org("team-missing-owner", None, missing_user)
                .await
                .expect_err("missing owner must fail");
            assert!(matches!(
                create_err,
                Error::UserMissing(ref id) if id == &missing_user.to_string()
            ));

            // The rolled-back namespace name can still be created by a real
            // user.
            let org = db.create_org("team-missing-owner", None, alice).await?;

            // Adding a member to a missing org returns OrgMissing.
            let missing_org_err = db
                .add_org_member(missing_org, alice, OrgRole::Member, None)
                .await
                .expect_err("missing org must fail");
            assert!(matches!(
                missing_org_err,
                Error::OrgMissing(ref id) if id == &missing_org.to_string()
            ));

            // Adding a missing user to a real org returns UserMissing.
            let missing_user_err = db
                .add_org_member(org, missing_user, OrgRole::Member, Some(alice))
                .await
                .expect_err("missing user must fail");
            assert!(matches!(
                missing_user_err,
                Error::UserMissing(ref id) if id == &missing_user.to_string()
            ));

            // Adding a real user with a missing added_by returns UserMissing.
            let bob = add_user(&mut db, "bob", "bob@example.com").await?;
            let missing_actor_err = db
                .add_org_member(org, bob, OrgRole::Member, Some(missing_user))
                .await
                .expect_err("missing added_by must fail");
            assert!(matches!(
                missing_actor_err,
                Error::UserMissing(ref id) if id == &missing_user.to_string()
            ));

            Ok(())
        }))
    }

    #[test]
    fn disabled_sysadmin_login_verifies_password_before_reporting_disabled() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let db = fresh.get().await?;
            let email = "admin@example.com";
            let admin_id = db.add_sysadmin(email, PASSWORD).await?;
            db.client()
                .execute(
                    "UPDATE sysadmins SET disabled_at = CURRENT_TIMESTAMP WHERE id = $1",
                    &[&admin_id.0],
                )
                .await?;

            let wrong_pw = db
                .sysadmin_login(email, "wrong-password", LONG_TTL)
                .await
                .expect_err("wrong password must fail");
            assert!(matches!(wrong_pw, Error::InvalidCredentials));

            let right_pw = db
                .sysadmin_login(email, PASSWORD, LONG_TTL)
                .await
                .expect_err("disabled sysadmin with right password must fail");
            assert!(matches!(
                right_pw,
                Error::SysadminDisabled(ref addr) if addr == email
            ));

            Ok(())
        }))
    }

    #[test]
    fn set_sysadmin_password_replaces_the_password_and_revokes_tokens() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let email = "admin@example.com";
            let new_password = "staple-battery-horse";
            db.add_sysadmin(email, PASSWORD).await?;
            let (token, _) = db.sysadmin_login(email, PASSWORD, LONG_TTL).await?;
            let (other_token, _) = db.sysadmin_login(email, PASSWORD, LONG_TTL).await?;

            db.set_sysadmin_password(email, new_password).await?;

            for old in [&token, &other_token] {
                let err = db
                    .validate_sysadmin_token(old)
                    .await
                    .expect_err("a token from before the reset must be invalid");
                assert!(matches!(err, Error::SysadminTokenNotFound(_)));
            }
            let old_pw = db
                .sysadmin_login(email, PASSWORD, LONG_TTL)
                .await
                .expect_err("the old password must fail");
            assert!(matches!(old_pw, Error::InvalidCredentials));
            let (fresh_token, info) = db.sysadmin_login(email, new_password, LONG_TTL).await?;
            assert_eq!(info.email, email);
            db.validate_sysadmin_token(&fresh_token).await?;

            let missing = db
                .set_sysadmin_password("nobody@example.com", new_password)
                .await
                .expect_err("a missing sysadmin must fail");
            assert!(matches!(
                missing,
                Error::SysadminMissing(ref addr) if addr == "nobody@example.com"
            ));

            Ok(())
        }))
    }

    #[test]
    fn admin_list_queries_clamp_non_positive_and_extreme_limits() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let bob = add_user(&mut db, "bob", "bob@example.com").await?;
            db.create_session("alice@example.com", LONG_TTL).await?;
            db.create_session("bob@example.com", LONG_TTL).await?;
            db.create_device_session(alice, "Laptop A", &DevicePlatform::Macos, LONG_TTL)
                .await?;
            db.create_device_session(bob, "Laptop B", &DevicePlatform::Linux, LONG_TTL)
                .await?;
            db.add_sysadmin("admin1@example.com", PASSWORD).await?;
            db.add_sysadmin("admin2@example.com", PASSWORD).await?;

            for bad_limit in [0, -5] {
                let (users, next) = db.list_users(bad_limit, None, None).await?;
                assert_eq!(users.len(), 1);
                assert!(next.is_some());

                let (sessions, next) = db.list_sessions(bad_limit, None, None, None).await?;
                assert_eq!(sessions.len(), 1);
                assert!(next.is_some());

                let (devices, next) = db.list_device_sessions(bad_limit, None, None, None).await?;
                assert_eq!(devices.len(), 1);
                assert!(next.is_some());

                let (admins, next) = db.list_sysadmins(bad_limit, None).await?;
                assert_eq!(admins.len(), 1);
                assert!(next.is_some());
            }

            let (users, next) = db.list_users(i64::MAX, None, None).await?;
            assert_eq!(users.len(), 2);
            assert!(next.is_none());

            let (sessions, next) = db.list_sessions(i64::MAX, None, None, None).await?;
            assert_eq!(sessions.len(), 2);
            assert!(next.is_none());

            let (devices, next) = db.list_device_sessions(i64::MAX, None, None, None).await?;
            assert_eq!(devices.len(), 2);
            assert!(next.is_none());

            let (admins, next) = db.list_sysadmins(i64::MAX, None).await?;
            assert_eq!(admins.len(), 2);
            assert!(next.is_none());

            Ok(())
        }))
    }

    #[test]
    fn delete_expired_tokens_and_org_invites_removes_only_expired_rows() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let org = db.create_org("team-expiry", None, alice).await?;

            db.create_token(
                "alice@example.com",
                TokenKind::EmailVerification,
                Duration::ZERO,
            )
            .await?;
            let active_token = db
                .create_token("alice@example.com", TokenKind::PasswordReset, LONG_TTL)
                .await?;
            assert_eq!(db.delete_expired_tokens().await?, 1);
            assert_eq!(
                db.peek_token(&active_token, TokenKind::PasswordReset)
                    .await?,
                "alice@example.com"
            );

            db.create_org_invite_with_token(
                org,
                "expired@example.com",
                alice,
                Duration::ZERO,
                "expired-invite-tok",
            )
            .await?;
            db.create_org_invite_with_token(
                org,
                "active@example.com",
                alice,
                LONG_TTL,
                "active-invite-tok",
            )
            .await?;
            assert_eq!(db.delete_expired_org_invites().await?, 1);
            assert!(matches!(
                db.get_org_invite("expired-invite-tok").await,
                Err(Error::OrgInviteNotFound(_))
            ));
            assert_eq!(
                db.get_org_invite("active-invite-tok").await?.email,
                "active@example.com"
            );

            Ok(())
        }))
    }

    #[test]
    fn device_auth_grant_consume_is_single_use_and_verifier_checked() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;

            let created = db
                .create_device_auth_grant(DeviceAuthGrantRequest {
                    user_id: alice,
                    code_challenge: PKCE_CHALLENGE,
                    state: "state-token",
                    redirect_port: 49_152,
                    device_name: "Demo CLI",
                    platform: DevicePlatform::Macos,
                    ttl: LONG_TTL,
                })
                .await?;

            // Wrong verifier is rejected.
            assert!(
                db.consume_device_auth_grant(&created.code, "not-the-verifier")
                    .await
                    .is_err()
            );

            // Correct verifier consumes it once.
            let grant = db
                .consume_device_auth_grant(&created.code, PKCE_VERIFIER)
                .await?;
            assert_eq!(grant.user_id, alice);

            // A second consume fails (already consumed).
            assert!(
                db.consume_device_auth_grant(&created.code, PKCE_VERIFIER)
                    .await
                    .is_err()
            );
            Ok(())
        }))
    }

    #[test]
    fn device_session_validate_and_revoke() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;

            let created = db
                .create_device_session(alice, "Demo CLI", &DevicePlatform::Linux, LONG_TTL)
                .await?;
            assert_eq!(
                db.validate_device_session(&created.token).await?.id,
                created.session.id
            );
            assert_eq!(db.list_device_sessions_for_user(alice).await?.len(), 1);

            db.revoke_device_session(created.session.id, alice).await?;
            assert!(
                db.validate_device_session(&created.token).await.is_err(),
                "revoked device session must not validate"
            );
            Ok(())
        }))
    }

    #[test]
    fn token_kinds_are_single_use_and_kind_scoped() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            add_user(&mut db, "alice", "alice@example.com").await?;

            let token = db
                .create_token("alice@example.com", TokenKind::EmailVerification, LONG_TTL)
                .await?;
            // Peeking does not consume; consuming with the wrong kind fails.
            assert_eq!(
                db.peek_token(&token, TokenKind::EmailVerification).await?,
                "alice@example.com"
            );
            assert!(
                db.consume_token(&token, TokenKind::PasswordReset)
                    .await
                    .is_err()
            );

            // Consuming with the right kind works once.
            assert_eq!(
                db.consume_token(&token, TokenKind::EmailVerification)
                    .await?,
                "alice@example.com"
            );
            assert!(
                db.consume_token(&token, TokenKind::EmailVerification)
                    .await
                    .is_err()
            );
            Ok(())
        }))
    }

    #[test]
    fn namespace_suspend_and_reinstate_bumps_generation() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "alice", "alice@example.com").await?;
            let org = db.create_org("team-one", None, alice).await?;
            let detail = db.get_org_by_id(org).await?;

            let suspended = db
                .set_namespace_suspended(detail.namespace_id, true)
                .await?;
            assert!(suspended.suspended);
            assert!(
                suspended.r#gen > detail.namespace_gen,
                "suspending must bump the generation"
            );

            let reinstated = db
                .set_namespace_suspended(detail.namespace_id, false)
                .await?;
            assert!(!reinstated.suspended);
            assert!(
                reinstated.r#gen > suspended.r#gen,
                "reinstating must bump the generation again"
            );
            Ok(())
        }))
    }

    #[test]
    fn list_users_paginates_with_cursor_round_trip() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let mut expected = HashSet::new();
            for n in 0..5 {
                let email = format!("user-{n}@example.com");
                add_user(&mut db, &format!("user-{n}"), &email).await?;
                let _inserted = expected.insert(email);
            }

            // Walk every page of size 2 and collect the emails seen.
            let mut seen = HashSet::new();
            let mut cursor: Option<String> = None;
            let mut pages = 0;
            loop {
                let (page, next) = db.list_users(2, cursor.as_deref(), None).await?;
                assert!(page.len() <= 2);
                for user in page {
                    assert!(seen.insert(user.email), "pages must not overlap");
                }
                pages += 1;
                match next {
                    Some(token) => cursor = Some(token),
                    None => break,
                }
                assert!(pages <= 5, "pagination did not terminate");
            }
            assert_eq!(seen, expected);
            Ok(())
        }))
    }

    #[test]
    fn list_users_stops_when_count_is_an_exact_multiple_of_the_page_size() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            for n in 0..4 {
                add_user(
                    &mut db,
                    &format!("user-{n}"),
                    &format!("user-{n}@example.com"),
                )
                .await?;
            }

            // Four users at page size two is exactly two full pages. The second
            // page must report no further cursor rather than a cursor pointing
            // at an empty third page.
            let (first, first_cursor) = db.list_users(2, None, None).await?;
            assert_eq!(first.len(), 2);
            let cursor = first_cursor.expect("first page has a successor");

            let (second, second_cursor) = db.list_users(2, Some(cursor.as_str()), None).await?;
            assert_eq!(second.len(), 2);
            assert!(
                second_cursor.is_none(),
                "a full final page must not advertise an empty next page"
            );
            Ok(())
        }))
    }

    #[test]
    fn cancel_org_invite_is_scoped_to_org() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let owner = add_user(&mut db, "owner", "owner@example.com").await?;
            let org_a = db.create_org("org-a", Some("Org A"), owner).await?;
            let org_b = db.create_org("org-b", Some("Org B"), owner).await?;

            let invite = db
                .create_org_invite_with_token(
                    org_a,
                    "invitee@example.com",
                    owner,
                    Duration::from_secs(3600),
                    "scoped-cancel-token",
                )
                .await?;

            // Cancelling with a different org ID must fail with
            // OrgInviteNotFound and leave the invite active in its owning org.
            let cross_org_err = db
                .cancel_org_invite(org_b, invite.id)
                .await
                .expect_err("cross-org cancel must fail");
            assert!(matches!(cross_org_err, Error::OrgInviteNotFound(_)));
            assert_eq!(
                db.get_org_invite("scoped-cancel-token").await?.id,
                invite.id
            );

            // Cancelling with the owning org ID succeeds and revokes the
            // invite.
            db.cancel_org_invite(org_a, invite.id).await?;
            assert!(matches!(
                db.get_org_invite("scoped-cancel-token").await,
                Err(Error::OrgInviteRevoked)
            ));

            // Cancelling an already-revoked invite returns OrgInviteNotFound.
            let repeat_err = db
                .cancel_org_invite(org_a, invite.id)
                .await
                .expect_err("repeat cancel must fail");
            assert!(matches!(repeat_err, Error::OrgInviteNotFound(_)));
            Ok(())
        }))
    }

    #[test]
    fn transactional_org_and_user_mutations_preserve_invariants() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "tx-alice", "tx-alice@example.com").await?;
            let bob = add_user(&mut db, "tx-bob", "tx-bob@example.com").await?;
            let carol = add_user(&mut db, "tx-carol", "tx-carol@example.com").await?;

            let org = db.create_org("tx-org", Some("Tx Org"), alice).await?;

            // Invite for a missing org maps cleanly to OrgMissing.
            let missing_org = OrgId(Uuid::new_v4());
            assert!(matches!(
                db.create_org_invite_with_token(
                    missing_org,
                    "tx-bob@example.com",
                    alice,
                    Duration::from_secs(3600),
                    "missing-org-token",
                )
                .await,
                Err(Error::OrgMissing(_))
            ));

            // Invite Bob and verify wrong-email acceptance rolls back cleanly.
            db.create_org_invite_with_token(
                org,
                "tx-bob@example.com",
                alice,
                Duration::from_secs(3600),
                "bob-invite-token",
            )
            .await?;
            assert!(matches!(
                db.accept_org_invite("bob-invite-token", carol).await,
                Err(Error::EmailMismatch { .. })
            ));
            // Invite must remain active and Bob can still accept it.
            db.accept_org_invite("bob-invite-token", bob).await?;
            assert!(matches!(
                db.accept_org_invite("bob-invite-token", bob).await,
                Err(Error::OrgInviteAlreadyAccepted)
            ));

            // Non-empty org cannot be deleted; org and namespace remain intact.
            assert!(matches!(
                db.delete_org(org).await,
                Err(Error::OrgNotEmpty(_))
            ));
            assert_eq!(db.get_org_by_id(org).await?.name, "tx-org");

            // Transfer to non-member fails without demoting Alice.
            assert!(matches!(
                db.transfer_org_ownership(org, carol).await,
                Err(Error::NotOrgMember(_, _))
            ));
            assert_eq!(db.get_org_owner(org).await?.user_id, alice);

            // Remove Bob, then delete org and verify namespace is freed for
            // reuse.
            db.remove_org_member(org, bob).await?;
            db.delete_org(org).await?;
            assert!(matches!(
                db.get_org_by_id(org).await,
                Err(Error::OrgMissing(_))
            ));
            let recreated = db
                .create_org("tx-org", Some("Tx Org Reborn"), alice)
                .await?;
            db.delete_org(recreated).await?;

            // Delete users via both email and ID; personal namespaces are freed
            // atomically.
            db.delete_user("tx-carol@example.com").await?;
            assert!(matches!(
                db.delete_user("tx-carol@example.com").await,
                Err(Error::UserMissing(_))
            ));
            let _carol_reborn = add_user(&mut db, "tx-carol", "tx-carol@example.com").await?;

            db.delete_user_by_id(bob).await?;
            assert!(matches!(
                db.delete_user_by_id(bob).await,
                Err(Error::UserMissing(_))
            ));
            let _bob_reborn = add_user(&mut db, "tx-bob", "tx-bob@example.com").await?;
            Ok(())
        }))
    }

    #[test]
    fn list_orgs_for_user_includes_membership_roles() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "roles-alice", "roles-alice@example.com").await?;
            let bob = add_user(&mut db, "roles-bob", "roles-bob@example.com").await?;

            let owned = db.create_org("owned-org", Some("Owned"), alice).await?;
            let admin_org = db.create_org("admin-org", Some("Admin Org"), bob).await?;
            let member_org = db.create_org("member-org", Some("Member Org"), bob).await?;

            db.add_org_member(admin_org, alice, OrgRole::Admin, Some(bob))
                .await?;
            db.add_org_member(member_org, alice, OrgRole::Member, Some(bob))
                .await?;

            let orgs = db.list_orgs_for_user(alice).await?;
            assert_eq!(orgs.len(), 3);
            let role_for = |id: OrgId| {
                orgs.iter()
                    .find(|org| org.id == id)
                    .map(|org| org.role)
                    .expect("org present")
            };
            assert_eq!(role_for(owned), OrgRole::Owner);
            assert_eq!(role_for(admin_org), OrgRole::Admin);
            assert_eq!(role_for(member_org), OrgRole::Member);
            Ok(())
        }))
    }

    #[test]
    fn list_all_orgs_paginates_with_parsed_cursor_and_rejects_invalid_cursors() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let owner = add_user(&mut db, "org-page-owner", "org-page-owner@example.com").await?;
            let mut expected = HashSet::new();
            for n in 0..5 {
                let name = format!("paged-org-{n}");
                db.create_org(&name, Some(&format!("Paged Org {n}")), owner)
                    .await?;
                let _inserted = expected.insert(name);
            }

            let mut seen = HashSet::new();
            let mut cursor: Option<String> = None;
            let mut pages = 0;
            loop {
                let (page, next) = db.list_all_orgs(2, cursor.as_deref()).await?;
                assert!(page.len() <= 2);
                for org in page {
                    assert!(seen.insert(org.name), "pages must not overlap");
                }
                pages += 1;
                match next {
                    Some(token) => {
                        assert!(
                            ankh_db::ParsedCursor::parse(&token).is_some(),
                            "org cursor must use ParsedCursor format: {token}"
                        );
                        cursor = Some(token);
                    }
                    None => break,
                }
                assert!(pages <= 5, "pagination did not terminate");
            }
            assert_eq!(seen, expected);

            // All five admin list queries report Error::InvalidCursor on bad
            // cursors.
            let bare_uuid = Uuid::new_v4().to_string();
            assert!(matches!(
                db.list_all_orgs(10, Some(&bare_uuid)).await,
                Err(Error::InvalidCursor(_))
            ));
            assert!(matches!(
                db.list_users(10, Some("bad-cursor"), None).await,
                Err(Error::InvalidCursor(_))
            ));
            assert!(matches!(
                db.list_sessions(10, Some("bad-cursor"), None, None).await,
                Err(Error::InvalidCursor(_))
            ));
            assert!(matches!(
                db.list_device_sessions(10, Some("bad-cursor"), None, None)
                    .await,
                Err(Error::InvalidCursor(_))
            ));
            assert!(matches!(
                db.list_sysadmins(10, Some("bad-cursor")).await,
                Err(Error::InvalidCursor(_))
            ));
            Ok(())
        }))
    }

    #[test]
    fn namespaces_check_rejects_malformed_three_char_names() -> DbResult<()> {
        use tokio_postgres::error::SqlState;

        block_on(with_fresh_db(no_seed, |fresh| async move {
            let db = fresh.get().await?;
            for bad in ["-a-", "a!b", "---", "a b"] {
                let err = db
                    .client()
                    .execute(
                        "INSERT INTO namespaces (name, kind) VALUES ($1, 'user')",
                        &[&bad],
                    )
                    .await
                    .expect_err("malformed 3-char name must violate CHECK");
                assert_eq!(
                    err.code(),
                    Some(&SqlState::CHECK_VIOLATION),
                    "expected CHECK_VIOLATION for {bad:?}, got {err}"
                );
            }
            for good in ["abc", "a-b", "a1b"] {
                db.client()
                    .execute(
                        "INSERT INTO namespaces (name, kind) VALUES ($1, 'user')",
                        &[&good],
                    )
                    .await?;
            }
            Ok(())
        }))
    }

    #[test]
    fn concurrent_device_session_creation_enforces_limit_atomically() -> DbResult<()> {
        use tokio::task::JoinSet;

        block_on(with_fresh_db(no_seed, |fresh| async move {
            let mut db = fresh.get().await?;
            let alice = add_user(&mut db, "race-alice", "race-alice@example.com").await?;
            drop(db);

            let mut tasks = JoinSet::new();
            for idx in 0..6 {
                let pool = fresh.pool().clone();
                tasks.spawn(async move {
                    let mut conn = pool.get().await?;
                    conn.create_device_session_with_limit(
                        alice,
                        &format!("Device {idx}"),
                        &DevicePlatform::Linux,
                        LONG_TTL,
                        Some(3),
                    )
                    .await
                });
            }

            let mut succeeded = 0usize;
            let mut limit_reached = 0usize;
            while let Some(joined) = tasks.join_next().await {
                match joined.expect("task panicked") {
                    Ok(_) => succeeded += 1,
                    Err(Error::DeviceSessionLimitReached(_)) => limit_reached += 1,
                    Err(other) => return Err(other),
                }
            }
            assert_eq!(succeeded, 3, "exact session limit must be enforced");
            assert_eq!(limit_reached, 3, "excess concurrent sign-ins must fail");
            assert_eq!(
                fresh
                    .get()
                    .await?
                    .list_device_sessions_for_user(alice)
                    .await?
                    .len(),
                3
            );
            Ok(())
        }))
    }

    #[test]
    fn schema_apply_and_initialize_are_idempotent() -> DbResult<()> {
        block_on(with_fresh_db(no_seed, |fresh| async move {
            let db = fresh.get().await?;
            // The fresh DB is already bootstrapped; re-applying must be safe.
            db.apply_schema().await?;
            db.initialize().await?;
            db.initialize().await?;
            assert_eq!(db.version().await?, Some(ANKH_SCHEMA_VERSION));
            Ok(())
        }))
    }
}
