//! Prove private test access never changes the product's permanent switches.

use std::sync::Arc;

use ankh_db::test_support::with_fresh_db;
use ankh_testdata::{ALICE, BOB, seed_identities};
use ankh_types::admin::ProviderChange;
use uuid::Uuid;

use super::{Action, check, password_removal, returning};
use crate::{Accounts, DefaultAdapter, Operator};

#[tokio::test]
async fn invitation_bound_to_subject_provider_and_person() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |fresh| async move {
        let accounts = Accounts::new(fresh.pool().clone(), Arc::new(DefaultAdapter), None);
        let (actor, alice, bob) = {
            let db = fresh.get().await?;
            (
                Operator {
                    id: db.list_sysadmins(1, None).await?.0[0].id,
                    request_id: Uuid::new_v4(),
                },
                db.get_user_by_email(ALICE.email).await?.id,
                db.get_user_by_email(BOB.email).await?.id,
            )
        };
        let status = accounts.provider_status().await.unwrap();
        assert_eq!(status.len(), 3);
        assert!(
            status
                .iter()
                .all(|r| !r.sign_in && !r.link && !r.signup && !r.removal)
        );
        let invitation = |user_id| ProviderChange::Invite {
            provider: "github".into(),
            subject: "123".into(),
            user_id,
        };
        let private = accounts
            .change_provider(actor, invitation(Some(alice.0)))
            .await
            .unwrap()
            .token
            .unwrap();
        let signup = accounts
            .change_provider(actor, invitation(None))
            .await
            .unwrap()
            .token
            .unwrap();
        let controls = accounts.provider_controls(Some(&private)).await.unwrap();
        assert!(
            controls
                .iter()
                .any(|r| r.provider == "github" && r.link && r.sign_in && !r.signup)
        );
        {
            let mut db = fresh.get().await?;
            let tx = db.client_mut().transaction().await?;
            assert!(!returning(&tx, "github").await.unwrap());
            assert!(!password_removal(&tx).await.unwrap());
            let token = Some(private.as_str());
            check(&tx, "github", Action::Link, Some(alice), token, Some("123"))
                .await
                .unwrap();
            for (provider, user, subject) in [
                ("google", alice, "123"),
                ("github", bob, "123"),
                ("github", alice, "456"),
            ] {
                assert!(
                    check(
                        &tx,
                        provider,
                        Action::Link,
                        Some(user),
                        token,
                        Some(subject)
                    )
                    .await
                    .is_err()
                );
            }
            assert!(
                check(&tx, "github", Action::Signup, None, token, Some("123"))
                    .await
                    .is_err()
            );
            check(
                &tx,
                "github",
                Action::Signup,
                None,
                Some(&signup),
                Some("123"),
            )
            .await
            .unwrap();
            tx.execute(
                "UPDATE provider_invitations SET expires_at=now() WHERE user_id IS NULL",
                &[],
            )
            .await?;
            assert!(
                check(
                    &tx,
                    "github",
                    Action::Signup,
                    None,
                    Some(&signup),
                    Some("123")
                )
                .await
                .is_err()
            );
            tx.commit().await?;
        }
        let update = |sign_in, link| ProviderChange::Set {
            provider: "github".into(),
            sign_in,
            link,
            signup: false,
        };
        assert!(
            accounts
                .change_provider(actor, update(false, true))
                .await
                .is_err()
        );
        accounts
            .change_provider(actor, update(true, false))
            .await
            .unwrap();
        accounts
            .change_provider(actor, ProviderChange::PasswordRemoval { enabled: true })
            .await
            .unwrap();
        let mut db = fresh.get().await?;
        let tx = db.client_mut().transaction().await?;
        assert!(returning(&tx, "github").await.unwrap());
        assert!(!returning(&tx, "google").await.unwrap());
        assert!(password_removal(&tx).await.unwrap());
        assert!(
            check(
                &tx,
                "github",
                Action::Link,
                Some(alice),
                Some(&private),
                Some("123")
            )
            .await
            .is_err()
        );
        let events = tx
            .query(
                "SELECT action FROM account_audit WHERE request_id=$1",
                &[&actor.request_id],
            )
            .await?;
        assert_eq!(events.len(), 4);
        assert!(
            events
                .iter()
                .all(|r| !r.get::<_, &str>(0).contains(&private))
        );
        Ok(())
    })
    .await
}
