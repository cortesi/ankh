//! Verify settings operations against live session rows and rollout switches.

use std::sync::Arc;

use ankh_db::{
    Session,
    test_support::{FreshDb, with_fresh_db},
};
use ankh_testdata::{ALICE, ALICE_SESSION_TOKEN, BOB, seed_identities};

use super::{Accounts, Error, RevocationProof};
use crate::DefaultAdapter;

async fn login(accounts: &Accounts, db: &FreshDb) -> Session {
    let signed = accounts
        .authenticate(ALICE.username, ALICE.password)
        .await
        .unwrap();
    db.get()
        .await
        .unwrap()
        .get_session(&signed.token)
        .await
        .unwrap()
}

#[tokio::test]
async fn password_removal_needs_switch_provider_and_codes() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let accounts = Accounts::new(db.pool().clone(), Arc::new(DefaultAdapter), None);
        let session = login(&accounts, &db).await;
        db.get()
            .await?
            .client()
            .execute(
                "INSERT INTO external_identities(user_id,authority,subject)
             VALUES ($1,'google','stable')",
                &[&session.user_id.0],
            )
            .await?;
        db.get()
            .await?
            .client()
            .execute(
                "UPDATE provider_controls SET removal=true WHERE provider='password'",
                &[],
            )
            .await?;
        assert!(matches!(
            accounts.remove_password(&session, None).await,
            Err(Error::Invalid("save recovery codes first"))
        ));
        let (set, codes) = accounts.prepare_recovery_codes(&session).await.unwrap();
        accounts
            .confirm_recovery_codes(&session, &set, None, true)
            .await
            .unwrap();
        assert!(matches!(
            accounts.remove_password(&session, None).await,
            Err(Error::ReauthRequired)
        ));
        assert!(matches!(
            accounts.remove_password(&session, Some(&codes[0])).await,
            Err(Error::Invalid("keep an available sign-in method"))
        ));
        db.get()
            .await?
            .client()
            .execute(
                "UPDATE provider_controls SET removal=false,sign_in=(provider='google')",
                &[],
            )
            .await?;
        assert!(matches!(
            accounts.remove_password(&session, Some(&codes[0])).await,
            Err(Error::Invalid("password removal unavailable"))
        ));
        db.get()
            .await?
            .client()
            .execute(
                "UPDATE provider_controls SET removal=true WHERE provider='password'",
                &[],
            )
            .await?;
        accounts
            .remove_password(&session, Some(&codes[0]))
            .await
            .unwrap();
        let settings = accounts.sign_in_methods(&session).await.unwrap();
        assert!(!settings.password);
        assert_eq!(settings.providers, ["google"]);
        assert_eq!(settings.recovery_codes, 9);
        assert!(
            accounts
                .unlink_provider(&session, "google", Some(&codes[1]))
                .await
                .is_err()
        );
        assert!(
            db.get()
                .await?
                .set_password(ALICE.email, ALICE.password)
                .await
                .is_err()
        );
        accounts
            .enroll_password(&session, "orbit pebble violet", &codes[1])
            .await
            .unwrap();
        assert!(matches!(
            accounts
                .enroll_password(&session, "orbit pebble violet", &codes[2])
                .await,
            Err(Error::Stale)
        ));
        accounts
            .unlink_provider(&session, "google", Some(&codes[2]))
            .await
            .unwrap();
        let settings = accounts.sign_in_methods(&session).await.unwrap();
        assert!(settings.password && settings.providers.is_empty());
        assert_eq!(settings.recovery_codes, 7);
        assert_eq!(
            accounts
                .authenticate(ALICE.email, "orbit pebble violet")
                .await
                .unwrap()
                .user
                .id,
            session.user_id
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn only_self_logout_is_unconditional() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let accounts = Accounts::new(db.pool().clone(), Arc::new(DefaultAdapter), None);
        let session = login(&accounts, &db).await;
        let old = db.get().await?.get_session(ALICE_SESSION_TOKEN).await?;
        let (id, codes) = accounts.prepare_recovery_codes(&session).await.unwrap();
        accounts
            .confirm_recovery_codes(&session, &id, None, true)
            .await
            .unwrap();
        assert!(matches!(
            accounts.revoke_web_session(&old, session.id).await,
            Err(Error::ReauthRequired)
        ));
        accounts
            .revoke_web_session_with(&old, session.id, RevocationProof::Code(&codes[0]))
            .await
            .unwrap();
        assert!(accounts.sign_in_methods(&session).await.is_err());
        assert!(
            accounts
                .revoke_all_with(&old, RevocationProof::Code(&codes[0]))
                .await
                .is_err()
        );
        accounts.revoke_web_session(&old, old.id).await.unwrap();
        assert!(accounts.sign_in_methods(&old).await.is_err());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn provider_revocation_commits_only_for_the_selected_session() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let accounts = Accounts::new(db.pool().clone(), Arc::new(DefaultAdapter), None);
        let session = login(&accounts,&db).await;
        let second = login(&accounts,&db).await;
        let other = db.get().await?.get_session(ALICE_SESSION_TOKEN).await?;
        let id = uuid::Uuid::new_v4();
        let binding = "test-browser";
        {
            let conn = db.get().await?;
            conn.client().execute(
                "UPDATE provider_controls SET sign_in=true WHERE provider='google'",
                &[],
            ).await?;
            conn.client().execute(
                "INSERT INTO external_identities(user_id,authority,subject)
                 VALUES ($1,'google','stable')",
                &[&session.user_id.0],
            ).await?;
            conn.client().execute(
                "INSERT INTO provider_flows(id,provider,intent,binding_hash,client_id,callback,
                    destination,user_id,session_id,credential_revision,target,authority,subject,expires_at)
                 SELECT $1,'google','revoke',$2,'test','test','/',id,$3,credential_revision,
                    $4,'google','stable',clock_timestamp()+interval '10 minutes'
                 FROM users WHERE id=$5",
                &[&id,&ankh_db::hash_secret(binding),&session.id.0,
                  &format!("web:{}",second.id.0),&session.user_id.0],
            ).await?;
        }
        let proof = || RevocationProof::Provider { id,binding };
        assert!(accounts.revoke_web_session_with(&session,other.id,proof()).await.is_err());
        accounts.revoke_web_session_with(&session,second.id,proof()).await.unwrap();
        assert!(accounts.revoke_web_session_with(&session,second.id,proof()).await.is_err());
        assert!(accounts.sign_in_methods(&second).await.is_err());
        assert!(accounts.sign_in_methods(&other).await.is_ok());
        let conn = db.get().await?;
        let row = conn.client().query_one(
            "SELECT count(*) FROM worker_jobs WHERE kind='security_notice' AND target=$1",
            &[&session.user_id.0],
        ).await?;
        assert_eq!(row.get::<_,i64>(0),1);
        Ok(())
    }).await
}

#[tokio::test]
async fn address_confirmation_spends_one_code_and_closure_accepts_the_last() -> ankh_db::Result<()>
{
    with_fresh_db(seed_identities, |db| async move {
        let accounts = Accounts::new(db.pool().clone(), Arc::new(DefaultAdapter), None);
        db.get().await?.mark_email_verified(BOB.email).await?;
        let login = accounts
            .authenticate(BOB.email, BOB.password)
            .await
            .unwrap();
        let session = db.get().await?.get_session(&login.token).await?;
        let (id, codes) = accounts.prepare_recovery_codes(&session).await.unwrap();
        accounts
            .confirm_recovery_codes(&session, &id, None, true)
            .await
            .unwrap();
        let first = &codes[0];
        let last = &codes[1];
        db.get()
            .await?
            .client()
            .execute(
                "DELETE FROM recovery_codes WHERE user_id=$1 AND digest NOT IN ($2,$3)",
                &[
                    &session.user_id.0,
                    &ankh_db::hash_secret(first),
                    &ankh_db::hash_secret(last),
                ],
            )
            .await?;
        assert!(
            accounts
                .request_email_change_with(&session, ALICE.email, Some(first))
                .await
                .is_err()
        );
        accounts
            .request_email_change_with(&session, "replacement@example.test", Some(first))
            .await
            .unwrap();
        assert_eq!(
            accounts
                .sign_in_methods(&session)
                .await
                .unwrap()
                .recovery_codes,
            1
        );
        assert!(matches!(
            accounts
                .change_password_with(&session, "orbit pebble violet", Some(last))
                .await,
            Err(Error::LastCode)
        ));
        assert!(accounts.close_with(&session, Some(first)).await.is_err());
        accounts.close_with(&session, Some(last)).await.unwrap();
        assert!(
            db.get()
                .await?
                .get_user_by_id(session.user_id)
                .await
                .is_err()
        );
        Ok(())
    })
    .await
}
