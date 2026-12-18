//! Exercise provider registration from the verified provider exchange onward.

use std::{sync::Arc, time::Duration};

use ankh_db::{
    hash_secret, jobs,
    test_support::{FreshDb, with_fresh_db},
};
use ankh_testdata::{ALICE, seed_identities};
use ankh_types::{SignupQuestion, SignupRequest};
use uuid::Uuid;

use super::SignupFlow;
use crate::{Accounts, DefaultAdapter, Error, Registration};

const EMAIL: &str = "applicant@example.org";

async fn pending(db: &FreshDb, subject: &str) -> ankh_db::Result<SignupFlow<'static>> {
    let flow = SignupFlow {
        id: Uuid::new_v4(),
        binding: "original browser",
        provider: "github",
        client_id: "dev",
    };
    let conn = db.get().await?;
    conn.client()
        .batch_execute(
            "UPDATE provider_controls SET signup=true, sign_in=true WHERE provider='github';
         UPDATE worker_control SET paused=false;",
        )
        .await?;
    conn.client().execute(
        "INSERT INTO provider_flows(id,binding_hash,provider,client_id,callback,destination,
          authority,subject,intent,expires_at)
         VALUES($1,$2,'github','dev','/callback','/','github',$3,'signup',now()+interval '10 minutes')",
        &[&flow.id,&hash_secret(flow.binding),&subject],
    ).await?;
    Ok(flow)
}

fn registration(username: &str) -> Registration {
    Registration {
        request: SignupRequest {
            username: username.into(),
            email: EMAIL.into(),
            password: String::new(),
            invite_token: None,
            org_invite_token: None,
            question_key: None,
            answer: None,
        },
        invitation: None,
    }
}

async fn mail(db: &FreshDb) -> ankh_db::Result<jobs::Mail> {
    Ok(jobs::claim_mail(db.get().await?.client_mut())
        .await?
        .unwrap())
}

#[tokio::test]
async fn original_browser_must_verify_contact_and_acknowledge_codes() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let accounts = Accounts::new(
            db.pool().clone(),
            Arc::new(DefaultAdapter),
            Some(SignupQuestion {
                key: "listen".into(),
                prompt: "Listen?".into(),
                help: None,
                limit: 50,
                required: true,
            }),
        );
        db.get().await?.set_waitlist_enabled(true).await?;
        let flow = pending(&db, "101").await?;
        accounts.provider_contact(flow, ALICE.email).await.unwrap();
        let duplicate = mail(&db).await?;
        assert_eq!(duplicate.purpose, jobs::Purpose::ProviderExisting);
        assert!(
            accounts
                .provider_verify(flow, &duplicate.token)
                .await
                .is_err()
        );
        accounts
            .provider_contact(flow, "former@example.org")
            .await
            .unwrap();
        let stale = mail(&db).await?;
        accounts.provider_contact(flow, EMAIL).await.unwrap();
        assert!(accounts.provider_verify(flow, &stale.token).await.is_err());
        let link = mail(&db).await?;
        assert_eq!(link.purpose, jobs::Purpose::ProviderVerify);
        for invalid in [
            SignupFlow {
                binding: "another browser",
                ..flow
            },
            SignupFlow {
                provider: "google",
                ..flow
            },
            SignupFlow {
                client_id: "other",
                ..flow
            },
        ] {
            assert!(
                accounts
                    .provider_verify(invalid, &link.token)
                    .await
                    .is_err()
            );
        }
        let codes = accounts.provider_verify(flow, &link.token).await.unwrap();
        assert!(!codes.is_empty());
        assert!(accounts.provider_verify(flow, &link.token).await.is_err());
        let mut input = registration("applicant");
        input.request.question_key = Some("listen".into());
        input.request.answer = Some("rain".into());
        assert!(
            accounts
                .provider_register(flow, registration("applicant"), false)
                .await
                .is_err()
        );
        assert!(
            db.get()
                .await?
                .client()
                .query_opt("SELECT FROM users WHERE email=$1", &[&EMAIL])
                .await?
                .is_none()
        );
        let (signup, destination) = accounts.provider_register(flow, input, true).await.unwrap();
        assert_eq!(destination, "/");
        assert!(signup.user.state.is_waitlisted());
        assert!(signup.user.verified_at.is_some());
        let session = db.get().await?.get_session(&signup.token).await?;
        assert_eq!(
            accounts.signup_answer(&session).await.unwrap().answer,
            "rain"
        );
        assert!(
            accounts
                .provider_register(flow, registration("other"), true)
                .await
                .is_err()
        );
        let db = db.get().await?;
        let row = db
            .client()
            .query_one(
                "SELECT kind, issuance_method, authenticated_at IS NULL,
             EXISTS(SELECT FROM password_credentials WHERE user_id=u.id),
             EXISTS(SELECT FROM recovery_codes WHERE user_id=u.id AND digest=$2),
             EXISTS(SELECT FROM external_identities WHERE user_id=u.id AND subject='101')
             FROM users u JOIN sessions s ON s.user_id=u.id WHERE u.id=$1",
                &[&signup.user.id.0, &hash_secret(&codes[0])],
            )
            .await?;
        assert_eq!(row.get::<_, &str>(0), "person");
        assert_eq!(row.get::<_, &str>(1), "provider");
        assert!(row.get::<_, bool>(2));
        assert!(!row.get::<_, bool>(3));
        assert!(row.get::<_, bool>(4));
        assert!(row.get::<_, bool>(5));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn competing_registration_discards_pending_codes() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let accounts = Accounts::new(db.pool().clone(), Arc::new(DefaultAdapter), None);
        let flow = pending(&db, "102").await?;
        accounts.provider_contact(flow, EMAIL).await.unwrap();
        let link = mail(&db).await?;
        accounts.provider_verify(flow, &link.token).await.unwrap();
        db.get()
            .await?
            .add_user("winner", EMAIL, "two happy frogs")
            .await?;
        let result = accounts
            .provider_register(flow, registration("loser"), true)
            .await;
        assert!(matches!(result, Err(Error::Stale)));
        let partial = db
            .get()
            .await?
            .client()
            .query_opt(
                "SELECT FROM provider_flows WHERE id=$1
             UNION ALL SELECT FROM namespaces WHERE name='loser'",
                &[&flow.id],
            )
            .await?;
        assert!(partial.is_none());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn invite_survives_disabled_signup_and_username_conflict() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let accounts = Accounts::new(db.pool().clone(), Arc::new(DefaultAdapter), None);
        db.get().await?.set_waitlist_enabled(true).await?;
        let invite = db
            .get()
            .await?
            .create_invite(EMAIL, Duration::from_secs(600))
            .await?;
        let flow = pending(&db, "103").await?;
        accounts.provider_contact(flow, EMAIL).await.unwrap();
        let link = mail(&db).await?;
        accounts.provider_verify(flow, &link.token).await.unwrap();
        let invited = |username| {
            let mut input = registration(username);
            input.request.invite_token = Some(invite.clone());
            input
        };
        db.get()
            .await?
            .client()
            .execute(
                "UPDATE provider_controls SET signup=false WHERE provider='github'",
                &[],
            )
            .await?;
        assert!(
            accounts
                .provider_register(flow, invited("invited"), true)
                .await
                .is_err()
        );
        db.get()
            .await?
            .client()
            .execute(
                "UPDATE provider_controls SET signup=true WHERE provider='github'",
                &[],
            )
            .await?;
        assert!(
            accounts
                .provider_register(flow, invited(ALICE.username), true)
                .await
                .is_err()
        );
        assert_eq!(db.get().await?.peek_invite(&invite).await?, EMAIL);
        let (signup, _) = accounts
            .provider_register(flow, invited("invited"), true)
            .await
            .unwrap();
        assert!(!signup.user.state.is_waitlisted());
        assert!(signup.user.verified_at.is_some());
        assert!(db.get().await?.peek_invite(&invite).await.is_err());
        Ok(())
    })
    .await
}
