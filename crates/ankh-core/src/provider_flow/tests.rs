//! End-to-end exchanges using real Postgres and disposable loopback servers.

use std::{collections::HashMap, sync::Arc};

use ankh_db::{
    Session, create_pg_pool_with_max_size_and_config,
    test_support::{FreshDb, default_postgres_port, with_fresh_db},
};
use ankh_testdata::{ALICE, BOB, seed_identities};
use reqwest::{Client, Url, header::LOCATION, redirect::Policy};
use uuid::Uuid;

use super::{Accounts, Outcome, Start, consume_revocation, valid_destination};
use crate::{
    DefaultAdapter,
    provider_adapter::{Adapter, fixtures::Fixture},
};

/// Enable the two test clients only inside a disposable product database.
async fn setup(db: &FreshDb) -> (Accounts, Session) {
    db.get().await.unwrap().client().execute(
        "UPDATE provider_controls SET sign_in=true,link=true,signup=true WHERE provider<>'password'",
        &[],
    ).await.unwrap();
    let service = Accounts::new(db.pool().clone(), Arc::new(DefaultAdapter), None);
    let login = service
        .authenticate(ALICE.username, ALICE.password)
        .await
        .unwrap();
    let session = db
        .get()
        .await
        .unwrap()
        .get_session(&login.token)
        .await
        .unwrap();
    (service, session)
}

/// Use another physical connection for races against the one-slot test pool.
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

/// Stop at the redirect and deliver its code to the same adapter.
async fn authorize(start: &Start) -> (String, String) {
    let response = Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap()
        .get(&start.authorize_url)
        .send()
        .await
        .unwrap();
    let callback = Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap();
    let fields: HashMap<_, _> = callback.query_pairs().into_owned().collect();
    (fields["state"].clone(), fields["code"].clone())
}

/// Exchange a provider link, leaving it pending for final account confirmation.
async fn link(service: &Accounts, client: &Adapter, session: &Session) -> Start {
    let start = service
        .provider_start(client, Some(session), "link", "/settings", None, None)
        .await
        .unwrap();
    let (state, code) = authorize(&start).await;
    let result = service
        .provider_callback(client, Some(session), &state, &start.binding, Some(&code))
        .await
        .unwrap();
    assert!(matches!(result.outcome, Outcome::Pending { .. }));
    start
}

#[test]
fn rejects_external_and_unrecognized_destinations() {
    for input in [
        "//site.example",
        "/settings?next=/",
        "/authorize-device#fragment",
        "/authorize-device?key=\n",
        "/accept-org-invite?raw=123",
    ] {
        assert!(!valid_destination(input));
    }
    assert!(valid_destination("/authorize-device?request=xyz"));
}

#[tokio::test]
async fn redirect_requires_original_client_browser_and_session() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let (service, session) = setup(&db).await;
        let server = Fixture::start().await;
        let client = server.adapter("github", "http://127.0.0.1:52700");
        let other = server.adapter("github", "http://127.0.0.1:52800");
        let google = server.adapter("google", "http://127.0.0.1:52700");
        let start = service
            .provider_start(&client, Some(&session), "link", "/", None, None)
            .await
            .unwrap();
        let (state, code) = authorize(&start).await;
        let callback = |adapter, login, binding| {
            service.provider_callback(adapter, login, &state, binding, Some(&code))
        };
        assert!(
            callback(&other, Some(&session), &start.binding)
                .await
                .is_err()
        );
        assert!(
            callback(&google, Some(&session), &start.binding)
                .await
                .is_err()
        );
        assert!(callback(&client, None, &start.binding).await.is_err());
        assert!(callback(&client, Some(&session), "other").await.is_err());
        let other_service = peer(&db);
        let (a, b) = tokio::join!(
            callback(&client, Some(&session), &start.binding),
            other_service.provider_callback(
                &client,
                Some(&session),
                &state,
                &start.binding,
                Some(&code)
            )
        );
        assert_ne!(a.is_ok(), b.is_ok());
        assert!(
            service
                .pending_provider(start.id, "other", Some(&session))
                .await
                .is_err()
        );
        assert!(
            service
                .pending_provider(start.id, &start.binding, None)
                .await
                .is_err()
        );
        assert!(
            service
                .pending_provider(start.id, &start.binding, Some(&session))
                .await
                .is_ok()
        );
        assert!(
            service
                .complete_link(&other, &session, start.id, &start.binding, None)
                .await
                .is_err()
        );
        db.get()
            .await?
            .client()
            .execute(
                "UPDATE provider_controls SET link=false WHERE provider='github'",
                &[],
            )
            .await?;
        assert!(
            service
                .complete_link(&client, &session, start.id, &start.binding, None)
                .await
                .is_err()
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn only_selected_link_survives_rotation_and_login_has_no_general_proof() -> ankh_db::Result<()>
{
    with_fresh_db(seed_identities, rotate_and_login).await
}

/// Refresh one link and sign in through the durable subject after a rename.
async fn rotate_and_login(db: FreshDb) -> ankh_db::Result<()> {
    let (service, session) = setup(&db).await;
    let server = Fixture::start().await;
    let client = server.adapter("github", "http://127.0.0.1:52700");
    let a = link(&service, &client, &session).await;
    let b = link(&service, &client, &session).await;
    db.get().await?.client().execute(
            "UPDATE sessions SET authenticated_at=clock_timestamp()-interval '6 minutes' WHERE id=$1",
            &[&session.id.0],
        ).await?;
    assert!(
        service
            .complete_link(&client, &session, a.id, &a.binding, None)
            .await
            .is_err()
    );
    let cookie = service
        .reauthenticate_link(&session, ALICE.password, Some((a.id, &a.binding)))
        .await
        .unwrap();
    let fresh = db.get().await?.get_session(&cookie).await?;
    assert!(
        service
            .complete_link(&client, &session, a.id, &a.binding, None)
            .await
            .is_err()
    );
    assert!(
        service
            .complete_link(&client, &fresh, b.id, &b.binding, None)
            .await
            .is_err()
    );
    service
        .complete_link(&client, &fresh, a.id, &a.binding, None)
        .await
        .unwrap();
    assert!(
        service
            .complete_link(&client, &fresh, a.id, &a.binding, None)
            .await
            .is_err()
    );

    server.set_user("12345", Some("renamed@example.test"), "renamed");
    returning_login(&db, &service, &client, &session).await
}

/// Check the original address and limited session proof after a rename.
async fn returning_login(
    db: &FreshDb,
    service: &Accounts,
    client: &Adapter,
    session: &Session,
) -> ankh_db::Result<()> {
    let start = service
        .provider_start(client, None, "signup", "/", None, None)
        .await
        .unwrap();
    let (state, code) = authorize(&start).await;
    let result = service
        .provider_callback(client, None, &state, &start.binding, Some(&code))
        .await
        .unwrap();
    let Outcome::Login(login) = result.outcome else {
        panic!("returning login expected")
    };
    assert_eq!(login.user.id, session.user_id);
    assert_eq!(login.user.email, session.email);
    let signed_in = db.get().await?.get_session(&login.token).await?;
    let db = db.get().await?;
    let sql = "SELECT authenticated_at IS NULL AND authenticated_revision IS NULL FROM sessions WHERE id=$1";
    let row = db.client().query_one(sql, &[&signed_in.id.0]).await?;
    assert!(row.get::<_, bool>(0));
    Ok(())
}

#[tokio::test]
async fn revocation_is_bound_to_one_target_and_one_use() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let (service, session) = setup(&db).await;
        let server = Fixture::start().await;
        let client = server.adapter("github", "http://127.0.0.1:52700");
        let a = link(&service, &client, &session).await;
        service
            .complete_link(&client, &session, a.id, &a.binding, None)
            .await
            .unwrap();
        let start = service
            .provider_start(
                &client,
                Some(&session),
                "revoke",
                "/settings",
                Some("all"),
                None,
            )
            .await
            .unwrap();
        let (state, code) = authorize(&start).await;
        service
            .provider_callback(&client, Some(&session), &state, &start.binding, Some(&code))
            .await
            .unwrap();
        let mut db = db.get().await?;
        let tx = db.client_mut().transaction().await?;
        let other = format!("web:{}", session.id.0);
        assert!(
            consume_revocation(&tx, &session, start.id, &start.binding, &other)
                .await
                .is_err()
        );
        consume_revocation(&tx, &session, start.id, &start.binding, "all")
            .await
            .unwrap();
        assert!(
            consume_revocation(&tx, &session, start.id, &start.binding, "all")
                .await
                .is_err()
        );
        tx.commit().await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn cancelled_expired_or_revised_flow_cannot_complete() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let (service, session) = setup(&db).await;
        let server = Fixture::start().await;
        let client = server.adapter("google", "http://127.0.0.1:52700");
        let start = service
            .provider_start(&client, None, "signup", "/", None, None)
            .await
            .unwrap();
        let (state, code) = authorize(&start).await;
        assert!(
            service
                .provider_callback(&client, None, &state, &start.binding, None)
                .await
                .is_err()
        );
        assert!(
            service
                .provider_callback(&client, None, &state, &start.binding, Some(&code))
                .await
                .is_err()
        );
        let expired = link(&service, &client, &session).await;
        db.get()
            .await?
            .client()
            .execute(
                "UPDATE provider_flows SET expires_at=clock_timestamp() WHERE id=$1",
                &[&expired.id],
            )
            .await?;
        assert!(
            service
                .complete_link(&client, &session, expired.id, &expired.binding, None)
                .await
                .is_err()
        );
        let revised = link(&service, &client, &session).await;
        db.get()
            .await?
            .client()
            .execute(
                "UPDATE users SET credential_revision=credential_revision+1 WHERE id=$1",
                &[&session.user_id.0],
            )
            .await?;
        assert!(
            service
                .reauthenticate_link(
                    &session,
                    ALICE.password,
                    Some((revised.id, &revised.binding))
                )
                .await
                .is_err()
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn competing_accounts_cannot_both_claim_one_subject() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let (service, alice) = setup(&db).await;
        let other = peer(&db);
        let auth = other.authenticate(BOB.email, BOB.password).await.unwrap();
        let bob = db.get().await?.get_session(&auth.token).await?;
        let server = Fixture::start().await;
        let client = server.adapter("github", "http://127.0.0.1:52700");
        let a = link(&service, &client, &alice).await;
        let b = link(&other, &client, &bob).await;
        let (first, second) = tokio::join!(
            service.complete_link(&client, &alice, a.id, &a.binding, None),
            other.complete_link(&client, &bob, b.id, &b.binding, None)
        );
        assert_ne!(first.is_ok(), second.is_ok());
        let expected = if first.is_ok() {
            alice.user_id
        } else {
            bob.user_id
        };
        let row = db.get().await?.client().query_one(
            "SELECT user_id FROM external_identities WHERE authority='github' AND subject='12345'",
            &[],
        ).await?;
        assert_eq!(row.get::<_, Uuid>(0), expected.0);
        Ok(())
    })
    .await
}
