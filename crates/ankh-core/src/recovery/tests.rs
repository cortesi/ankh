//! PostgreSQL proofs of reservation, replacement and recovery behavior.

use std::sync::Arc;

use ankh_db::{
    DevicePlatform, Session, UserId, create_pg_pool_with_max_size_and_config, hash_secret,
    test_support::{FreshDb, default_postgres_port, with_fresh_db},
};
use ankh_testdata::{ALICE, SESSION_TTL, seed_identities};
use tokio::join;

use super::{CODE_COUNT, consume};
use crate::{Accounts, DefaultAdapter, Error};

/// Password used only after a successful recovery.
const NEW_PASSWORD: &str = "distant maple paper";

/// A signed-in person with an acknowledged recovery set.
async fn setup(db: &FreshDb) -> (Accounts, Session, Vec<String>) {
    let accounts = Accounts::new(db.pool().clone(), Arc::new(DefaultAdapter), None);
    let login = accounts
        .authenticate(ALICE.email, ALICE.password)
        .await
        .unwrap();
    let session = db
        .get()
        .await
        .unwrap()
        .get_session(&login.token)
        .await
        .unwrap();
    let (set, codes) = accounts.prepare_recovery_codes(&session).await.unwrap();
    assert_eq!(codes.len(), CODE_COUNT);
    accounts
        .confirm_recovery_codes(&session, &set, None, true)
        .await
        .unwrap();
    (accounts, session, codes)
}

/// Count only committed notices.
async fn notices(db: &FreshDb, id: UserId) -> i64 {
    db.get()
        .await
        .unwrap()
        .client()
        .query_one(
            "SELECT count(*) FROM worker_jobs WHERE kind='security_notice' AND target=$1",
            &[&id.0],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn last_code_can_only_replace_or_recover() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let (accounts, session, codes) = setup(&db).await;
        let id = session.user_id;
        let last = &codes[0];
        db.get()
            .await?
            .client()
            .execute(
                "DELETE FROM recovery_codes WHERE user_id=$1 AND digest<>$2",
                &[&id.0, &hash_secret(last)],
            )
            .await?;
        {
            let mut connection = db.get().await?;
            let tx = connection.client_mut().transaction().await?;
            assert!(matches!(
                consume(&tx, id, last, false).await,
                Err(Error::LastCode)
            ));
            tx.rollback().await?;
        }
        let (old, _) = accounts.prepare_recovery_codes(&session).await.unwrap();
        let (current, replacement) = accounts.prepare_recovery_codes(&session).await.unwrap();
        assert!(
            accounts
                .confirm_recovery_codes(&session, &old, Some(last), true)
                .await
                .is_err()
        );
        assert!(
            accounts
                .confirm_recovery_codes(&session, &current, Some(last), false)
                .await
                .is_err()
        );
        assert!(
            accounts
                .start_recovery(ALICE.email, &replacement[0])
                .await
                .is_err()
        );
        accounts
            .confirm_recovery_codes(&session, &current, Some(last), true)
            .await
            .unwrap();
        assert!(accounts.start_recovery(ALICE.email, last).await.is_err());
        accounts
            .start_recovery(ALICE.email, &replacement[0])
            .await
            .unwrap();
        Ok(())
    })
    .await
}

#[tokio::test]
async fn reservation_serializes_and_releases_on_cancel_and_expiry() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let (accounts, session, codes) = setup(&db).await;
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
        let peer = Accounts::new(pool, Arc::new(DefaultAdapter), None);
        let (one, two) = join!(
            accounts.start_recovery(ALICE.username, &codes[0]),
            peer.start_recovery(ALICE.email, &codes[0])
        );
        assert_ne!(one.is_ok(), two.is_ok());
        let first = one.or(two).unwrap();
        assert!(db.get().await?.get_session(&first.ticket).await.is_err());
        let (set, _) = accounts.prepare_recovery_codes(&session).await.unwrap();
        assert!(matches!(
            accounts
                .confirm_recovery_codes(&session, &set, Some(&codes[0]), true)
                .await,
            Err(Error::Token)
        ));
        accounts.cancel_recovery(&first.ticket).await.unwrap();
        let next = accounts
            .start_recovery(ALICE.email, &codes[0])
            .await
            .unwrap();
        db.get()
            .await?
            .client()
            .execute(
                "UPDATE recovery_tickets SET expires_at=now() WHERE user_id=$1",
                &[&session.user_id.0],
            )
            .await?;
        assert!(matches!(
            accounts
                .complete_recovery(&next.ticket, NEW_PASSWORD, &[], true)
                .await,
            Err(Error::Token)
        ));
        accounts
            .start_recovery(ALICE.email, &codes[0])
            .await
            .unwrap();
        Ok(())
    })
    .await
}

#[tokio::test]
async fn invalid_codes_count_across_aliases() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let (accounts, _, codes) = setup(&db).await;
        for who in [
            "missing",
            ALICE.email,
            ALICE.username,
            ALICE.email,
            ALICE.email,
            ALICE.username,
        ] {
            assert!(matches!(
                accounts.start_recovery(who, "invalid").await,
                Err(Error::Token)
            ));
        }
        assert!(matches!(
            accounts.start_recovery(ALICE.username, &codes[0]).await,
            Err(Error::Token)
        ));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn recovery_is_atomic_and_requires_no_provider() -> ankh_db::Result<()> {
    with_fresh_db(seed_identities, |db| async move {
        let (accounts, session, codes) = setup(&db).await;
        let id = session.user_id;
        let device = db
            .get()
            .await?
            .create_device_session(id, "work", &DevicePlatform::Macos, SESSION_TTL)
            .await?;
        let before = notices(&db, id).await;
        db.get()
            .await?
            .client()
            .execute(
                "INSERT INTO external_identities(user_id,authority,subject)
             VALUES ($1,'google','one'),($1,'github','123')",
                &[&id.0],
            )
            .await?;
        let start = accounts
            .start_recovery(ALICE.email, &codes[0])
            .await
            .unwrap();
        assert_eq!(start.providers, ["github", "google"]);
        assert!(
            accounts
                .complete_recovery(&start.ticket, NEW_PASSWORD, &[], false)
                .await
                .is_err()
        );
        assert!(matches!(
            accounts
                .complete_recovery(&start.ticket, NEW_PASSWORD, &["unknown".into()], true)
                .await,
            Err(Error::Stale)
        ));
        assert_eq!(notices(&db, id).await, before);
        let old = accounts
            .authenticate(ALICE.email, ALICE.password)
            .await
            .unwrap();
        let (new, revoked) = accounts
            .complete_recovery(&start.ticket, NEW_PASSWORD, &["google".into()], true)
            .await
            .unwrap();
        assert_eq!(revoked.session_ids, [device.session.id]);
        assert_eq!(notices(&db, id).await, before + 1);
        assert!(db.get().await?.get_session(&old.token).await.is_err());
        assert_eq!(db.get().await?.get_session(&new.token).await?.user_id, id);
        accounts
            .authenticate(ALICE.email, NEW_PASSWORD)
            .await
            .unwrap();
        assert!(
            accounts
                .complete_recovery(&start.ticket, NEW_PASSWORD, &[], true)
                .await
                .is_err()
        );
        assert!(
            accounts
                .start_recovery(ALICE.email, &codes[1])
                .await
                .is_err()
        );
        let retry = accounts
            .start_recovery(ALICE.email, &start.codes[1])
            .await
            .unwrap();
        assert_eq!(retry.providers, ["github"]);
        Ok(())
    })
    .await
}
