//! Exercise transaction boundaries through the router.

use ankh_db::TokenKind;

use super::*;

/// A failure between the hash write and session deletion must preserve
/// recovery.
#[tokio::test]
async fn interrupted_reset_keeps_password_and_link() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let db = fresh.get().await?;
        let token = db
            .create_token(ALICE.email, TokenKind::PasswordReset, SESSION_TTL)
            .await?;
        db.client()
            .batch_execute(
                "CREATE FUNCTION interrupt() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'interrupted reset'; END $$;
             CREATE TRIGGER interrupt BEFORE DELETE ON sessions
             FOR EACH STATEMENT EXECUTE FUNCTION interrupt()",
            )
            .await?;
        drop(db);
        let response = harness
            .router()
            .oneshot(json_request(
                "/api/v1/auth/reset-password",
                &json!({"token": token, "new_password":"rainy garden window"}),
                None,
            ))
            .await
            .unwrap();
        let db = fresh.get().await?;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        db.verify_credentials(ALICE.email, ALICE.password).await?;
        db.peek_token(&token, TokenKind::PasswordReset).await?;
        Ok(())
    })
    .await
}

/// A late session insert failure must restore the invitation and free the name.
#[tokio::test]
async fn interrupted_signup_rolls_back_all_claims() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let db = fresh.get().await?;
        let email = "carol@example.com";
        let token = db.create_invite(email,SESSION_TTL).await?;
        db.client().batch_execute(
            "ALTER TABLE sessions ADD CHECK (false) NOT VALID"
        ).await?;
        drop(db);
        let response = harness.router().oneshot(json_request(
            "/api/v1/auth/signup",
            &json!({"username":"carol","email":email,"password":"autumn bird orchard","invite_token":token}),
            None,
        )).await.unwrap();
        let db = fresh.get().await?;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(db.get_user_by_email(email).await.is_err());
        assert!(db.client().query_opt("SELECT id FROM namespaces WHERE name='carol'", &[]).await?.is_none());
        assert_eq!(db.peek_invite(&token).await?,email);
        Ok(())
    }).await
}

/// Reject administrative deletion while the account owns an organization.
#[tokio::test]
async fn deletion_keeps_organization_owner() -> ankh_db::Result<()> {
    with_seeded_harness(|harness, fresh| async move {
        let token = admin_token(&harness).await;
        let db = fresh.get().await?;
        let owner = db.get_user_by_email(ALICE.email).await?;
        drop(db);
        let response = harness
            .router()
            .oneshot(empty_bearer_request(
                Method::DELETE,
                &format!("/admin/v1/users/{}", owner.id),
                &token,
            ))
            .await
            .unwrap();
        let db = fresh.get().await?;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        db.client()
            .query_one(
                "SELECT org_id FROM org_members WHERE user_id=$1 AND role='owner'",
                &[&owner.id.0],
            )
            .await?;
        Ok(())
    })
    .await
}
