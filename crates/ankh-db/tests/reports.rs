//! Tests of the pinpoint store against a fresh Postgres database.

#[cfg(test)]
mod tests {
    //! These run against the local Postgres (`cargo xtask db start`).

    use std::{future::Future, time::Duration};

    use ankh_db::{
        AnkhDb, DeviceSession, Result,
        reports::{
            Error as StoreError, Inserted, NewPart, NewReport, TriageError, TriageEvent,
            TriageState, apply_triage, delete_report, get_report, get_report_view, insert_report,
            list_reports, report_manifest, report_parts, set_triage_note,
            test_support::with_fresh_db,
        },
        test_support::{FreshDb, FreshDbConfig},
    };
    use ankh_testdata::reports::{bundle, report_id};
    use pinpoint_types::Bundle;

    /// The email of the sender of the test bug reports.
    const EMAIL: &str = "sender@example.com";

    /// Adds the sender, and creates a device session.
    async fn sender(db: &mut AnkhDb) -> Result<DeviceSession> {
        db.add_user("sender", EMAIL, "password-1234").await?;
        let id = db.get_user_by_email(EMAIL).await?.id;
        Ok(db
            .create_device_session(
                id,
                "test",
                &ankh_db::DevicePlatform::Macos,
                Duration::from_secs(3600),
            )
            .await?
            .session)
    }

    /// Returns the store record of a deterministic bundle.
    fn new_report(bundle: &Bundle) -> NewReport {
        let manifest = bundle.manifest();
        let manifest_json = String::from_utf8(bundle.manifest_json()).unwrap();
        NewReport {
            id: manifest.report_id,
            kind: manifest.kind.as_str().into(),
            manifest_sha256: bundle.manifest_sha256(),
            manifest_json,
            bundle_size: bundle.encode().len() as u64,
            parts: bundle
                .parts()
                .map(|(entry, bytes)| NewPart {
                    part_id: entry.id.as_str().into(),
                    media_type: entry.media_type.clone(),
                    size: entry.size,
                    sha256: entry.sha256.clone(),
                    content: bytes.to_vec(),
                })
                .collect(),
        }
    }

    /// Runs a test on a fresh database with the pinpoint schema.
    async fn run<F, Fut>(test: F)
    where
        F: FnOnce(FreshDb) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        with_fresh_db(FreshDbConfig::default(), |_| async { Ok(()) }, test)
            .await
            .expect("the test database runs");
    }

    #[tokio::test]
    async fn the_bootstrap_records_the_schema_version() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            ankh_db::Migration::standalone(&[])
                .with_reports()
                .run(db.client_mut())
                .await?;
            let row = db
                .client()
                .query_one(
                    "SELECT max(version) FROM schema_migrations WHERE component='pinpoint'",
                    &[],
                )
                .await?;
            assert_eq!(row.get::<_, i32>(0), 2);
            // Omitting an installed module must not downgrade the ledger.
            assert!(
                ankh_db::Migration::standalone(&[])
                    .run(db.client_mut())
                    .await
                    .is_err()
            );
            let session = sender(&mut db).await?;
            let report = new_report(&bundle(1, 16));
            insert_report(db.client_mut(), &session, &report)
                .await
                .unwrap();
            ankh_db::Migration::standalone(&[])
                .with_reports()
                .run(db.client_mut())
                .await?;
            assert!(matches!(
                insert_report(db.client_mut(), &session, &report)
                    .await
                    .unwrap(),
                Inserted::Existing(_)
            ));
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn a_second_insert_of_a_report_id_keeps_the_first() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let session = sender(&mut db).await?;
            let report = new_report(&bundle(1, 16));
            let Inserted::Created(created) = insert_report(db.client_mut(), &session, &report)
                .await
                .unwrap()
            else {
                panic!("the first insert creates the report");
            };
            assert_eq!(created.triage, TriageState::New);
            assert_eq!(created.user_id, session.user_id);
            let retry = insert_report(db.client_mut(), &session, &report)
                .await
                .unwrap();
            assert_eq!(retry, Inserted::Existing(created));
            let parts = report_parts(db.client(), report.id).await.unwrap();
            assert_eq!(parts.len(), 4);
            assert_eq!(parts[3].part_id, "audit");
            let manifest = report_manifest(db.client(), report.id).await.unwrap();
            assert!(manifest.contains("ankh-testdata::reports"));
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn a_different_account_cannot_replay_the_same_bundle() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let first = sender(&mut db).await?;
            let report = new_report(&bundle(1, 16));
            insert_report(db.client_mut(), &first, &report)
                .await
                .unwrap();
            let email = "other@example.com";
            db.add_user("other", email, "password-1234").await?;
            let id = db.get_user_by_email(email).await?.id;
            let other = db
                .create_device_session(
                    id,
                    "other",
                    &ankh_db::DevicePlatform::Macos,
                    Duration::from_secs(3600),
                )
                .await?
                .session;
            assert!(matches!(
                insert_report(db.client_mut(), &other, &report).await,
                Err(StoreError::Conflict)
            ));
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn account_deletion_removes_reports_and_parts() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let session = sender(&mut db).await?;
            let report = new_report(&bundle(2, 0));
            insert_report(db.client_mut(), &session, &report)
                .await
                .unwrap();
            db.delete_user_by_id(session.user_id).await?;
            assert!(get_report(db.client(), report.id).await.unwrap().is_none());
            assert!(
                report_parts(db.client(), report.id)
                    .await
                    .unwrap()
                    .is_empty()
            );
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn triage_events_go_through_the_state_machine() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let session = sender(&mut db).await?;
            let report = new_report(&bundle(3, 0));
            insert_report(db.client_mut(), &session, &report)
                .await
                .unwrap();
            let next = apply_triage(db.client_mut(), report.id, TriageEvent::Triage)
                .await
                .unwrap();
            assert_eq!(next, TriageState::Triaged);
            let refused = apply_triage(db.client_mut(), report.id, TriageEvent::Triage).await;
            assert!(matches!(
                refused,
                Err(StoreError::Triage(TriageError::NotNew(
                    TriageState::Triaged
                )))
            ));
            let stored = get_report(db.client(), report.id).await.unwrap().unwrap();
            assert_eq!(stored.triage, TriageState::Triaged);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn the_list_pages_the_newest_first_and_filters_by_state() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let session = sender(&mut db).await?;
            let mut ids = Vec::new();
            for seed in 10..15 {
                let report = new_report(&bundle(seed, 0));
                insert_report(db.client_mut(), &session, &report)
                    .await
                    .unwrap();
                ids.push(report.id);
            }
            ids.reverse();
            apply_triage(db.client_mut(), ids[1], TriageEvent::Triage)
                .await
                .unwrap();

            let mut listed = Vec::new();
            let mut cursor = None;
            loop {
                let page = list_reports(db.client(), None, 2, cursor.as_deref())
                    .await
                    .unwrap();
                assert!(page.reports.len() <= 2);
                listed.extend(page.reports.iter().map(|view| view.report.id));
                assert!(
                    page.reports
                        .iter()
                        .all(|view| view.sender_email.as_deref() == Some(EMAIL))
                );
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            assert_eq!(listed, ids);

            let triaged = list_reports(db.client(), Some(TriageState::Triaged), 10, None)
                .await
                .unwrap();
            assert_eq!(triaged.reports.len(), 1);
            assert_eq!(triaged.reports[0].report.id, ids[1]);
            assert!(triaged.reports[0].report.triage_changed_at.is_some());
            assert_eq!(triaged.next_cursor, None);
            let new = list_reports(db.client(), Some(TriageState::New), 10, None)
                .await
                .unwrap();
            assert_eq!(new.reports.len(), 4);

            let refused = list_reports(db.client(), None, 2, Some("not-a-cursor")).await;
            assert!(matches!(refused, Err(StoreError::InvalidCursor(_))));
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn account_deletion_also_removes_the_admin_view() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let session = sender(&mut db).await?;
            let report = new_report(&bundle(20, 0));
            insert_report(db.client_mut(), &session, &report)
                .await
                .unwrap();
            let view = get_report_view(db.client(), report.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(view.sender_email.as_deref(), Some(EMAIL));
            db.delete_user_by_id(session.user_id).await?;
            assert!(
                get_report_view(db.client(), report.id)
                    .await
                    .unwrap()
                    .is_none()
            );
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn the_note_is_set_and_cleared() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let session = sender(&mut db).await?;
            let report = new_report(&bundle(21, 0));
            insert_report(db.client_mut(), &session, &report)
                .await
                .unwrap();
            set_triage_note(db.client(), report.id, Some("plans/x.md"))
                .await
                .unwrap();
            let stored = get_report(db.client(), report.id).await.unwrap().unwrap();
            assert_eq!(stored.triage_note.as_deref(), Some("plans/x.md"));
            set_triage_note(db.client(), report.id, None).await.unwrap();
            let stored = get_report(db.client(), report.id).await.unwrap().unwrap();
            assert_eq!(stored.triage_note, None);
            let missing = report_id(99);
            assert!(matches!(
                set_triage_note(db.client(), missing, Some("n")).await,
                Err(StoreError::ReportMissing(_))
            ));
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn deletion_cascades_to_the_report_parts() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let session = sender(&mut db).await?;
            let report = new_report(&bundle(22, 16));
            insert_report(db.client_mut(), &session, &report)
                .await
                .unwrap();
            assert_eq!(
                delete_report(db.client(), report.id).await.unwrap(),
                report.parts.len()
            );
            assert_eq!(get_report(db.client(), report.id).await.unwrap(), None);
            assert!(
                report_parts(db.client(), report.id)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(matches!(
                delete_report(db.client(), report.id).await,
                Err(StoreError::ReportMissing(_))
            ));
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn revocation_after_authentication_prevents_a_late_insert() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let session = sender(&mut db).await?;
            let report = new_report(&bundle(23, 8));
            db.client()
                .execute(
                    "UPDATE device_sessions SET revoked_at = now() WHERE id = $1",
                    &[&session.id.0],
                )
                .await?;
            let result = insert_report(db.client_mut(), &session, &report).await;
            assert!(matches!(result, Err(StoreError::InvalidDevice)));
            assert!(get_report(db.client(), report.id).await.unwrap().is_none());
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn invalid_part_rolls_back_the_whole_report() {
        run(|fresh| async move {
            let mut db = fresh.get().await?;
            let session = sender(&mut db).await?;
            let mut report = new_report(&bundle(24, 8));
            report.parts.last_mut().unwrap().content.clear();
            assert!(
                insert_report(db.client_mut(), &session, &report)
                    .await
                    .is_err()
            );
            assert!(get_report(db.client(), report.id).await.unwrap().is_none());
            assert!(
                report_parts(db.client(), report.id)
                    .await
                    .unwrap()
                    .is_empty()
            );
            Ok(())
        })
        .await;
    }
}
