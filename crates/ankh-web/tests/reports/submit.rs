//! Tests of the submit endpoint.

#[cfg(test)]
mod tests {

    use std::num::NonZeroU32;

    use ankh_db::reports;
    use ankh_testdata::reports::{binary_bytes, bundle, report_id, tampered};
    use ankh_web::reports::SubmitLimits;
    use axum::http::StatusCode;
    use pinpoint_types::api::{RefusalCode, SubmitReceipt, SubmitRefusal, submit_path};

    use crate::common::run;

    /// Parses a receipt.
    fn receipt(body: &[u8]) -> SubmitReceipt {
        serde_json::from_slice(body).expect("a receipt")
    }

    /// Parses the code of a refusal.
    fn refusal(body: &[u8]) -> RefusalCode {
        serde_json::from_slice::<SubmitRefusal>(body)
            .expect("a refusal")
            .code
    }

    #[tokio::test]
    async fn a_submit_stores_the_report_and_its_parts() {
        run(SubmitLimits::default(), |stack| async move {
            let bundle = bundle(1, 100_000);
            let (status, body) = stack.submit(&bundle).await;
            assert_eq!(status, StatusCode::CREATED);
            let receipt = receipt(&body);
            assert_eq!(receipt.report_id, report_id(1));
            assert_eq!(receipt.manifest_sha256, bundle.manifest_sha256());
            assert_eq!(stack.report_count().await?, 1);
            assert_eq!(stack.part_count().await?, 4);
            let db = stack.pool.get().await?;
            let stored = reports::get_report(db.client(), report_id(1))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.user_id, stack.user);
            assert_eq!(stored.sender_label, "macos");
            assert_eq!(stored.bundle_size, bundle.encode().len() as u64);
            let parts = reports::report_parts(db.client(), report_id(1))
                .await
                .unwrap();
            let audit = reports::part_content(db.client(), report_id(1), &parts[3].part_id)
                .await
                .unwrap()
                .unwrap()
                .1;
            assert_eq!(audit, binary_bytes(100_000));
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn a_retry_with_the_same_key_returns_the_first_receipt() {
        run(SubmitLimits::default(), |stack| async move {
            let bundle = bundle(2, 1000);
            let (status, first) = stack.submit(&bundle).await;
            assert_eq!(status, StatusCode::CREATED);
            let (status, second) = stack.submit(&bundle).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(receipt(&second), receipt(&first));
            assert_eq!(stack.report_count().await?, 1);
            assert_eq!(stack.part_count().await?, 4);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn another_bundle_under_a_used_key_conflicts() {
        run(SubmitLimits::default(), |stack| async move {
            let (status, _) = stack.submit(&bundle(3, 0)).await;
            assert_eq!(status, StatusCode::CREATED);
            let other = bundle(3, 10);
            let (status, body) = stack.submit(&other).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(refusal(&body), RefusalCode::KeyConflict);
            assert_eq!(stack.report_count().await?, 1);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn a_changed_part_is_refused_and_leaves_nothing() {
        run(SubmitLimits::default(), |stack| async move {
            let bundle = bundle(4, 5000);
            let (status, body) = stack
                .put(&submit_path(report_id(4)), tampered(&bundle))
                .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(refusal(&body), RefusalCode::PartMismatch);
            assert_eq!(stack.report_count().await?, 0);
            assert_eq!(stack.part_count().await?, 0);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn malformed_and_truncated_bundles_are_refused() {
        run(SubmitLimits::default(), |stack| async move {
            let bytes = bundle(5, 5000).encode();
            let (status, body) = stack
                .put(
                    &submit_path(report_id(5)),
                    bytes[..bytes.len() - 10].to_vec(),
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(refusal(&body), RefusalCode::Malformed);
            let mut extended = bytes.clone();
            extended.push(0);
            let (status, body) = stack.put(&submit_path(report_id(5)), extended).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(refusal(&body), RefusalCode::Malformed);
            let (status, body) = stack.put(&submit_path(report_id(6)), bytes).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(refusal(&body), RefusalCode::ReportIdMismatch);
            let (status, _) = stack
                .put(&submit_path(report_id(5)), b"not a bundle".to_vec())
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(stack.report_count().await?, 0);
            assert_eq!(stack.part_count().await?, 0);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn an_expired_device_session_is_refused() {
        run(SubmitLimits::default(), |stack| async move {
            let db = stack.pool.get().await?;
            db.client()
                .execute(
                    "UPDATE device_sessions SET expires_at = now() - interval '1 minute'",
                    &[],
                )
                .await?;
            drop(db);
            let (status, _) = stack.submit(&bundle(7, 0)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(stack.report_count().await?, 0);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn the_rate_limit_refuses_a_new_report_but_not_a_retry() {
        let limits = SubmitLimits {
            per_user_per_hour: NonZeroU32::new(1).unwrap(),
            ..SubmitLimits::default()
        };
        run(limits, |stack| async move {
            let (status, _) = stack.submit(&bundle(8, 0)).await;
            assert_eq!(status, StatusCode::CREATED);
            let (status, body) = stack.submit(&bundle(9, 0)).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(refusal(&body), RefusalCode::RateLimited);
            let (status, _) = stack.submit(&bundle(8, 0)).await;
            assert_eq!(status, StatusCode::OK);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn a_bundle_over_the_upload_limit_is_refused() {
        let limits = SubmitLimits {
            upload_limit: 4096,
            ..SubmitLimits::default()
        };
        run(limits, |stack| async move {
            let (status, body) = stack.submit(&bundle(10, 8192)).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(refusal(&body), RefusalCode::TooLarge);
            assert_eq!(stack.part_count().await?, 0);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn the_deletion_of_a_sender_removes_the_report_and_bytes() {
        run(SubmitLimits::default(), |stack| async move {
            let (status, _) = stack.submit(&bundle(11, 0)).await;
            assert_eq!(status, StatusCode::CREATED);
            let mut db = stack.pool.get().await?;
            db.delete_user_by_id(stack.user).await?;
            assert!(
                reports::get_report(db.client(), report_id(11))
                    .await
                    .unwrap()
                    .is_none()
            );
            drop(db);
            assert_eq!(stack.part_count().await?, 0);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn description_only_and_screenshot_reports_round_trip() {
        use std::collections::BTreeMap;

        use base64::{Engine, engine::general_purpose::STANDARD};
        use pinpoint_types::{Author, BundleBuilder, Consent, KindId, Part, PartId};
        // One transparent pixel.
        let png = STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII=").unwrap();
        run(SubmitLimits::default(), |stack| async move {
            for index in [12, 13] {
                let mut builder =
                    BundleBuilder::new(report_id(index), KindId::new("app_bug"), Author::Person)
                        .part(Part {
                            id: PartId::new("text"),
                            title: "Description".into(),
                            media_type: "text/plain".into(),
                            consent: Consent::Required,
                            redactions: BTreeMap::new(),
                            bytes: b"The window closed".to_vec(),
                        });
                if index == 13 {
                    builder = builder.part(Part {
                        id: PartId::new("screenshot"),
                        title: "Screenshot".into(),
                        media_type: "image/png".into(),
                        consent: Consent::SelectedUnredacted,
                        redactions: BTreeMap::new(),
                        bytes: png.clone(),
                    });
                }
                let report = builder.build().unwrap();
                assert_eq!(stack.submit(&report).await.0, StatusCode::CREATED);
                let db = stack.pool.get().await?;
                for (entry, bytes) in report.parts() {
                    let (mime, stored) =
                        reports::part_content(db.client(), report_id(index), entry.id.as_str())
                            .await
                            .unwrap()
                            .unwrap();
                    assert_eq!(stored, bytes);
                    assert_eq!(mime, entry.media_type);
                }
            }
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn concurrent_identical_uploads_use_one_quota_slot() {
        let limits = SubmitLimits {
            total_per_hour: NonZeroU32::new(1).unwrap(),
            ..SubmitLimits::default()
        };
        run(limits, |stack| async move {
            let report = bundle(16, 100);
            let (left, right) = tokio::join!(stack.submit(&report), stack.submit(&report));
            let mut statuses = [left.0, right.0];
            statuses.sort();
            assert_eq!(statuses, [StatusCode::OK, StatusCode::CREATED]);
            assert_eq!(receipt(&left.1), receipt(&right.1));
            assert_eq!(
                stack.submit(&bundle(17, 100)).await.0,
                StatusCode::TOO_MANY_REQUESTS
            );
            assert_eq!(stack.report_count().await?, 1);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn concurrent_writers_cannot_replay_a_different_manifest() {
        run(SubmitLimits::default(), |stack| async move {
            let first = bundle(14, 10);
            let second = bundle(14, 11);
            let (left, right) = tokio::join!(stack.submit(&first), stack.submit(&second));
            let mut statuses = [left.0, right.0];
            statuses.sort();
            assert_eq!(statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);
            assert_eq!(stack.report_count().await?, 1);
            assert_eq!(stack.part_count().await?, 4);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn the_hard_limit_includes_the_manifest_and_applies_to_replays() {
        use pinpoint_types::api::UPLOAD_LIMIT;
        let limits = SubmitLimits {
            upload_limit: u64::MAX,
            ..SubmitLimits::default()
        };
        run(limits, |stack| async move {
            let report = bundle(15, 1);
            assert_eq!(stack.submit(&report).await.0, StatusCode::CREATED);
            let path = submit_path(report_id(15));
            let mut bytes = report.encode();
            bytes.resize(UPLOAD_LIMIT as usize + 1, 0);
            assert_eq!(
                stack.put(&path, bytes).await.0,
                StatusCode::PAYLOAD_TOO_LARGE
            );
            assert_eq!(
                stack.put(&path, tampered(&report)).await.0,
                StatusCode::UNPROCESSABLE_ENTITY
            );
            assert_eq!(stack.report_count().await?, 1);
            Ok(())
        })
        .await;
    }
}
