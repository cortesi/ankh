//! Tests of the admin routes of triage.

#[cfg(test)]
mod tests {
    use ankh_testdata::reports::{binary_bytes, bundle, report_id};
    use ankh_web::reports::SubmitLimits;
    use axum::http::{Method, StatusCode, header};
    use pinpoint_types::admin::{
        BugReportDetail, DeleteResponse, LIST_ROUTE, ListBugReportsResponse, NoteResponse,
        TriageResponse, TriageState, note_path, part_path, report_path, triage_path,
    };
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use crate::common::{Answer, EMAIL, Stack, run};

    /// Parses a JSON body.
    fn parse<T: DeserializeOwned>(answer: &Answer) -> T {
        serde_json::from_slice(&answer.body).expect("a JSON body")
    }

    /// Returns the error code of an error body of the Ankh admin API.
    fn code(answer: &Answer) -> String {
        let body: Value = parse(answer);
        body["error"]["code"]
            .as_str()
            .expect("an error code")
            .to_owned()
    }

    /// Sends an admin request with the token of the sysadmin.
    async fn admin(stack: &Stack, method: Method, path: &str, json: Option<Value>) -> Answer {
        stack
            .admin(method, path, Some(&stack.admin_token), json)
            .await
    }

    /// Sends a triage event.
    async fn event(stack: &Stack, index: u16, event: &str) -> Answer {
        admin(
            stack,
            Method::POST,
            &triage_path(report_id(index)),
            Some(json!({ "event": event })),
        )
        .await
    }

    /// Submits the deterministic bug report of `index`.
    async fn submit(stack: &Stack, index: u16, binary_size: usize) {
        let (status, _) = stack.submit(&bundle(index, binary_size)).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn each_route_refuses_a_request_without_a_sysadmin_token() {
        run(SubmitLimits::default(), |stack| async move {
            submit(&stack, 1, 0).await;
            let id = report_id(1);
            let routes = [
                (Method::GET, LIST_ROUTE.to_owned(), None),
                (Method::GET, report_path(id), None),
                (Method::GET, part_path(id, "text"), None),
                (
                    Method::POST,
                    triage_path(id),
                    Some(json!({"event": "triage"})),
                ),
                (Method::PUT, note_path(id), Some(json!({"note": "n"}))),
                (Method::DELETE, report_path(id), None),
            ];
            let device_token = stack.token.clone();
            for (method, path, body) in routes {
                for token in [None, Some(device_token.as_str()), Some("wrong")] {
                    let answer = stack
                        .admin(method.clone(), &path, token, body.clone())
                        .await;
                    assert_eq!(
                        answer.status,
                        StatusCode::UNAUTHORIZED,
                        "{method} {path} with {token:?}"
                    );
                }
            }
            assert_eq!(stack.report_count().await?, 1);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn the_list_pages_by_state_with_the_sender() {
        run(SubmitLimits::default(), |stack| async move {
            for index in 1..=3 {
                submit(&stack, index, 0).await;
            }
            assert_eq!(event(&stack, 2, "triage").await.status, StatusCode::OK);

            let first = admin(&stack, Method::GET, &format!("{LIST_ROUTE}?limit=2"), None).await;
            assert_eq!(first.status, StatusCode::OK);
            let first: ListBugReportsResponse = parse(&first);
            assert_eq!(first.bug_reports.len(), 2);
            assert_eq!(first.bug_reports[0].report_id, report_id(3));
            assert_eq!(first.bug_reports[0].sender.email.as_deref(), Some(EMAIL));
            assert_eq!(first.bug_reports[0].sender.label, "macos");
            let cursor = first.next_cursor.expect("a next page");
            let second = admin(
                &stack,
                Method::GET,
                &format!("{LIST_ROUTE}?limit=2&cursor={cursor}"),
                None,
            )
            .await;
            let second: ListBugReportsResponse = parse(&second);
            assert_eq!(second.bug_reports.len(), 1);
            assert_eq!(second.bug_reports[0].report_id, report_id(1));
            assert_eq!(second.next_cursor, None);

            let triaged = admin(
                &stack,
                Method::GET,
                &format!("{LIST_ROUTE}?state=triaged"),
                None,
            )
            .await;
            let triaged: ListBugReportsResponse = parse(&triaged);
            assert_eq!(triaged.bug_reports.len(), 1);
            assert_eq!(triaged.bug_reports[0].report_id, report_id(2));
            assert_eq!(triaged.bug_reports[0].triage, TriageState::Triaged);

            for bad in ["?state=open", "?cursor=nope", "?limit=x"] {
                let answer = admin(&stack, Method::GET, &format!("{LIST_ROUTE}{bad}"), None).await;
                assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{bad}");
                assert_eq!(code(&answer), "bad_request");
            }
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn a_read_shows_the_manifest_the_parts_and_the_sender() {
        run(SubmitLimits::default(), |stack| async move {
            submit(&stack, 4, 64).await;
            let answer = admin(&stack, Method::GET, &report_path(report_id(4)), None).await;
            assert_eq!(answer.status, StatusCode::OK);
            let detail: BugReportDetail = parse(&answer);
            let sent = bundle(4, 64);
            assert_eq!(detail.manifest, *sent.manifest());
            assert_eq!(detail.manifest_sha256, sent.manifest_sha256());
            assert_eq!(detail.triage, TriageState::New);
            assert_eq!(detail.triage_note, None);
            assert_eq!(detail.sender.email.as_deref(), Some(EMAIL));
            let ids: Vec<&str> = detail.parts.iter().map(|p| p.part_id.as_str()).collect();
            let expected: Vec<&str> = sent
                .manifest()
                .parts
                .iter()
                .map(|p| p.id.as_str())
                .collect();
            assert_eq!(ids, expected);

            let mut db = stack.pool.get().await?;
            db.delete_user_by_id(stack.user).await?;
            drop(db);
            let answer = admin(&stack, Method::GET, &report_path(report_id(4)), None).await;
            assert_eq!(answer.status, StatusCode::NOT_FOUND);

            let missing = admin(&stack, Method::GET, &report_path(report_id(99)), None).await;
            assert_eq!(missing.status, StatusCode::NOT_FOUND);
            assert_eq!(code(&missing), "not_found");
            let bad = admin(&stack, Method::GET, &format!("{LIST_ROUTE}/x"), None).await;
            assert_eq!(bad.status, StatusCode::BAD_REQUEST);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn a_part_read_returns_its_bytes_and_media_type() {
        run(SubmitLimits::default(), |stack| async move {
            submit(&stack, 5, 1000).await;
            let sent = bundle(5, 1000);
            let audit = sent
                .manifest()
                .parts
                .iter()
                .find(|entry| entry.id.as_str() == "audit")
                .expect("an audit part");
            let answer = admin(&stack, Method::GET, &part_path(report_id(5), "audit"), None).await;
            assert_eq!(answer.status, StatusCode::OK);
            assert_eq!(answer.body, binary_bytes(1000));
            assert_eq!(
                answer.headers[header::CONTENT_TYPE].to_str().unwrap(),
                audit.media_type
            );
            assert_eq!(
                answer.headers[header::X_CONTENT_TYPE_OPTIONS]
                    .to_str()
                    .unwrap(),
                "nosniff"
            );
            for path in [
                part_path(report_id(5), "nope"),
                part_path(report_id(99), "audit"),
            ] {
                let answer = admin(&stack, Method::GET, &path, None).await;
                assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
            }
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn triage_events_go_through_the_state_machine_and_refusals_are_typed() {
        run(SubmitLimits::default(), |stack| async move {
            submit(&stack, 6, 0).await;
            let steps = [
                ("reopen", StatusCode::CONFLICT, "not_archived"),
                ("triage", StatusCode::OK, "triaged"),
                ("triage", StatusCode::CONFLICT, "not_new"),
                ("archive", StatusCode::OK, "archived"),
                ("archive", StatusCode::CONFLICT, "already_archived"),
                ("reopen", StatusCode::OK, "triaged"),
            ];
            for (name, status, outcome) in steps {
                let answer = event(&stack, 6, name).await;
                assert_eq!(answer.status, status, "{name}");
                if status == StatusCode::OK {
                    let response: TriageResponse = parse(&answer);
                    assert_eq!(response.triage.as_str(), outcome);
                } else {
                    assert_eq!(code(&answer), outcome, "{name}");
                }
            }
            let detail: BugReportDetail =
                parse(&admin(&stack, Method::GET, &report_path(report_id(6)), None).await);
            assert_eq!(detail.triage, TriageState::Triaged);
            assert!(detail.triage_changed_at.is_some());

            assert_eq!(
                event(&stack, 99, "triage").await.status,
                StatusCode::NOT_FOUND
            );
            let bad = event(&stack, 6, "close").await;
            assert_eq!(bad.status, StatusCode::BAD_REQUEST);
            assert_eq!(code(&bad), "bad_request");
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn the_note_is_set_and_cleared() {
        run(SubmitLimits::default(), |stack| async move {
            submit(&stack, 7, 0).await;
            let path = note_path(report_id(7));
            let set = admin(
                &stack,
                Method::PUT,
                &path,
                Some(json!({"note": "plans/x.md"})),
            )
            .await;
            assert_eq!(set.status, StatusCode::OK);
            let set: NoteResponse = parse(&set);
            assert_eq!(set.triage_note.as_deref(), Some("plans/x.md"));
            let detail: BugReportDetail =
                parse(&admin(&stack, Method::GET, &report_path(report_id(7)), None).await);
            assert_eq!(detail.triage_note.as_deref(), Some("plans/x.md"));
            let cleared = admin(&stack, Method::PUT, &path, Some(json!({"note": null}))).await;
            assert_eq!(cleared.status, StatusCode::OK);
            let detail: BugReportDetail =
                parse(&admin(&stack, Method::GET, &report_path(report_id(7)), None).await);
            assert_eq!(detail.triage_note, None);
            let missing = admin(
                &stack,
                Method::PUT,
                &note_path(report_id(99)),
                Some(json!({"note": "n"})),
            )
            .await;
            assert_eq!(missing.status, StatusCode::NOT_FOUND);
            Ok(())
        })
        .await;
    }

    #[tokio::test]
    async fn a_delete_removes_the_rows_and_the_parts() {
        run(SubmitLimits::default(), |stack| async move {
            submit(&stack, 8, 500).await;
            submit(&stack, 9, 0).await;
            let before = stack.part_count().await?;
            assert_eq!(
                usize::try_from(before).unwrap(),
                bundle(8, 500).manifest().parts.len() + bundle(9, 0).manifest().parts.len()
            );
            let answer = admin(&stack, Method::DELETE, &report_path(report_id(8)), None).await;
            assert_eq!(answer.status, StatusCode::OK);
            let deleted: DeleteResponse = parse(&answer);
            assert_eq!(deleted.report_id, report_id(8));
            assert_eq!(deleted.deleted_blobs, 4);
            assert!(deleted.orphaned_blobs.is_empty());
            assert_eq!(stack.part_count().await?, before - 4);
            assert_eq!(stack.report_count().await?, 1);
            let gone = admin(&stack, Method::GET, &report_path(report_id(8)), None).await;
            assert_eq!(gone.status, StatusCode::NOT_FOUND);
            let again = admin(&stack, Method::DELETE, &report_path(report_id(8)), None).await;
            assert_eq!(again.status, StatusCode::NOT_FOUND);
            Ok(())
        })
        .await;
    }
}
