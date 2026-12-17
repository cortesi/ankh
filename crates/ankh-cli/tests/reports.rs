//! Tests of the `bug-reports` command group against the admin routes on a
//! local port, with a fresh Postgres database (`cargo xtask db start`).

#[cfg(test)]
mod tests {
    use std::{future::Future, time::Duration};

    use ankh_cli::{
        AdminClient, Error, Format, ListArgs,
        reports::{
            BugReportsCommand, EventArg, Outcome, ReportLink, ShowOutput, StateArg, execute,
            no_links,
        },
    };
    use ankh_db::{
        DevicePlatform, Result, reports::test_support::with_fresh_db, test_support::FreshDbConfig,
    };
    use ankh_mail::{MailBranding, MailCatalog, PublicBaseUrl, RecordingMailer};
    use ankh_testdata::reports::{binary_bytes, bundle, report_id};
    use ankh_web::{Ankh, MailState, reports::BugReports};
    use axum::Extension;
    use pinpoint_types::{
        admin::{BugReportDetail, ListBugReportsResponse, TriageState},
        api::{BUNDLE_MEDIA_TYPE, submit_path},
    };
    use tokio::{net::TcpListener, task::JoinHandle};

    /// The email of the sender.
    const EMAIL: &str = "sender@example.com";

    /// The admin client of a test, and the server task
    /// that it needs.
    struct Server {
        /// The admin client with the sysadmin token.
        client: AdminClient,
        /// The server task.
        task: JoinHandle<()>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Links that name the `rule_id` of the metadata map.
    fn rule_links(report: &BugReportDetail) -> Vec<ReportLink> {
        report
            .manifest
            .metadata
            .get("rule_id")
            .map(|rule| ReportLink {
                rel: "rule".into(),
                label: "Rule".into(),
                value: rule.clone(),
                route: Some(format!("#/rules/{rule}")),
            })
            .into_iter()
            .collect()
    }

    /// Starts the routers on a local port, submits the bug reports of
    /// `indexes`, and returns an admin client.
    async fn serve(pool: ankh_db::AnkhDbPool, indexes: &[u16]) -> Result<Server> {
        let mut db = pool.get().await?;
        db.add_user("sender", EMAIL, "password-1234").await?;
        let user = db.get_user_by_email(EMAIL).await?.id;
        let device = db
            .create_device_session(user, "mac", &DevicePlatform::Macos, Duration::from_secs(60))
            .await?
            .token;
        db.add_sysadmin("admin@example.com", "password-1234")
            .await?;
        let (admin, _) = db
            .sysadmin_login(
                "admin@example.com",
                "password-1234",
                Duration::from_secs(60),
            )
            .await?;
        drop(db);
        let branding = MailBranding::new(
            "Pinpoint",
            PublicBaseUrl::new("http://127.0.0.1:52901").expect("valid base url"),
            "no-reply@example.com",
            "support@example.com",
        );
        let mail = MailState::new(RecordingMailer::new(), MailCatalog::default(), branding);
        let app = Ankh::builder("test")
            .development()
            .bug_reports(BugReports::default())
            .build(pool, mail)
            .await
            .expect("report test server");
        let router = app.router.layer(Extension(app.state));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("address"));
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let http = reqwest::Client::new();
        for &index in indexes {
            let bundle = bundle(index, 100);
            let status = http
                .put(format!(
                    "{base}{}",
                    submit_path(bundle.manifest().report_id)
                ))
                .bearer_auth(&device)
                .header("content-type", BUNDLE_MEDIA_TYPE)
                .body(bundle.encode())
                .send()
                .await
                .expect("submit")
                .status();
            assert_eq!(status.as_u16(), 201);
        }
        Ok(Server {
            client: AdminClient::new(base)
                .expect("valid local base")
                .with_token(admin),
            task,
        })
    }

    /// Runs a test on a fresh database with the bug reports of `indexes`.
    async fn run<F, Fut>(indexes: &'static [u16], test: F)
    where
        F: FnOnce(Server) -> Fut,
        Fut: Future<Output = ()>,
    {
        with_fresh_db(
            FreshDbConfig::default(),
            |_| async { Ok(()) },
            |fresh| async move {
                test(serve(fresh.pool().clone(), indexes).await?).await;
                Ok(())
            },
        )
        .await
        .expect("the test database runs");
    }

    /// Runs a command with the rule links.
    async fn outcome(server: &Server, command: BugReportsCommand) -> Outcome {
        execute(&server.client, command, rule_links)
            .await
            .expect("the command succeeds")
    }

    #[tokio::test]
    async fn list_prints_the_json_of_the_admin_api() {
        run(&[1, 2, 3], |server| async move {
            let list = BugReportsCommand::List {
                state: Some(StateArg::New),
                list: ListArgs {
                    limit: 2,
                    cursor: None,
                },
            };
            let json = outcome(&server, list).await.render(Format::Json);
            let page: ListBugReportsResponse = serde_json::from_str(&json).unwrap();
            assert_eq!(page.bug_reports.len(), 2);
            assert_eq!(page.bug_reports[0].report_id, report_id(3));
            assert_eq!(page.bug_reports[0].sender.email.as_deref(), Some(EMAIL));
            let next = BugReportsCommand::List {
                state: None,
                list: ListArgs {
                    limit: 2,
                    cursor: page.next_cursor,
                },
            };
            let Outcome::List(rest) = outcome(&server, next).await else {
                panic!("a list");
            };
            assert_eq!(rest.bug_reports.len(), 1);
            let table = Outcome::List(rest).render(Format::Table);
            assert!(table.contains(EMAIL));
        })
        .await;
    }

    #[tokio::test]
    async fn show_adds_the_report_links_of_the_product() {
        run(&[4], |server| async move {
            let show = BugReportsCommand::Show {
                report_id: report_id(4).uuid(),
            };
            let shown = outcome(&server, show.clone()).await;
            let json = shown.render(Format::Json);
            let value: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(value["report_id"], report_id(4).to_string());
            assert!(value["manifest"]["metadata"].is_object());
            let output: ShowOutput = serde_json::from_str(&json).unwrap();
            let expected = rule_links(&output.report);
            assert_eq!(output.links, expected);
            assert!(shown.render(Format::Table).contains("Manifest hash"));

            let plain = execute(&server.client, show, no_links).await.unwrap();
            let Outcome::Show(plain) = plain else {
                panic!("a show");
            };
            assert!(plain.links.is_empty());
        })
        .await;
    }

    #[tokio::test]
    async fn part_returns_the_bytes() {
        run(&[5], |server| async move {
            let part = BugReportsCommand::Part {
                report_id: report_id(5).uuid(),
                part_id: "audit".into(),
                output: None,
            };
            assert_eq!(
                outcome(&server, part).await,
                Outcome::Part(binary_bytes(100))
            );
            let missing = BugReportsCommand::Part {
                report_id: report_id(5).uuid(),
                part_id: "nope".into(),
                output: None,
            };
            let refused = execute(&server.client, missing, no_links).await;
            assert!(matches!(refused, Err(Error::Api { status: 404, .. })));
        })
        .await;
    }

    #[tokio::test]
    async fn triage_note_and_delete_change_the_report() {
        run(&[6], |server| async move {
            let id = report_id(6).uuid();
            let triage = |event| BugReportsCommand::Triage {
                report_id: id,
                event,
            };
            let Outcome::Triage(done) = outcome(&server, triage(EventArg::Triage)).await else {
                panic!("a triage");
            };
            assert_eq!(done.triage, TriageState::Triaged);
            let refused = execute(&server.client, triage(EventArg::Reopen), no_links).await;
            match refused {
                Err(Error::Api { status, code, .. }) => {
                    assert_eq!((status, code.as_str()), (409, "not_archived"));
                }
                other => panic!("expected a refusal, got {other:?}"),
            }

            let note = BugReportsCommand::Note {
                report_id: id,
                note: Some("plans/x.md".into()),
                clear: false,
            };
            let json = outcome(&server, note).await.render(Format::Json);
            assert!(json.contains("plans/x.md"));
            let clear = BugReportsCommand::Note {
                report_id: id,
                note: None,
                clear: true,
            };
            let Outcome::Note(cleared) = outcome(&server, clear).await else {
                panic!("a note");
            };
            assert_eq!(cleared.triage_note, None);

            let delete = BugReportsCommand::Delete {
                report_id: id,
                yes: true,
            };
            let Outcome::Delete(deleted) = outcome(&server, delete).await else {
                panic!("a delete");
            };
            assert_eq!(deleted.deleted_blobs, 4);
            let gone = BugReportsCommand::Show { report_id: id };
            let refused = execute(&server.client, gone, no_links).await;
            assert!(matches!(refused, Err(Error::Api { status: 404, .. })));
        })
        .await;
    }
}
