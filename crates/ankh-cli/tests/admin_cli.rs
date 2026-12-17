//! Integration tests for the shared Ankh admin CLI plumbing.

#[cfg(test)]
mod tests {
    //! DB-backed CLI tests using the in-process Ankh admin router.

    use std::{
        env::consts::OS,
        fs,
        path::{Path, PathBuf},
        process,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
    };

    use ankh_cli::{
        AdminClient, AuthCommand, CommonCommand, CommonRuntime, Config, DeviceSessionsCommand,
        Error, Format, GlobalArgs, ListArgs, ListDeviceSessionsParams, ListOrgsParams,
        ListSessionsParams, ListSysadminsParams, ListUsersParams, OrgMembersCommand, OrgsCommand,
        ProductInfo, Render, SessionsCommand, SettingsCommand, SysadminsCommand, UsersCommand,
        WaitlistCommand, run_common,
    };
    use ankh_constants::DEVICE_SESSION_TTL;
    use ankh_db::{
        AnkhDbPool,
        test_support::{FreshDb, with_fresh_db},
    };
    use ankh_mail::{MailBranding, MailCatalog, PublicBaseUrl, RecordingMailer};
    use ankh_testdata::{ADMIN, ALICE, BOB, seed_identities};
    use ankh_types::{
        AccountStateKind, DevicePlatform,
        admin::{CreateDeviceSessionRequest, ListUsersResponse, WhoamiResponse},
        jobs::Job,
    };
    use ankh_web::{
        AnkhWebConfig, AnkhWebState, CookieConfig, MailState, test_support::TestAppHarness,
    };
    use axum::{
        Router,
        http::StatusCode,
        response::Redirect,
        routing::{get, post},
    };
    use clap::Parser;
    use reqwest::Method;
    use tokio::{net::TcpListener, task::JoinHandle};

    /// Product metadata used by the shared CLI tests.
    const PRODUCT: ProductInfo = ProductInfo::new("ankh-test-cli", ".ankh-test.toml");
    /// Profile name used by the shared CLI tests.
    const PROFILE: &str = "dev";
    /// Monotonic suffix for test-owned temporary directories.
    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

    /// Parser harness that exposes the common globals and commands directly.
    #[derive(Debug, Parser)]
    struct HarnessCli {
        /// Shared globals under test.
        #[command(flatten)]
        global: GlobalArgs,
        /// Shared command group under test.
        #[command(subcommand)]
        command: CommonCommand,
    }

    /// Owned temporary directory rooted under the repository `tmp/` directory.
    #[derive(Debug)]
    struct TestTempDir {
        /// Path removed when the helper is dropped.
        path: PathBuf,
    }

    impl TestTempDir {
        /// Create a fresh test-owned temporary directory.
        fn new(label: &str) -> Self {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path = workspace_root()
                .join("tmp")
                .join("ankh-cli-tests")
                .join(format!("{}-{label}-{id}", process::id()));
            fs::create_dir_all(&path).expect("create test temp directory");
            Self { path }
        }

        /// Return the temporary directory path.
        fn path(&self) -> &Path {
            self.path.as_path()
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.path)
                && self.path.exists()
            {
                eprintln!(
                    "failed to remove test temp directory {}: {error}",
                    self.path.display()
                );
            }
        }
    }

    /// Loopback HTTP server for a router under test.
    struct TestServer {
        /// Base URL for the server.
        base_url: String,
        /// Background server task.
        task: JoinHandle<()>,
    }

    impl TestServer {
        /// Start a server backed by a seeded Ankh pool.
        async fn spawn(pool: AnkhDbPool) -> Self {
            let state = test_state(pool);
            Self::spawn_router(TestAppHarness::new(state).router()).await
        }

        /// Start a server for an arbitrary Axum router.
        async fn spawn_router(router: Router) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind test HTTP listener");
            let address = listener.local_addr().expect("read listener address");
            let task = tokio::spawn(async move {
                if let Err(error) = axum::serve(listener, router).await {
                    eprintln!("test HTTP server failed: {error}");
                }
            });
            Self {
                base_url: format!("http://{address}"),
                task,
            }
        }

        /// Return the server base URL.
        fn base_url(&self) -> &str {
            self.base_url.as_str()
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Return the repository root for test-owned artifacts.
    fn workspace_root() -> PathBuf {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        root.canonicalize().unwrap_or(root)
    }

    /// Build a web state object for seeded router tests.
    fn test_state(pool: AnkhDbPool) -> AnkhWebState {
        let branding = MailBranding::new(
            "Ankh",
            PublicBaseUrl::new("http://127.0.0.1:52700").expect("valid public base url"),
            "no-reply@example.com",
            "support@example.com",
        );
        let mail = MailState::new(RecordingMailer::new(), MailCatalog::shared(), branding);
        AnkhWebState::with_config(
            pool,
            mail,
            AnkhWebConfig {
                cookie: CookieConfig {
                    secure: false,
                    ..CookieConfig::default()
                },
                ..AnkhWebConfig::default()
            },
        )
    }

    /// Build shared global arguments for one command invocation.
    fn global_args(config_path: &Path, base_url: Option<&str>, format: Format) -> GlobalArgs {
        GlobalArgs {
            expect_host: base_url
                .map(str::to_owned)
                .or_else(|| {
                    Config::load_from_path(config_path)
                        .ok()?
                        .get_profile(Some(PROFILE))
                        .ok()
                        .map(|(_, p)| p.base_url.clone())
                })
                .and_then(|url| {
                    reqwest::Url::parse(&url)
                        .ok()
                        .map(|url| url.authority().to_owned())
                }),
            token_out: Some(config_path.with_extension("token")),
            base_url: base_url.map(str::to_owned),
            format,
            config_path: Some(config_path.to_path_buf()),
            profile: Some(PROFILE.to_owned()),
            quiet: true,
            verbose: false,
            trace_id: None,
        }
    }

    /// Build a common runtime for one command invocation.
    fn common_runtime(config_path: &Path, base_url: Option<&str>, format: Format) -> CommonRuntime {
        CommonRuntime::new(PRODUCT, global_args(config_path, base_url, format))
    }

    /// Load the saved bearer token from a CLI config file.
    fn saved_token(config_path: &Path) -> String {
        let config = Config::load_from_path(config_path).expect("load CLI config");
        let (_profile_name, profile) = config.get_profile(Some(PROFILE)).expect("load profile");
        profile.token.clone().expect("profile stores token")
    }

    /// Run the common login command and return the persisted token.
    async fn login(config_path: &Path, base_url: &str) -> String {
        ankh_cli::login(
            &common_runtime(config_path, Some(base_url), Format::Table),
            Some(ADMIN.email.to_owned()),
            || Ok(ADMIN.password.to_owned()),
        )
        .await
        .expect("login succeeds");
        saved_token(config_path)
    }

    /// Run a shared common command against a saved profile.
    async fn run_saved(config_path: &Path, command: CommonCommand) {
        run_common(common_runtime(config_path, None, Format::Json), command)
            .await
            .expect("common command succeeds");
    }

    /// Create a client authenticated with the persisted profile token.
    fn saved_client(config_path: &Path, base_url: &str) -> AdminClient {
        AdminClient::new(base_url)
            .unwrap()
            .with_token(saved_token(config_path))
    }

    /// Proves shared globals use the standardized flag spelling.
    #[test]
    fn shared_globals_use_standardized_flag_names() {
        let parsed = HarnessCli::try_parse_from([
            "harness",
            "--config",
            "tmp/cli.toml",
            "--profile",
            "dev",
            "--base-url",
            "http://127.0.0.1:9000",
            "--format",
            "json",
            "--quiet",
            "--verbose",
            "--trace-id",
            "trace-123",
            "auth",
            "whoami",
        ])
        .expect("parse standardized globals");

        assert_eq!(
            parsed.global.config_path.as_deref(),
            Some(Path::new("tmp/cli.toml"))
        );
        assert_eq!(
            parsed.global.base_url.as_deref(),
            Some("http://127.0.0.1:9000")
        );
        assert_eq!(parsed.global.format, Format::Json);
        assert!(parsed.global.quiet);
        assert!(parsed.global.verbose);
        assert_eq!(parsed.global.trace_id.as_deref(), Some("trace-123"));
        assert!(matches!(
            parsed.command,
            CommonCommand::Auth {
                command: AuthCommand::Whoami
            }
        ));

        let old_flag = HarnessCli::try_parse_from([
            "harness",
            "--config-path",
            "tmp/cli.toml",
            "auth",
            "whoami",
        ]);
        assert!(old_flag.is_err());
    }

    /// Proves common commands use persisted auth and mutate through real
    /// routes.
    #[tokio::test(flavor = "current_thread")]
    async fn common_commands_use_saved_profile_and_real_admin_routes() -> ankh_db::Result<()> {
        with_fresh_db(seed_identities, |fresh| async move {
            let server = TestServer::spawn(fresh.pool().clone()).await;
            let temp = TestTempDir::new("commands");
            let config_path = temp.path().join("config.toml");
            let token = login(&config_path, server.base_url()).await;
            let client = AdminClient::new(server.base_url())
                .unwrap()
                .with_token(token);

            run_saved(
                &config_path,
                CommonCommand::Auth {
                    command: AuthCommand::Whoami,
                },
            )
            .await;
            run_saved(
                &config_path,
                CommonCommand::Users {
                    command: UsersCommand::List {
                        state: None,
                        oldest_first: false,
                        list: ListArgs {
                            limit: 10,
                            cursor: None,
                        },
                        email: Some(ALICE.email.to_owned()),
                    },
                },
            )
            .await;
            run_saved(
                &config_path,
                CommonCommand::Sysadmins {
                    command: SysadminsCommand::List {
                        list: ListArgs {
                            limit: 10,
                            cursor: None,
                        },
                    },
                },
            )
            .await;

            let alice_sessions = client
                .list_sessions(&ListSessionsParams {
                    limit: Some(10),
                    ..ListSessionsParams::default()
                })
                .await
                .expect("list seeded sessions");
            let session_id = alice_sessions
                .sessions
                .first()
                .expect("seeded session exists")
                .id
                .clone();
            run_saved(
                &config_path,
                CommonCommand::Sessions {
                    command: SessionsCommand::List {
                        list: ListArgs {
                            limit: 10,
                            cursor: None,
                        },
                        user_id: None,
                        status: None,
                    },
                },
            )
            .await;
            run_saved(
                &config_path,
                CommonCommand::Sessions {
                    command: SessionsCommand::Revoke { id: session_id },
                },
            )
            .await;

            let device_id = seed_device_session(&fresh).await?;
            run_saved(
                &config_path,
                CommonCommand::DeviceSessions {
                    command: DeviceSessionsCommand::List {
                        list: ListArgs {
                            limit: 10,
                            cursor: None,
                        },
                        user_id: None,
                        status: None,
                    },
                },
            )
            .await;
            run_saved(
                &config_path,
                CommonCommand::DeviceSessions {
                    command: DeviceSessionsCommand::Revoke { id: device_id },
                },
            )
            .await;

            let orgs = client
                .list_orgs(&ListOrgsParams {
                    limit: Some(10),
                    ..ListOrgsParams::default()
                })
                .await
                .expect("list seeded organizations");
            let org_id = orgs.orgs.first().expect("seeded org exists").id.clone();
            run_saved(
                &config_path,
                CommonCommand::Orgs {
                    command: OrgsCommand::List {
                        list: ListArgs {
                            limit: 10,
                            cursor: None,
                        },
                    },
                },
            )
            .await;
            run_saved(
                &config_path,
                CommonCommand::Orgs {
                    command: OrgsCommand::Invites {
                        command: ankh_cli::OrgInvitesCommand::Create {
                            org_id,
                            email: "new-invite@example.com".to_owned(),
                        },
                    },
                },
            )
            .await;

            let mut db = fresh.get().await?;
            db.add_user("charlie", "charlie@example.com", "charlie-pass")
                .await?;
            let charlie = db.get_user_by_email("charlie@example.com").await?;
            drop(db);
            run_saved(
                &config_path,
                CommonCommand::Users {
                    command: UsersCommand::Remove {
                        id: charlie.id.to_string(),
                        yes: true,
                    },
                },
            )
            .await;

            Ok(())
        })
        .await
    }

    /// Exercises settings/waitlist, user invite/release, and the full org
    /// lifecycle via the CLI.
    #[tokio::test(flavor = "current_thread")]
    async fn cli_covers_settings_waitlist_users_and_org_lifecycle() -> ankh_db::Result<()> {
        with_fresh_db(seed_identities, |fresh| async move {
            let server = TestServer::spawn(fresh.pool().clone()).await;
            let temp = TestTempDir::new("lifecycle");
            let config_path = temp.path().join("config.toml");
            let _token = login(&config_path, server.base_url()).await;

            // Resolve seeded user IDs used as command arguments.
            let (alice_id, bob_id) = {
                let db = fresh.get().await?;
                (
                    db.get_user_by_email(ALICE.email).await?.id.to_string(),
                    db.get_user_by_email(BOB.email).await?.id.to_string(),
                )
            };

            // Settings: waitlist enable / status / disable.
            for command in [
                WaitlistCommand::Enable,
                WaitlistCommand::Status,
                WaitlistCommand::Disable,
            ] {
                run_saved(
                    &config_path,
                    CommonCommand::Settings {
                        command: SettingsCommand::Waitlist { command },
                    },
                )
                .await;
            }

            // Users: invite (waitlist bypass) and release of a verified
            // waitlisted account.
            run_saved(
                &config_path,
                CommonCommand::Users {
                    command: UsersCommand::Invite {
                        email: "invitee@example.com".to_owned(),
                    },
                },
            )
            .await;
            let waiter = {
                let mut db = fresh.get().await?;
                db.add_user("waiter", "waiter@example.com", "waiter-pass")
                    .await?;
                db.set_user_waitlisted("waiter@example.com", true).await?;
                db.mark_email_verified("waiter@example.com").await?;
                db.get_user_by_email("waiter@example.com").await?.id.0
            };
            run_saved(
                &config_path,
                CommonCommand::Users {
                    command: UsersCommand::Release(ankh_cli::ReleaseArgs {
                        target: "waiter@example.com".to_owned(),
                        dry_run: false,
                        expect_id: Some(waiter),
                    }),
                },
            )
            .await;

            // Users: suspend by email, then reinstate by ID.
            run_saved(
                &config_path,
                CommonCommand::Users {
                    command: UsersCommand::Suspend {
                        target: BOB.email.to_owned(),
                    },
                },
            )
            .await;
            assert!(
                fresh
                    .get()
                    .await?
                    .get_user_by_email(BOB.email)
                    .await?
                    .state
                    .is_suspended()
            );
            let suspended = saved_client(&config_path, server.base_url())
                .get_user(&bob_id)
                .await
                .expect("get suspended user");
            assert_eq!(suspended.state, AccountStateKind::Suspended);
            assert!(suspended.suspended_at.is_some());
            run_saved(
                &config_path,
                CommonCommand::Users {
                    command: UsersCommand::Reinstate {
                        target: bob_id.clone(),
                    },
                },
            )
            .await;
            assert!(
                !fresh
                    .get()
                    .await?
                    .get_user_by_email(BOB.email)
                    .await?
                    .state
                    .is_suspended()
            );
            let reinstated = saved_client(&config_path, server.base_url())
                .get_user(&bob_id)
                .await
                .expect("get reinstated user");
            assert_ne!(reinstated.state, AccountStateKind::Suspended);
            assert_eq!(reinstated.suspended_at, None);

            // Orgs: create, update, add member, set role, transfer, remove
            // member, delete.
            run_saved(
                &config_path,
                CommonCommand::Orgs {
                    command: OrgsCommand::Create {
                        name: "cli-org".to_owned(),
                        display_name: Some("CLI Org".to_owned()),
                        owner_id: alice_id.clone(),
                    },
                },
            )
            .await;
            let org_id = fresh
                .get()
                .await?
                .get_org_by_name("cli-org")
                .await?
                .id
                .to_string();

            run_saved(
                &config_path,
                CommonCommand::Orgs {
                    command: OrgsCommand::Update {
                        id: org_id.clone(),
                        display_name: Some("CLI Org Renamed".to_owned()),
                    },
                },
            )
            .await;
            run_saved(
                &config_path,
                CommonCommand::Orgs {
                    command: OrgsCommand::Members {
                        command: OrgMembersCommand::Add {
                            org_id: org_id.clone(),
                            user_id: bob_id.clone(),
                            role: "member".to_owned(),
                        },
                    },
                },
            )
            .await;
            run_saved(
                &config_path,
                CommonCommand::Orgs {
                    command: OrgsCommand::Members {
                        command: OrgMembersCommand::SetRole {
                            org_id: org_id.clone(),
                            user_id: bob_id.clone(),
                            role: "admin".to_owned(),
                        },
                    },
                },
            )
            .await;
            run_saved(
                &config_path,
                CommonCommand::Orgs {
                    command: OrgsCommand::Transfer {
                        id: org_id.clone(),
                        new_owner_id: bob_id.clone(),
                        yes: true,
                    },
                },
            )
            .await;
            // Alice is now a non-owner member and can be removed.
            run_saved(
                &config_path,
                CommonCommand::Orgs {
                    command: OrgsCommand::Members {
                        command: OrgMembersCommand::Remove {
                            org_id: org_id.clone(),
                            user_id: alice_id.clone(),
                            yes: true,
                        },
                    },
                },
            )
            .await;
            run_saved(
                &config_path,
                CommonCommand::Orgs {
                    command: OrgsCommand::Remove {
                        id: org_id.clone(),
                        yes: true,
                    },
                },
            )
            .await;

            Ok(())
        })
        .await
    }

    /// Proves client query construction and both output formats against real
    /// responses.
    #[tokio::test(flavor = "current_thread")]
    async fn client_query_support_and_renderers_use_real_responses() -> ankh_db::Result<()> {
        with_fresh_db(seed_identities, |fresh| async move {
            let server = TestServer::spawn(fresh.pool().clone()).await;
            let temp = TestTempDir::new("render");
            let config_path = temp.path().join("config.toml");
            login(&config_path, server.base_url()).await;
            let client = saved_client(&config_path, server.base_url());

            let users = client
                .list_users(&ListUsersParams {
                    limit: Some(1),
                    email: Some(BOB.email.to_owned()),
                    ..ListUsersParams::default()
                })
                .await
                .expect("list users with query");
            assert_eq!(users.users.len(), 1);
            assert_eq!(users.users[0].email, BOB.email);

            let page1 = client
                .list_users(&ListUsersParams {
                    limit: Some(1),
                    ..ListUsersParams::default()
                })
                .await
                .expect("list first user page");
            assert_eq!(page1.users.len(), 1);
            let page1_json = page1.render_to_string(Format::Json);
            let parsed_page1: ListUsersResponse = serde_json::from_str(&page1_json)
                .expect("paginated user list JSON parses as ListUsersResponse");
            assert_eq!(parsed_page1, page1);
            let next_cursor = parsed_page1
                .next_cursor
                .expect("first page includes next_cursor in JSON output");

            let page2 = client
                .list_users(&ListUsersParams {
                    limit: Some(1),
                    cursor: Some(next_cursor),
                    ..ListUsersParams::default()
                })
                .await
                .expect("list second user page");
            assert_eq!(page2.users.len(), 1);
            assert_ne!(page2.users[0].id, page1.users[0].id);

            let sysadmins = client
                .list_sysadmins(&ListSysadminsParams {
                    limit: Some(10),
                    ..ListSysadminsParams::default()
                })
                .await
                .expect("list sysadmins");
            let table = sysadmins.sysadmins.render_to_string(Format::Table);
            let json = sysadmins.sysadmins.render_to_string(Format::Json);
            assert!(table.contains("Email"));
            assert!(table.contains(ADMIN.email));
            assert!(json.contains(ADMIN.email));

            let devices = client
                .list_device_sessions(&ListDeviceSessionsParams {
                    limit: Some(10),
                    ..ListDeviceSessionsParams::default()
                })
                .await
                .expect("list device sessions");
            assert!(devices.sessions.is_empty());

            Ok(())
        })
        .await
    }

    /// Proves API error envelopes are converted into structured CLI errors.
    #[tokio::test(flavor = "current_thread")]
    async fn admin_error_response_becomes_structured_cli_error() -> ankh_db::Result<()> {
        with_fresh_db(seed_identities, |fresh| async move {
            let server = TestServer::spawn(fresh.pool().clone()).await;
            let error = AdminClient::new(server.base_url())
                .unwrap()
                .whoami()
                .await
                .expect_err("missing token is rejected");

            match error {
                Error::Api {
                    status,
                    code,
                    message,
                } => {
                    assert_eq!(status, 401);
                    assert_eq!(code, "unauthorized");
                    assert!(message.contains("authorization"));
                }
                other => panic!("expected API error, got {other:?}"),
            }

            Ok(())
        })
        .await
    }

    /// Proves malformed JSON responses are reported as invalid responses.
    #[tokio::test(flavor = "current_thread")]
    async fn malformed_response_becomes_invalid_response_error() {
        let server = TestServer::spawn_router(
            Router::new().route("/malformed", get(|| async { "this is not json" })),
        )
        .await;
        let client = AdminClient::new(server.base_url()).unwrap();
        let error = client
            .execute::<WhoamiResponse>(client.request(Method::GET, "/malformed"))
            .await
            .expect_err("malformed JSON is rejected");

        match error {
            Error::InvalidResponse(message) => {
                assert!(message.contains("JSON"));
                assert!(!message.contains("this is not json"));
            }
            other => panic!("expected invalid response, got {other:?}"),
        }
    }

    /// Proves `users create` makes an account without a password, and
    /// `device-sessions create` issues it a valid token, but refuses a
    /// password account.
    #[tokio::test(flavor = "current_thread")]
    async fn cli_creates_a_test_account_and_its_device_session() -> ankh_db::Result<()> {
        with_fresh_db(seed_identities, |fresh| async move {
            let server = TestServer::spawn(fresh.pool().clone()).await;
            let temp = TestTempDir::new("test-account");
            let config_path = temp.path().join("config.toml");
            login(&config_path, server.base_url()).await;

            let parsed = HarnessCli::try_parse_from([
                "harness",
                "users",
                "create",
                "--email",
                "tester@example.com",
                "--username",
                "tester",
            ])
            .expect("parse users create");
            run_saved(&config_path, parsed.command).await;
            let tester = fresh
                .get()
                .await?
                .get_user_by_email("tester@example.com")
                .await?;
            assert!(tester.state.inactive_state().is_none());
            assert!(fresh.get().await?.password_locked(tester.id).await?);

            let tester_id = tester.id.to_string();
            let parsed = HarnessCli::try_parse_from([
                "harness",
                "device-sessions",
                "create",
                tester_id.as_str(),
                "--name",
                "Test Rig",
            ])
            .expect("parse device-sessions create");
            run_saved(&config_path, parsed.command).await;
            let sessions = fresh
                .get()
                .await?
                .list_device_sessions_for_user(tester.id)
                .await?;
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].device_name, "Test Rig");
            assert_eq!(sessions[0].platform, DevicePlatform::parse_db(OS));

            let client = saved_client(&config_path, server.base_url());
            let issued = client
                .create_device_session(&CreateDeviceSessionRequest {
                    user_id: tester_id.clone(),
                    device_name: "Second Rig".to_owned(),
                    platform: DevicePlatform::Linux,
                })
                .await
                .expect("issue device session");
            let json = issued.render_to_string(Format::Json);
            assert!(!json.contains(issued.token.as_str()));
            let first_token = fs::read_to_string(config_path.with_extension("token")).unwrap();
            let first = fresh
                .get()
                .await?
                .validate_device_session(&first_token)
                .await?;
            assert_eq!(first.id, sessions[0].id);
            let session = fresh
                .get()
                .await?
                .validate_device_session(issued.token.as_str())
                .await?;
            assert_eq!(session.id.to_string(), issued.id);
            let detail = client.get_user(&tester_id).await.expect("get tester");
            assert_eq!(detail.namespace_id, tester.namespace_id.to_string());

            let alice_id = fresh
                .get()
                .await?
                .get_user_by_email(ALICE.email)
                .await?
                .id
                .to_string();
            let mut args = global_args(&config_path, None, Format::Json);
            args.token_out = Some(temp.path().join("alice.token"));
            let refused = run_common(
                args.into_runtime(PRODUCT),
                CommonCommand::DeviceSessions {
                    command: DeviceSessionsCommand::Create {
                        user_id: alice_id,
                        name: "Rig".to_owned(),
                        platform: None,
                    },
                },
            )
            .await;
            assert!(
                matches!(refused, Err(Error::Api { status: 409, .. })),
                "{refused:?}"
            );
            Ok(())
        })
        .await
    }

    /// Seed one device session and return its ID.
    async fn seed_device_session(fresh: &FreshDb) -> ankh_db::Result<String> {
        let mut db = fresh.get().await?;
        let alice = db.get_user_by_email(ALICE.email).await?;
        let created = db
            .create_device_session(
                alice.id,
                "CLI Test Device",
                &DevicePlatform::Web,
                DEVICE_SESSION_TTL,
            )
            .await?;
        Ok(created.session.id.to_string())
    }

    #[tokio::test]
    async fn rejects_profile_override_before_network_io() {
        let temp = TestTempDir::new("binding");
        let config_path = temp.path().join("profiles.toml");
        let mut config = Config::default();
        let profile = config.get_or_create_profile(PROFILE, "https://example.test/one");
        profile.token = Some("sensitive".into());
        profile.product = Some(PRODUCT.binary_name().to_owned());
        profile.token_destination = Some(profile.base_url.clone());
        config.save_to_path(&config_path).unwrap();
        assert!(ankh_cli::get_client(&common_runtime(&config_path, None, Format::Table)).is_ok());
        for url in [
            "https://other.test/one",
            "https://example.test/two",
            "http://example.test/one",
        ] {
            assert!(
                ankh_cli::get_client(&common_runtime(&config_path, Some(url), Format::Table))
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn no_redirects_or_overrides_and_local_logout_survives_maintenance() {
        let hits = Arc::new(AtomicU64::new(0));
        let seen = hits.clone();
        let other = TestServer::spawn_router(Router::new().fallback(move || async move {
            seen.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }))
        .await;
        let redirect = Redirect::temporary(other.base_url());
        let server = TestServer::spawn_router(
            Router::new()
                .route(
                    "/admin/v1/sysadmins/me",
                    get(move || async move { redirect }),
                )
                .route(
                    "/admin/v1/auth/logout",
                    post(|| async { (StatusCode::SERVICE_UNAVAILABLE, "private-token") }),
                ),
        )
        .await;
        let temp = TestTempDir::new("failed-logout");
        let path = temp.path().join("config.toml");
        let mut config = Config::default();
        config.set_default_profile("other");
        for (name, url) in [(PROFILE, server.base_url()), ("other", other.base_url())] {
            let profile = config.get_or_create_profile(name, url);
            profile.token = Some("private-token".into());
            profile.product = Some(PRODUCT.binary_name().into());
            profile.token_destination = Some(url.into());
        }
        config.save_to_path(&path).unwrap();
        let args = global_args(&path, None, Format::Json);
        let wrong_product = ProductInfo::new("another", "unused");
        assert!(ankh_cli::get_client(&args.clone().into_runtime(wrong_product)).is_err());
        let mut wrong_host = args.clone();
        wrong_host.expect_host = Some("example.test".into());
        assert!(ankh_cli::get_client(&wrong_host.into_runtime(PRODUCT)).is_err());
        let runtime = args.into_runtime(PRODUCT);
        let override_url = common_runtime(&path, Some(other.base_url()), Format::Json);
        assert!(ankh_cli::get_client(&override_url).is_err());
        let client = ankh_cli::get_client(&runtime).unwrap();
        assert!(matches!(
            client.whoami().await,
            Err(Error::Api { status: 307, .. })
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let result = run_common(
            runtime,
            CommonCommand::Auth {
                command: AuthCommand::Logout,
            },
        )
        .await
        .unwrap_err();
        assert!(result.to_string().contains("503"));
        assert!(!result.to_string().contains("private-token"));
        let after = Config::load_from_path(&path).unwrap();
        assert!(after.profiles[PROFILE].token.is_none());
        assert_eq!(
            after.get_profile(None).unwrap().1.token.as_deref(),
            Some("private-token")
        );
    }

    #[tokio::test]
    async fn named_login_revokes_other_sessions_and_logout_invalidates_the_caller()
    -> ankh_db::Result<()> {
        with_fresh_db(seed_identities, |fresh| async move {
            let server = TestServer::spawn(fresh.pool().clone()).await;
            let temp = TestTempDir::new("logout");
            let path = temp.path().join("config.toml");
            login(&path, server.base_url()).await;
            let old = saved_client(&path, server.base_url());
            let runtime = common_runtime(&path, None, Format::Json);
            ankh_cli::login(&runtime, Some(ADMIN.email.into()), || {
                Ok(ADMIN.password.into())
            })
            .await
            .unwrap();
            let current = saved_client(&path, server.base_url());
            run_saved(
                &path,
                CommonCommand::Auth {
                    command: AuthCommand::RevokeOthers,
                },
            )
            .await;
            assert!(matches!(
                old.whoami().await,
                Err(Error::Api { status: 401, .. })
            ));
            current.whoami().await.unwrap();
            run_saved(
                &path,
                CommonCommand::Auth {
                    command: AuthCommand::Logout,
                },
            )
            .await;
            assert!(matches!(
                current.whoami().await,
                Err(Error::Api { status: 401, .. })
            ));
            Ok(())
        })
        .await
    }

    #[test]
    fn command_line_rejects_inline_passwords() {
        assert!(
            HarnessCli::try_parse_from(["harness", "auth", "login", "--password", "sensitive"])
                .is_err()
        );
    }

    #[tokio::test]
    async fn filtered_queue_pins_the_account_across_ties_and_address_reuse() -> ankh_db::Result<()>
    {
        with_fresh_db(seed_identities, |fresh| async move {
            let server = TestServer::spawn(fresh.pool().clone()).await;
            let temp = TestTempDir::new("queue");
            let path = temp.path().join("config.toml");
            login(&path,server.base_url()).await;
            let client = saved_client(&path,server.base_url());
            {
                let mut db = fresh.get().await?;
                for name in ["queueone","queuetwo","queuethree"] {
                    let email = format!("{name}@example.test");
                    db.add_user(name,&email,"waiter-pass").await?;
                    db.set_user_waitlisted(&email,true).await?;
                    db.mark_email_verified(&email).await?;
                }
                db.client().execute("UPDATE users SET created_at='2025-02-01T00:00:00Z' WHERE email LIKE 'queue%'", &[]).await?;
            }
            let mut page = ListUsersParams { limit:Some(1),state:Some(AccountStateKind::VerifiedWaitlisted),email:Some("QUEuE".into()),oldest_first:true,cursor:None};
            let first = client.list_users(&page).await.unwrap();
            let user = &first.users[0];
            assert_eq!(user.state,AccountStateKind::VerifiedWaitlisted);
            page.cursor = first.next_cursor;
            assert!(page.cursor.is_some());
            for changed in [
                ListUsersParams { oldest_first:false, ..page.clone() },
                ListUsersParams { email:None, ..page.clone() },
                ListUsersParams { state:None, ..page.clone() },
            ] {
                assert!(matches!(client.list_users(&changed).await, Err(Error::Api{status:400,..})));
            }
            let account = client.inspect_user(&format!("  {} ",user.email.to_uppercase())).await.unwrap();
            assert_eq!(account.user.id,user.id);
            let runtime = common_runtime(&path,None,Format::Json);
            let mut args = ankh_cli::ReleaseArgs {target:user.email.clone(),expect_id:Some(user.id.parse().unwrap()),dry_run:true};
            run_saved(&path,CommonCommand::Users { command:UsersCommand::Release(args.clone()) }).await;
            assert!(client.inspect_user(&user.id).await.unwrap().waitlisted);
            client.delete_user(&user.id).await.unwrap();
            let second = client.list_users(&page).await.unwrap();
            assert!(second.users[0].id > user.id);
            page.cursor = second.next_cursor;
            let third = client.list_users(&page).await.unwrap();
            assert!(third.users[0].id > second.users[0].id);
            assert!(third.next_cursor.is_none());
            {
                let mut db = fresh.get().await?;
                db.add_user("replacement",&user.email,"waiter-pass").await?;
                db.set_user_waitlisted(&user.email,true).await?;
                db.mark_email_verified(&user.email).await?;
            }
            args.dry_run = false;
            assert!(matches!(args.preview(&client,&runtime,"Release").await, Err(Error::InvalidInput(_))));
            let replacement = client.inspect_user(&user.email).await.unwrap();
            assert_ne!(user.id,replacement.user.id);
            assert!(replacement.waitlisted);
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn job_commands_show_redacted_health_and_never_repeat_refused_retries() {
        let id = uuid::Uuid::new_v4();
        let calls = Arc::new(AtomicU64::new(0));
        let count = calls.clone();
        let server = TestServer::spawn_router(Router::new()
            .route("/admin/v1/jobs",get(||async{axum::Json(serde_json::json!([]))}))
            .route("/admin/v1/jobs/doctor",get(||async{axum::Json(serde_json::json!({"paused":true,"overdue":1,"stuck":1,"uncertain":1,"quarantined":1}))}))
            .route("/admin/v1/jobs/{id}",get(move||async move{axum::Json(serde_json::json!({"id":id,"kind":"release","age_seconds":120,"state":"uncertain","attempts":1,"next_attempt":null,"reason":"unknown result","payload":"private"}))}))
            .route("/admin/v1/jobs/{id}/retry",post(move ||async move {
                count.fetch_add(1,Ordering::SeqCst);
                (StatusCode::CONFLICT,"private")
            }))).await;
        let temp = TestTempDir::new("jobs");
        let path = temp.path().join("config.toml");
        let mut config = Config::default();
        let profile = config.get_or_create_profile(PROFILE, server.base_url());
        profile.token = Some("secret".into());
        profile.product = Some(PRODUCT.binary_name().into());
        profile.token_destination = Some(server.base_url().into());
        config.save_to_path(&path).unwrap();
        for command in [
            ankh_cli::JobsCommand::List,
            ankh_cli::JobsCommand::Doctor,
            ankh_cli::JobsCommand::Inspect { id },
        ] {
            run_saved(&path, CommonCommand::Jobs { command }).await;
        }
        let client = saved_client(&path, server.base_url());
        let job: Job = client
            .execute(client.request(Method::GET, &format!("/admin/v1/jobs/{id}")))
            .await
            .unwrap();
        for format in [Format::Json, Format::Table] {
            let text = job.render_to_string(format);
            assert!(!text.contains("private"));
            assert!(text.contains("unknown result"));
        }
        let error = run_common(
            common_runtime(&path, None, Format::Json),
            CommonCommand::Jobs {
                command: ankh_cli::JobsCommand::Retry { id },
            },
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("fresh account mail"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
