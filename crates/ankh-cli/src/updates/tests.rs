//! Test the shared parser and admin protocol with a local mock server.

use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, Method, StatusCode, Uri},
};
use clap::{Parser, error};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

use super::{Service, check_selection, check_summary, render, topic_label, topic_path};
use crate::{AdminClient, CommonCommand, Error, Format, GlobalArgs, ProductInfo, Result};

/// Test release.
const ID: &str = "12345678-0000-4000-8000-000000000001";

/// Common entry point in both products.
#[derive(Parser, Debug)]
struct Cli {
    /// Runtime flags.
    #[command(flatten)]
    global: GlobalArgs,
    /// Selected command.
    #[command(subcommand)]
    command: CommonCommand,
}

/// Parse a product invocation.
fn parse(args: &str) -> error::Result<Cli> {
    Cli::try_parse_from(
        ["vadmin", "updates"]
            .into_iter()
            .chain(args.split_whitespace()),
    )
}

/// Capture the order, query and body of each authenticated request.
#[derive(Debug)]
struct Call(Method, String, Value);

/// Serve the given responses in order and execute one invocation.
async fn invoke(args: &str, replies: Vec<Value>) -> (Result<()>, Vec<Call>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let captured = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::clone(&captured);
    let router = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            assert_eq!(headers["authorization"], "Bearer secret");
            assert_eq!(headers["x-request-id"], "trace");
            let read = method == Method::GET
                || ["/dry-run", "/lookup", "/recipients"]
                    .iter()
                    .any(|path| uri.path().ends_with(path));
            if read {
                assert!(!headers.contains_key("x-confirm-host"));
            } else {
                assert_eq!(headers["x-confirm-host"], "site.example");
            }
            let mut calls = calls.lock().unwrap();
            calls.push(Call(
                method,
                uri.to_string(),
                if body.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_slice(&body).unwrap()
                },
            ));
            let reply = &replies[calls.len() - 1];
            let status = if reply.get("error").is_some() {
                StatusCode::CONFLICT
            } else {
                StatusCode::OK
            };
            let body = if reply.is_null() {
                "sensitive unparseable response".into()
            } else {
                reply.to_string()
            };
            async move { (status, body) }
        },
    );
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let cli = parse(&format!("{args} --quiet --format json")).unwrap();
    let runtime = cli.global.into_runtime(ProductInfo::new("vadmin", "test"));
    let client = AdminClient::new(url)
        .unwrap()
        .with_token("secret")
        .with_trace_id("trace");
    let CommonCommand::Updates { command } = cli.command else {
        panic!()
    };
    let result = Service {
        client: &client,
        runtime: &runtime,
    }
    .execute(command)
    .await;
    task.abort();
    let calls = captured.lock().unwrap().drain(..).collect();
    (result, calls)
}

/// Service identity precedes confirmations.
fn doctor() -> Value {
    json!({"host":"site.example","product":"Example"})
}

/// One control revision throughout a send.
fn confirmed() -> Value {
    json!({"revision":9,"skipped":2,"empty":false})
}

/// Reject missing confirmations and incomplete evidence.
#[test]
fn parser_enforces_required_arguments() {
    for args in [
        "send ID",
        "send ID --confirm key",
        "send ID --review hash",
        "send ID --dry-run --review hash",
        "test ID --request ID",
        "test ID --request ID --dry-run --review hash",
        "topic delete news",
        "topic edit news --confirm site",
        "topics news --all",
        "subscribe ID app --requested-on 2026-01-01",
        "discard ID",
        "cancel ID",
        "subscribe a@example.com app",
        "mode set test --revision 3",
        "send ID --confirm key --max-messages 0",
        "unsubscribe ID app --subscription ID",
        "resolve ID",
        "resolve ID --retry",
        "resolve ID --outcome accepted --evidence support",
        "resolve ID --outcome temporary",
    ] {
        assert!(parse(&args.replace("ID", ID)).is_err(), "{args}");
    }
    for args in [
        "doctor",
        "mode set off --revision 0 --confirm site",
        "topics app",
        "subscribers app --eligible yes",
        "subscribe ID app",
        "topic create news --label News --confirm site",
        "topic edit news --label News --confirm site",
        "topic delete news --confirm site",
        "topics --all",
        "preview users --test-only --key abc --subject hi --body -",
        "send ID --dry-run",
        "send ID --dry-run --only-user ID --confirm key",
        "test ID --request ID --dry-run",
        "unsubscribe ID app --subscription ID --confirm app",
        "releases --key example",
        "preview app --key a --subject title --body - --replace ID",
        "show ID --part text",
        "test ID --request ID --review hash",
        "cancel ID --confirm key",
        "discard ID --confirm key",
        "attempts ID",
        "resolve ID --retry --confirm key",
        "resolve ID --outcome accepted --message-id provider --evidence ref",
        "resolve ID --outcome temporary --retry --confirm key --evidence ref",
    ] {
        parse(&args.replace("ID", ID)).unwrap();
    }
}

/// Body selectors keep email out of the request URI.
#[tokio::test]
async fn lookups_use_bodies_and_opaque_pagination() {
    for args in [
        "user a@example.com --history",
        "recipients ID --user a@example.com --tests",
    ] {
        let (result, calls) = invoke(
            &format!("{} --cursor a+b", args.replace("ID", ID)),
            vec![json!({"items":[],"next_cursor":null})],
        )
        .await;
        result.unwrap();
        let [Call(method, url, body)] = &calls[..] else {
            panic!()
        };
        assert_eq!(method, Method::POST);
        assert!(url.contains("cursor=a%2Bb") && url.contains("limit=50"));
        assert!(!url.contains("example"));
        assert!(body.to_string().contains("a@example.com"));
    }
}

/// Never attempt a mode change against a different host.
#[tokio::test]
async fn wrong_host_stops_before_write() {
    let (result, calls) = invoke(
        "mode set live --revision 1 --confirm another",
        vec![doctor()],
    )
    .await;
    assert!(matches!(result, Err(Error::InvalidInput(_))));
    assert_eq!(calls.len(), 1);
}

/// An uncertain test has an ID and no automatic replay or response excerpt.
#[tokio::test]
async fn test_request_is_not_replayed() {
    let (result, calls) = invoke(
        &format!("test {ID} --request {ID} --review hash --only-user {ID}"),
        vec![doctor(), Value::Null],
    )
    .await;
    let error = result.unwrap_err();
    assert!(matches!(error, Error::InvalidResponse(_)));
    assert!(!error.to_string().contains("sensitive"));
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[1].2,
        json!({"request":ID,"review":"hash","only_user":ID})
    );
}

/// Count submissions, not skipped recipients. Fetch the summary at the limit.
#[tokio::test]
async fn bounded_send_pins_revision() {
    let (result,calls)=invoke(&format!("send {ID} --confirm key --review hash --max-messages 1 --only-user {ID}"),vec![
        doctor(),confirmed(),
        json!({"submitted":false,"pending":true,"wait_ms":0,"recipient_id":ID,"outcome":"skipped"}),
        json!({"submitted":true,"pending":true,"wait_ms":0,"recipient_id":ID,"outcome":"accepted"}),
        json!({"counts":{"pending":1}})
    ]).await;
    assert!(matches!(result, Err(Error::Incomplete(_))));
    assert_eq!(calls.len(), 5);
    assert!(calls[1].1.ends_with("/confirm"));
    assert_eq!(
        calls[1].2,
        json!({"confirm":"key","review":"hash","only_user":ID})
    );
    for call in &calls[2..4] {
        assert_eq!(call.1, format!("/admin/v1/updates/releases/{ID}/step"));
        assert_eq!(
            call.2,
            json!({"revision":9,"confirm":"key","review":"hash","only_user":ID})
        );
    }
    assert_eq!(calls[4].0, Method::GET);
    assert!(calls[4].1.ends_with(ID));
}

/// A stale or uncertain step cannot trigger another confirmation or submission.
#[tokio::test]
async fn interrupted_send_gets_one_summary() {
    for failure in [
        json!({"error":{"code":"revision_conflict","message":"stale"}}),
        Value::Null,
    ] {
        let (result, calls) = invoke(
            &format!("send {ID} --confirm key --review hash"),
            vec![
                doctor(),
                confirmed(),
                failure,
                json!({"counts":{"unknown":1}}),
            ],
        )
        .await;
        assert!(matches!(
            result,
            Err(Error::Api { .. } | Error::InvalidResponse(_))
        ));
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[3].0, Method::GET);
        assert!(calls[3].1.ends_with(ID));
    }
}

/// Empty audiences make no step.
#[tokio::test]
async fn empty_send_succeeds() {
    let (result, calls) = invoke(
        &format!("send {ID} --confirm key --review hash"),
        vec![
            doctor(),
            json!({"revision":3,"skipped":5,"empty":true}),
            json!({"counts":{}}),
        ],
    )
    .await;
    result.unwrap();
    assert_eq!(calls.len(), 3);
}

/// Subscriber failures affect send status only. Test counts remain separate.
#[test]
fn summary_outcomes_and_json() {
    for state in ["failed", "unknown", "in_flight", "pending"] {
        assert!(check_summary(Uuid::nil(), &json!({"counts":{(state):1}})).is_err());
    }
    check_summary(
        Uuid::nil(),
        &json!({"counts":{"accepted":2},"tests":{"failed":1}}),
    )
    .unwrap();
    let page = json!({"items":[{"subscription":ID}],"next_cursor":"opaque"});
    assert_eq!(
        serde_json::from_str::<Value>(&render(&page, Format::Json)).unwrap(),
        page
    );
    let table = render(&page, Format::Table);
    assert!(table.contains(ID) && table.contains("opaque"));
}

/// A completed send returns immediately even if the next slot lies in the
/// future.
#[tokio::test]
async fn successful_send_reads_final_counts() {
    let (result,calls)=invoke(&format!("send {ID} --confirm key --review hash"),vec![
        doctor(),confirmed(),
        json!({"submitted":true,"pending":false,"wait_ms":10000,"recipient_id":ID,"outcome":"accepted"}),
        json!({"counts":{"accepted":1}})
    ]).await;
    result.unwrap();
    assert_eq!(calls.len(), 4);
    assert!(calls[3].1.ends_with(ID));
}

/// A retry carries the key and recorded evidence in the same request.
#[tokio::test]
async fn retry_uses_confirmed_key() {
    let (result, calls) = invoke(
        &format!("resolve {ID} --outcome temporary --retry --confirm release --evidence ref"),
        vec![doctor(), json!({"retry":true})],
    )
    .await;
    result.unwrap();
    assert_eq!(
        calls[1].1,
        format!("/admin/v1/updates/attempts/{ID}/resolve")
    );
    assert_eq!(
        calls[1].2,
        json!({"outcome":"temporary","retry":true,"confirm":"release","evidence":"ref","message_id":null})
    );
}

/// Topic keys cannot escape a path segment, and labels remain plain text.
#[test]
fn validate_catalog_input() {
    for key in [
        "",
        "ABC",
        "--",
        "-topic",
        "a--b",
        "bad/../x",
        "x?query",
        "x-",
        &"x".repeat(65),
    ] {
        assert!(topic_path(key).is_err());
    }
    assert_eq!(topic_path("product-2").unwrap(), "topics/product-2");
    for label in ["", " ", "bad\ntext", "hidden\t", &"x".repeat(101)] {
        assert!(topic_label(label).is_err());
    }
    assert_eq!(topic_label("  A & B ").unwrap(), "A & B");
}

/// Require explicit host confirmation for all topic changes.
#[tokio::test]
async fn topic_mutations_use_host_and_key() {
    for (args, method, path, body) in [
        (
            "create news --label News",
            Method::POST,
            "topics",
            json!({"key":"news","label":"News"}),
        ),
        (
            "edit news --label News",
            Method::PATCH,
            "topics/news",
            json!({"label":"News"}),
        ),
        ("delete news", Method::DELETE, "topics/news", Value::Null),
    ] {
        let (result, calls) = invoke(
            &format!("topic {args} --confirm site.example"),
            vec![doctor(), json!({"key":"news"})],
        )
        .await;
        result.unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].0, method);
        assert_eq!(calls[1].1, format!("/admin/v1/updates/{path}"));
        assert_eq!(calls[1].2, body);
        let (result, calls) =
            invoke(&format!("topic {args} --confirm wrong"), vec![doctor()]).await;
        assert!(matches!(result, Err(Error::InvalidInput(_))));
        assert_eq!(calls.len(), 1);
    }
}

/// An empty catalog page still preserves the cursor. Details use the permanent
/// key.
#[tokio::test]
async fn topic_detail_and_pagination() {
    let page = json!({"items":[],"next_cursor":"opaque"});
    let (result, calls) = invoke("topics --all --limit 3 --cursor a+b", vec![page.clone()]).await;
    result.unwrap();
    for part in ["all=true", "limit=3", "cursor=a%2Bb"] {
        assert!(calls[0].1.contains(part));
    }
    assert!(render(&page, Format::Table).contains("No results."));
    let (result, calls) = invoke(
        "topics retired",
        vec![json!({"key":"retired","blocking_release_ids":[]})],
    )
    .await;
    result.unwrap();
    assert_eq!(calls[0].1, "/admin/v1/updates/topics/retired");
}

/// A review never invokes the test, confirm, or step routes.
#[tokio::test]
async fn dry_run_is_a_single_read_and_prints_all_destinations() {
    let report = json!({"count":2,"recipients":[{"address":"first@example.org"},{"address":"last@example.org"}],"review":"hash","exclusions":[{"reason":"unverified"}]});
    for format in [Format::Table, Format::Json] {
        let output = render(&report, format);
        for expected in [
            "first@example.org",
            "last@example.org",
            "hash",
            "unverified",
        ] {
            assert!(output.contains(expected));
        }
    }
    for (args, body) in [
        (
            format!("test {ID} --request {ID} --only-user {ID}"),
            json!({"operation":"test","request":ID,"only_user":ID,"confirm":null}),
        ),
        (
            format!("send {ID} --confirm key --only-user {ID}"),
            json!({"operation":"send","request":null,"only_user":ID,"confirm":"key"}),
        ),
        (
            format!("send {ID}"),
            json!({"operation":"send","request":null,"only_user":null,"confirm":null}),
        ),
    ] {
        let (result, calls) = invoke(&format!("{args} --dry-run"), vec![json!({"count":1,"recipients":[{"address":"one@example.org","user_id":ID}],"review":"hash"})]).await;
        result.unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, Method::POST);
        assert_eq!(
            calls[0].1,
            format!("/admin/v1/updates/releases/{ID}/dry-run")
        );
        assert_eq!(calls[0].2, body);
    }
}

/// A stale review cannot proceed to a step.
#[tokio::test]
async fn stale_review_stops_at_confirmation() {
    let (result, calls) = invoke(
        &format!("send {ID} --confirm key --review stale"),
        vec![
            doctor(),
            json!({"error":{"code":"conflict","message":"review changed"}}),
            json!({"counts":{"frozen":1}}),
        ],
    )
    .await;
    assert!(matches!(result, Err(Error::Api { .. })));
    assert_eq!(calls.len(), 3);
    assert!(calls[1].1.ends_with("/confirm"));
    assert_eq!(calls[2].0, Method::GET);
}

/// Refuse to print a review checksum when the report cannot support it.
#[test]
fn check_complete_selection() {
    let account = Uuid::parse_str(ID).unwrap();
    let mut report =
        json!({"count":1,"recipients":[{"user_id":ID,"address":"recipient@example.org"}]});
    check_selection(&report, Some(account)).unwrap();
    assert!(check_selection(&report, Some(Uuid::nil())).is_err());
    report["count"] = json!(2);
    assert!(check_selection(&report, None).is_err());
}

/// A long reviewed audience uses one authorization and a single pinned
/// revision.
#[tokio::test]
async fn large_batch_confirms_once() {
    let mut replies = vec![doctor(), confirmed()];
    for i in 0..500 {
        replies.push(json!({"submitted":true,"pending":i<499,"wait_ms":0,"recipient_id":Uuid::new_v4(),"outcome":"accepted"}));
    }
    replies.push(json!({"counts":{"accepted":500}}));
    let (result, calls) = invoke(&format!("send {ID} --confirm key --review hash"), replies).await;
    result.unwrap();
    assert_eq!(
        calls.iter().filter(|c| c.1.ends_with("/confirm")).count(),
        1
    );
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.1.ends_with("/step") && c.2["revision"] == 9)
            .count(),
        500
    );
}

/// A provider refusal stops the batch for inspection.
#[tokio::test]
async fn failed_submission_stops_before_next_recipient() {
    let (result,calls)=invoke(&format!("send {ID} --confirm key --review hash"),vec![
        doctor(),confirmed(),
        json!({"submitted":true,"pending":true,"wait_ms":0,"recipient_id":ID,"outcome":"temporary"}),
        json!({"counts":{"failed":1,"pending":1}})
    ]).await;
    assert!(matches!(result, Err(Error::Incomplete(_))));
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[3].0, Method::GET);
}
