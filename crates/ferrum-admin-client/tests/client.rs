//! The client against an in-process admin server: revisions, `If-Match`, error mapping and the canonical diff.

use std::sync::Arc;

use ferrum_admin::{AdminEndpoint, AdminServer, ConfigService, MemoryAuditSink, NoopApplier};
use ferrum_admin_client::error::exit;
use ferrum_admin_client::render::{self, Kind};
use ferrum_admin_client::transport::DEFAULT_TIMEOUT;
use ferrum_admin_client::{Client, ClientError, Document, Target, TlsSettings, Transport};
use tokio::net::TcpListener;

const TOKEN: &str = "0123456789abcdef0123456789abcdef-admin-token";

fn config_yaml(prefix: &str) -> String {
    format!(
        "apiVersion: ferrum.io/v1alpha1
listeners:
  - {{name: public, bind: '127.0.0.1:8080', protocol: http}}
routes:
  - {{id: r, listener: public, host: a.example.com, pathPrefix: '{prefix}', upstream: u}}
upstreams:
  - id: u
    endpoints: [{{address: '127.0.0.1:9001', weight: 1}}]
"
    )
}

async fn server() -> std::net::SocketAddr {
    let config = ferrum_config::parse(config_yaml("/one").as_bytes()).unwrap();
    let manager = Arc::new(ConfigService::open(config, 5, None, Arc::new(NoopApplier)).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = AdminServer::new(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp(addr),
        1 << 20,
        manager,
        Arc::new(MemoryAuditSink::new(100)),
        None,
    )
    .unwrap();
    tokio::spawn(async move { server.serve_tcp(listener, std::future::pending()).await });
    addr
}

fn client(addr: std::net::SocketAddr, token: Option<&str>) -> Client {
    let target = Target::parse(&format!("http://{addr}")).unwrap();
    let transport = Transport::new(target, &TlsSettings::default(), DEFAULT_TIMEOUT).unwrap();
    Client::new(transport, token.map(str::to_owned)).unwrap()
}

fn document(prefix: &str) -> Document {
    Document::from_file(
        std::path::Path::new("ferrum.yaml"),
        config_yaml(prefix).into_bytes(),
    )
}

#[tokio::test]
async fn read_write_and_roll_back_with_revisions() {
    let addr = server().await;
    let client = client(addr, Some(TOKEN));
    assert!(client.ready().await.unwrap());
    let read = client.config(false).await.unwrap();
    assert_eq!(read.revision, 1);
    assert_eq!(read.document()["routes"][0]["pathPrefix"], "/one");

    let valid = client.validate(&document("/two")).await.unwrap();
    assert_eq!(valid["valid"], true);
    let written = client
        .put_config(&document("/two"), read.revision)
        .await
        .unwrap();
    assert_eq!(written["revision"], 2);
    assert_eq!(written["previousRevision"], 1);

    // The revision read before the write is stale now: 412, which the CLI reports with its own exit code.
    let error = client
        .put_config(&document("/three"), read.revision)
        .await
        .unwrap_err();
    match &error {
        ClientError::Api(api) => {
            assert_eq!(api.status, 412);
            assert_eq!(api.code, "revision_conflict");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(error.exit_code(), exit::CONFLICT);

    let status = client.status().await.unwrap();
    assert_eq!(status["retainedRevisions"], serde_json::json!([1]));
    let rolled = client.rollback(1, 2).await.unwrap();
    assert_eq!(rolled["revision"], 3);
    assert_eq!(
        client.config(false).await.unwrap().document()["routes"][0]["pathPrefix"],
        "/one"
    );
}

#[tokio::test]
async fn server_errors_keep_code_field_and_request_id() {
    let addr = server().await;
    let error = client(addr, Some(TOKEN))
        .validate(&document("/two").clone_with(
            b"apiVersion: ferrum.io/v1alpha1\nlisteners: []\nroutes: []\nupstreams: []\nbogus: 1\n",
        ))
        .await
        .unwrap_err();
    let ClientError::Api(api) = &error else {
        panic!("{error:?}")
    };
    assert_eq!(api.status, 422);
    assert_eq!(api.code, "invalid_config");
    assert_eq!(api.field.as_deref(), Some("bogus"));
    assert!(api.request_id.is_some());
    assert_eq!(error.exit_code(), exit::FAILURE);

    let unauthenticated = client(addr, None).status().await.unwrap_err();
    assert!(
        matches!(&unauthenticated, ClientError::Api(api) if api.status == 401 && api.code == "unauthenticated")
    );
    let forbidden = client(addr, Some("x".repeat(48).as_str()))
        .status()
        .await
        .unwrap_err();
    assert!(matches!(&forbidden, ClientError::Api(api) if api.status == 403));
}

/// The canonical text of the local file equals the server's view of the same configuration, whatever the key
/// order or format of the file, so `diff` shows only real changes.
#[tokio::test]
async fn local_and_live_documents_print_identically() {
    let addr = server().await;
    let live = client(addr, Some(TOKEN)).config(false).await.unwrap();
    let live_text = render::yaml(Kind::Config, live.document());
    let local = render::local(Kind::Config, config_yaml("/one").as_bytes()).unwrap();
    assert_eq!(render::yaml(Kind::Config, &local.value), live_text);
    let json = serde_json::to_string(live.document()).unwrap();
    let from_json = render::local(Kind::Config, json.as_bytes()).unwrap();
    assert_eq!(render::yaml(Kind::Config, &from_json.value), live_text);
    let changed = render::local(Kind::Config, config_yaml("/two").as_bytes()).unwrap();
    let diff = ferrum_admin_client::diff::unified(
        "live",
        "file",
        &live_text,
        &render::yaml(Kind::Config, &changed.value),
        0,
        false,
    )
    .unwrap();
    assert!(
        diff.contains("-  pathPrefix: /one\n+  pathPrefix: /two\n"),
        "{diff}"
    );
}

#[tokio::test]
async fn unreachable_server_is_a_connection_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let error = client(addr, Some(TOKEN)).status().await.unwrap_err();
    assert!(matches!(error, ClientError::Connect(_)), "{error:?}");
    assert_eq!(error.exit_code(), exit::FAILURE);
}

trait CloneWith {
    fn clone_with(&self, bytes: &[u8]) -> Document;
}

impl CloneWith for Document {
    fn clone_with(&self, bytes: &[u8]) -> Document {
        Document {
            bytes: bytes.to_vec().into(),
            content_type: self.content_type,
        }
    }
}
