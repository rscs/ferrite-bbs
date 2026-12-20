//! The admin endpoint answers `status` and reports itself as a listener.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ferrite_daemon::admin::{self, Request, Response};
use ferrite_daemon::registry::{ListenerState, Registry};
use tokio::sync::watch;

fn config() -> ferrite_config::Config {
    toml::from_str("[station]\ncallsign = \"Q1ABC\"\n").unwrap()
}

/// A per-test endpoint: a socket in a temp dir, or a uniquely named pipe.
fn endpoint(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\ferrite-bbs-test-{}-{name}", std::process::id()))
    } else {
        dir.path().join(format!("{name}.sock"))
    }
}

async fn query_until_up(ep: &Path) -> Response {
    let mut last = None;
    for _ in 0..100 {
        match admin::request(ep, &Request::Status).await {
            Ok(r) => return r,
            Err(e) => last = Some(format!("{e:#}")),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("admin endpoint never came up at {}: {}", ep.display(), last.unwrap_or_default());
}

#[tokio::test(flavor = "multi_thread")]
async fn status_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let ep = endpoint(&dir, "status");
    let registry = Arc::new(Registry::new("test.toml".into(), &config()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn({
        let (ep, registry) = (ep.clone(), registry.clone());
        async move { admin::serve(&ep, registry, stop_rx).await }
    });

    let Response::Status(report) = query_until_up(&ep).await else { panic!("expected status") };
    assert_eq!(report.config_path, "test.toml");
    assert_eq!(report.config.pointer("/station/callsign").unwrap(), "Q1ABC");
    assert_eq!(report.listeners.len(), 1);
    assert_eq!(report.listeners[0].name, "admin");
    assert_eq!(report.listeners[0].state, ListenerState::Listening);

    // A second request, on a new connection, still works.
    assert!(matches!(admin::request(&ep, &Request::Status).await.unwrap(), Response::Status(_)));

    stop_tx.send(true).unwrap();
    server.await.unwrap().unwrap();
    #[cfg(unix)]
    assert!(!ep.exists(), "socket file removed on shutdown");
}

#[tokio::test(flavor = "multi_thread")]
async fn second_daemon_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let ep = endpoint(&dir, "twice");
    let registry = Arc::new(Registry::new("test.toml".into(), &config()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let first = tokio::spawn({
        let (ep, registry, stop_rx) = (ep.clone(), registry.clone(), stop_rx.clone());
        async move { admin::serve(&ep, registry, stop_rx).await }
    });
    query_until_up(&ep).await;

    let err = admin::serve(&ep, registry, stop_rx).await.unwrap_err();
    assert!(err.to_string().contains("already running"), "{err}");

    stop_tx.send(true).unwrap();
    first.await.unwrap().unwrap();
}

#[tokio::test]
async fn bad_request_gets_an_error_response() {
    // Exercised through the public request type: an unknown command can't be
    // built from Request, so send raw JSON instead.
    let dir = tempfile::tempdir().unwrap();
    let ep = endpoint(&dir, "bad");
    let registry = Arc::new(Registry::new("test.toml".into(), &config()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn({
        let ep = ep.clone();
        async move { admin::serve(&ep, registry, stop_rx).await }
    });
    query_until_up(&ep).await;

    let reply = raw_exchange(&ep, b"{\"command\":\"explode\"}\n").await;
    assert!(reply.contains("\"result\":\"error\""), "{reply}");
    assert!(reply.contains("bad request"), "{reply}");

    stop_tx.send(true).unwrap();
    server.await.unwrap().unwrap();
}

async fn raw_exchange(ep: &Path, line: &[u8]) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(ep).await.unwrap();
    #[cfg(windows)]
    let stream = tokio::net::windows::named_pipe::ClientOptions::new().open(ep).unwrap();
    let (read, mut write) = tokio::io::split(stream);
    write.write_all(line).await.unwrap();
    let mut reply = String::new();
    BufReader::new(read).read_line(&mut reply).await.unwrap();
    reply
}

#[tokio::test(flavor = "multi_thread")]
async fn controls_explain_what_is_not_running() {
    let dir = tempfile::tempdir().unwrap();
    let ep = endpoint(&dir, "controls");
    let registry = Arc::new(Registry::new("test.toml".into(), &config()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn({
        let (ep, registry) = (ep.clone(), registry.clone());
        async move { admin::serve(&ep, registry, stop_rx).await }
    });
    query_until_up(&ep).await;

    let r = admin::request(&ep, &Request::NodesBroadcast).await.unwrap();
    assert!(
        matches!(r, Response::Error { ref message } if message.contains("no NET/ROM node")),
        "{r:?}"
    );
    let r =
        admin::request(&ep, &Request::ForwardKick { partner: Some("Q9ZZZ".into()) }).await.unwrap();
    assert!(
        matches!(r, Response::Error { ref message } if message.contains("no forwarding partner Q9ZZZ")),
        "{r:?}"
    );
    let r = admin::request(&ep, &Request::ForwardKick { partner: None }).await.unwrap();
    assert!(
        matches!(r, Response::Error { ref message } if message.contains("isn't running")),
        "{r:?}"
    );

    // With a scheduler attached, a kick for a known partner is passed on.
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    registry.set_kick(tx);
    registry.update_partner("Q2XYZ", |_| {});
    let r =
        admin::request(&ep, &Request::ForwardKick { partner: Some("q2xyz".into()) }).await.unwrap();
    assert!(matches!(r, Response::Ok { .. }), "{r:?}");
    assert_eq!(rx.recv().await, Some(Some("q2xyz".into())));

    stop_tx.send(true).unwrap();
    server.await.unwrap().unwrap();
}
