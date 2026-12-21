//! F124: connections are admitted against explicit limits before any work,
//! held places come back however a connection ends, and `status` shows them.
//! Loopback only; fake calls.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ferrite_core::admission::Admission;
use ferrite_daemon::admin::{self, Request, Response};
use ferrite_store::{Store, StoreHandle};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

fn web() -> ferrite_web::Web {
    let cx = Arc::new(ferrite_mailbox::Context::new(
        StoreHandle::spawn(Store::open_in_memory().unwrap()),
        Arc::new(ferrite_routing::Routes::default()),
        ferrite_routing::Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] },
        None,
        Default::default(),
    ));
    ferrite_web::Web::new(cx, vec![], || serde_json::json!({}))
}

fn tls(dir: &std::path::Path) -> Arc<ferrite_tls::Tls> {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key) = (dir.join("test.pem"), dir.join("test.key"));
    std::fs::write(&cert, pair.cert.pem()).unwrap();
    std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
    ferrite_tls::Tls::load(&cert, &key).unwrap()
}

/// Whether the server closed `c` (read returns 0 or fails) within a moment.
async fn closed(c: &mut TcpStream) -> bool {
    let mut b = [0u8; 16];
    matches!(
        tokio::time::timeout(Duration::from_millis(500), c.read(&mut b)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

async fn until(what: impl Fn() -> bool) {
    for _ in 0..200 {
        if what() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened");
}

/// With room for two handshakes, two clients that never say hello hold
/// both places; a third is closed at once and counted; when one gives up,
/// its place comes back and the next is let in. The server then stops
/// cleanly with handshakes still pending.
#[tokio::test(flavor = "multi_thread")]
async fn https_handshakes_are_limited() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (connections, handshakes) = (Admission::new("web", 10), Admission::new("hs", 2));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let serving =
        tokio::spawn(web().with_places(connections.clone(), handshakes.clone()).serve_tls_until(
            listener,
            tls(dir.path()),
            async move {
                let _ = stop_rx.await;
            },
        ));

    let first = TcpStream::connect(addr).await.unwrap();
    let mut second = TcpStream::connect(addr).await.unwrap();
    until(|| handshakes.stats().active == 2).await;
    let mut third = TcpStream::connect(addr).await.unwrap();
    assert!(closed(&mut third).await, "refused at once");
    until(|| handshakes.stats().refused == 1).await;
    assert_eq!(connections.stats().active, 2, "a refused handshake gives its connection back");

    drop(first);
    until(|| handshakes.stats().active == 1).await;
    let mut fourth = TcpStream::connect(addr).await.unwrap();
    until(|| handshakes.stats().active == 2).await;
    assert!(!closed(&mut fourth).await, "let in: waiting for its hello");
    assert!(!closed(&mut second).await);

    stop_tx.send(()).unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), serving).await;
    assert!(matches!(ended, Ok(Ok(Ok(())))), "{ended:?}");
    until(|| handshakes.stats().active == 0 && connections.stats().active == 0).await;
}

fn pipe(dir: &tempfile::TempDir) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\ferrite-bbs-test-{}-capacity", std::process::id()))
    } else {
        dir.path().join("capacity.sock")
    }
}

async fn status(ep: &std::path::Path) -> ferrite_daemon::registry::StatusReport {
    match admin::request(ep, &Request::Status).await.unwrap() {
        Response::Status(r) => *r,
        other => panic!("{other:?}"),
    }
}

/// Whether the server sent something (a banner) within a few seconds.
async fn banner(c: &mut TcpStream) -> bool {
    let mut b = [0u8; 64];
    matches!(tokio::time::timeout(Duration::from_secs(5), c.read(&mut b)).await, Ok(Ok(n)) if n > 0)
}

/// The daemon's limits, per service: with `per_service = 2`, a third telnet
/// connection is closed before its banner and counted in `status`; when one
/// leaves, the next gets in. The admin endpoint isn't counted.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_is_limited_and_status_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let ep = pipe(&dir);
    let telnet = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = telnet.local_addr().unwrap();
    drop(telnet);
    let config = format!(
        "[station]\ncallsign = 'Q1ABC'\nisolated = true\n[paths]\ndata_dir = '{}'\n\
         [admin]\nsocket = '{}'\n[telnet]\nlisten = ['{addr}']\n\
         [limits]\nper_service = 2\n",
        dir.path().display(),
        ep.display()
    );
    let path = dir.path().join("ferrite.toml");
    std::fs::write(&path, config).unwrap();
    let daemon = tokio::spawn(ferrite_daemon::run(ferrite_config::load(&path).unwrap()));
    for _ in 0..200 {
        if admin::request(&ep, &Request::Status).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut one = TcpStream::connect(addr).await.unwrap();
    let mut two = TcpStream::connect(addr).await.unwrap();
    assert!(banner(&mut one).await && banner(&mut two).await);
    let mut three = TcpStream::connect(addr).await.unwrap();
    assert!(closed(&mut three).await, "the third is turned away");

    let report = status(&ep).await;
    let telnet = report.capacity.iter().find(|p| p.name == "telnet").expect("telnet places");
    assert_eq!((telnet.active, telnet.limit, telnet.refused), (2, 2, 1), "{:?}", report.capacity);
    assert_eq!(report.capacity[0].name, "connections");
    let store = report.store.expect("the store queue");
    assert_eq!(store.capacity, ferrite_store::DEFAULT_CAPACITY);

    drop(one);
    let mut seen = None;
    for _ in 0..100 {
        let r = status(&ep).await;
        let t = r.capacity.iter().find(|p| p.name == "telnet").unwrap().active;
        if t == 1 {
            seen = Some(t);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen, Some(1), "the place came back when the client left");
    let mut four = TcpStream::connect(addr).await.unwrap();
    assert!(banner(&mut four).await, "let in again");
    daemon.abort();
}
