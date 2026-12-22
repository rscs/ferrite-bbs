//! A33.1: the five services with plain and TLS listeners, started by one
//! helper. Each listener keeps its own name and address in status and its
//! own admission place; a failed bind fails only its own listener; a
//! permit-only reload reaches both of a pair; shutdown frees every port.
//! Loopback only, fake calls.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ferrite_daemon::admin::{self, Request, Response};
use ferrite_daemon::registry::{ListenerState, StatusReport};
use tokio::io::AsyncReadExt;

const PAIRS: [(&str, &str, &str); 5] = [
    ("smtp", "smtp", "smtps"),
    ("imap", "imap", "imaps"),
    ("nntp", "nntp", "nntps"),
    ("irc", "irc", "ircs"),
    ("pop3", "pop3", "pop3s"),
];

fn free() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

fn pipe(dir: &tempfile::TempDir) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\ferrite-bbs-test-{}-pairs", std::process::id()))
    } else {
        dir.path().join("pairs.sock")
    }
}

async fn status(ep: &std::path::Path) -> StatusReport {
    match admin::request(ep, &Request::Status).await.unwrap() {
        Response::Status(r) => *r,
        other => panic!("{other:?}"),
    }
}

/// Whether a connection gets anything before it's closed (a refused one is
/// closed at once; a TLS port says nothing until the client speaks, so
/// "still open after a moment" counts as let in there).
async fn let_in(addr: SocketAddr, speaks_first: bool) -> bool {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut b = [0u8; 64];
    match tokio::time::timeout(Duration::from_millis(700), s.read(&mut b)).await {
        Ok(Ok(n)) => n > 0,
        Ok(Err(_)) => false,
        Err(_) => !speaks_first,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn paired_listeners_keep_their_names_places_and_permits() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().display().to_string().replace('\\', "/");
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(dir.path().join("c.pem"), c.cert.pem()).unwrap();
    std::fs::write(dir.path().join("k.pem"), c.signing_key.serialize_pem()).unwrap();
    let ep = pipe(&dir);

    // One address of each listener; nntps's is taken already, so its bind
    // fails, and it alone.
    let addrs: Vec<(SocketAddr, SocketAddr)> = PAIRS.iter().map(|_| (free(), free())).collect();
    let taken = std::net::TcpListener::bind(addrs[2].1).unwrap();
    let write = |imap_permit: &str| {
        let mut cfg = format!(
            "[station]\ncallsign = 'Q1ABC'\nisolated = true\n[paths]\ndata_dir = '{d}'\n\
             [admin]\nsocket = '{}'\n[tls]\ncert = '{d}/c.pem'\nkey = '{d}/k.pem'\n",
            ep.display()
        );
        for ((section, _, _), (plain, tls)) in PAIRS.iter().zip(&addrs) {
            cfg.push_str(&format!("[{section}]\nlisten = ['{plain}']\nlisten_tls = ['{tls}']\n"));
            if *section == "imap" {
                cfg.push_str(&format!("permit = ['{imap_permit}']\n"));
            }
        }
        std::fs::write(dir.path().join("ferrite.toml"), cfg).unwrap();
    };
    write("127.0.0.0/8");
    let loaded = ferrite_config::load(&dir.path().join("ferrite.toml")).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(ferrite_daemon::run_until(
        loaded,
        async move {
            let _ = stopped.await;
        },
        Duration::from_secs(2),
    ));
    let mut report = None;
    for _ in 0..300 {
        if let Ok(Response::Status(r)) = admin::request(&ep, &Request::Status).await
            && r.listeners.iter().filter(|l| l.state != ListenerState::Starting).count() >= 10
        {
            report = Some(*r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let report = report.expect("every listener settled");

    // Names and addresses, one entry each; the taken one failed alone.
    for ((_, plain_name, tls_name), (plain, tls)) in PAIRS.iter().zip(&addrs) {
        for (name, addr) in [(plain_name, plain), (tls_name, tls)] {
            let l = report
                .listeners
                .iter()
                .find(|l| l.name == *name && l.address == addr.to_string())
                .unwrap_or_else(|| panic!("{name} on {addr}: {:?}", report.listeners));
            let want_failed = *name == "nntps";
            assert_eq!(
                matches!(l.state, ListenerState::Failed { .. }),
                want_failed,
                "{name}: {l:?}"
            );
            if !want_failed {
                assert_eq!(l.state, ListenerState::Listening, "{name}");
            }
        }
    }
    // Admission places, per name, for each listener that bound (the failed
    // one never takes connections, so it has none).
    for (_, plain_name, tls_name) in PAIRS {
        for name in [plain_name, tls_name] {
            let has = report.capacity.iter().any(|p| p.name == name);
            assert_eq!(has, name != "nntps", "{name}: {:?}", report.capacity);
        }
    }
    // A connection counts against its own listener's name only.
    let imap = tokio::net::TcpStream::connect(addrs[1].0).await.unwrap();
    let mut seen = false;
    for _ in 0..100 {
        let r = status(&ep).await;
        let active = |n: &str| r.capacity.iter().find(|p| p.name == n).unwrap().active;
        if active("imap") == 1 {
            assert_eq!(active("imaps"), 0);
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(seen, "the imap place was taken");
    drop(imap);

    // A permit-only reload reaches both of the pair.
    assert!(let_in(addrs[1].0, true).await && let_in(addrs[1].1, false).await);
    write("192.0.2.0/24");
    let reloaded = admin::request(&ep, &Request::Reload).await.unwrap();
    assert!(matches!(reloaded, Response::Ok { .. }), "{reloaded:?}");
    assert!(!let_in(addrs[1].0, true).await, "imap refuses loopback now");
    assert!(!let_in(addrs[1].1, false).await, "imaps too");
    assert!(let_in(addrs[0].0, true).await, "other services unchanged");

    // Shutdown frees every port that was bound.
    drop(taken);
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), daemon).await.unwrap().unwrap().unwrap();
    for (plain, tls) in &addrs {
        for a in [plain, tls] {
            std::net::TcpListener::bind(a).unwrap_or_else(|e| panic!("{a} still held: {e}"));
        }
    }
}
