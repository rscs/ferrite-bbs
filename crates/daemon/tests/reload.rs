//! Reloading the configuration of a running daemon: live changes apply,
//! restart-only ones are reported, and a broken file changes nothing.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ferrite_daemon::admin::{self, Request, Response};
use tokio::io::AsyncReadExt;

fn endpoint(dir: &tempfile::TempDir) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\ferrite-bbs-test-{}-reload", std::process::id()))
    } else {
        dir.path().join("reload.sock")
    }
}

fn config(dir: &tempfile::TempDir, ep: &Path, telnet: std::net::SocketAddr, extra: &str) -> String {
    format!(
        "[station]\ncallsign = \"Q1ABC\"\nisolated = true\n\
         [paths]\ndata_dir = '{}'\n[admin]\nsocket = '{}'\n\
         [telnet]\nlisten = [\"{telnet}\"]\n{extra}",
        dir.path().display(),
        ep.display()
    )
}

/// Whether the telnet listener lets us in: a refused connection is closed
/// before the banner.
async fn let_in(addr: std::net::SocketAddr) -> bool {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 64];
    matches!(tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await, Ok(Ok(n)) if n > 0)
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_applies_live_settings_and_reports_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let ep = endpoint(&dir);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let telnet = l.local_addr().unwrap();
    drop(l);
    let path = dir.path().join("ferrite.toml");
    std::fs::write(&path, config(&dir, &ep, telnet, "")).unwrap();
    std::fs::write(dir.path().join("routes.toml"), "").unwrap();
    let daemon = tokio::spawn(ferrite_daemon::run(ferrite_config::load(&path).unwrap()));
    for _ in 0..200 {
        if admin::request(&ep, &Request::Status).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(let_in(telnet).await);

    // A live change (telnet's access list, a partner) and one that needs a
    // restart (the convers link).
    std::fs::write(
        &path,
        config(
            &dir,
            &ep,
            telnet,
            "permit = [\"192.0.2.0/24\"]\n[convers]\nlink = \"hub.example.org:3600\"\n",
        ),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("routes.toml"),
        "[[partner]]\ncall = \"Q2XYZ\"\nqueues = [\"q2xyz\"]\n",
    )
    .unwrap();
    let r = admin::request(&ep, &Request::Reload).await.unwrap();
    let Response::Ok { message } = r else { panic!("{r:?}") };
    assert!(message.contains("(1 partner)"), "{message}");
    assert!(message.contains("applied [telnet] permit"), "{message}");
    assert!(message.contains("needs a restart: [convers]"), "{message}");
    assert!(!let_in(telnet).await, "127.0.0.1 is no longer permitted");
    let Response::Status(s) = admin::request(&ep, &Request::Status).await.unwrap() else {
        panic!()
    };
    assert!(s.reloaded_at.is_some());
    assert_eq!(s.pending_restart, ["[convers]"]);

    // A broken file: refused with its line, and nothing changes.
    std::fs::write(&path, config(&dir, &ep, telnet, "permit = \"not a list\"\n")).unwrap();
    let r = admin::request(&ep, &Request::Reload).await.unwrap();
    let Response::Error { message } = r else { panic!("{r:?}") };
    assert!(message.starts_with("not reloaded:") && message.contains("ferrite.toml:"), "{message}");
    assert!(!let_in(telnet).await, "the last good access list still applies");

    // Fixed: back in.
    std::fs::write(&path, config(&dir, &ep, telnet, "")).unwrap();
    assert!(matches!(admin::request(&ep, &Request::Reload).await.unwrap(), Response::Ok { .. }));
    assert!(let_in(telnet).await);
    daemon.abort();
}
