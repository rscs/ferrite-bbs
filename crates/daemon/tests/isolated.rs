//! `[station] isolated = true` runs the whole daemon without reaching out: no
//! APRS-IS, no convers link, no forwarding calls. The same config without it
//! connects to both, so the test would notice if isolation stopped working.

use std::path::PathBuf;
use std::time::Duration;

use ferrite_daemon::admin::{self, Request, Response};
use tokio::net::TcpListener;

fn pipe(name: &str, dir: &tempfile::TempDir) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\ferrite-bbs-test-{}-{name}", std::process::id()))
    } else {
        dir.path().join(format!("{name}.sock"))
    }
}

/// Starts the daemon and reports whether the fake APRS-IS server and the fake
/// convers hub each got a connection within a few seconds.
async fn reaches_out(isolated: bool) -> (bool, bool) {
    let dir = tempfile::tempdir().unwrap();
    let aprs = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let telnet = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let telnet_addr = telnet.local_addr().unwrap();
    drop(telnet);
    let ep = pipe(if isolated { "isolated" } else { "connected" }, &dir);
    let config = format!(
        "[station]\ncallsign = \"Q1ABC\"\nisolated = {isolated}\n\
         [paths]\ndata_dir = '{data}'\n\
         [admin]\nsocket = '{ep}'\n\
         [telnet]\nlisten = [\"{telnet_addr}\"]\n\
         [aprs]\nserver = \"{aprs_addr}\"\n\
         [convers]\nlink = \"{hub_addr}\"\n",
        data = dir.path().display(),
        ep = ep.display(),
        aprs_addr = aprs.local_addr().unwrap(),
        hub_addr = hub.local_addr().unwrap(),
    );
    let path = dir.path().join("ferrite.toml");
    std::fs::write(&path, config).unwrap();
    let loaded = ferrite_config::load(&path).unwrap();
    let daemon = tokio::spawn(ferrite_daemon::run(loaded));

    // Wait until it's up and says what it is.
    let mut report = None;
    for _ in 0..200 {
        if let Ok(Response::Status(r)) = admin::request(&ep, &Request::Status).await {
            report = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let report = report.expect("the daemon's admin endpoint never came up");
    assert_eq!(
        report.config.pointer("/station/isolated").and_then(serde_json::Value::as_bool),
        Some(isolated)
    );
    let kick = admin::request(&ep, &Request::ForwardKick { partner: None }).await.unwrap();
    if isolated {
        assert!(
            matches!(kick, Response::Error { ref message } if message.contains("isolated")),
            "{kick:?}"
        );
    }

    let wait = Duration::from_secs(3);
    let (a, h) = tokio::join!(
        tokio::time::timeout(wait, aprs.accept()),
        tokio::time::timeout(wait, hub.accept())
    );
    daemon.abort();
    (a.is_ok(), h.is_ok())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_isolated_station_sends_nothing() {
    assert_eq!(reaches_out(true).await, (false, false));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connected_station_does_reach_out() {
    assert_eq!(reaches_out(false).await, (true, true));
}
