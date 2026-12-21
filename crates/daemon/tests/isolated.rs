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

/// Reads until `needle` arrives; returns what came after `seen`'s old end.
async fn read_to(s: &mut tokio::net::TcpStream, seen: &mut Vec<u8>, needle: &str) -> String {
    use tokio::io::AsyncReadExt;
    let start = seen.len();
    let read = async {
        while !String::from_utf8_lossy(&seen[start..]).contains(needle) {
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed waiting for {needle:?}: {}", String::from_utf8_lossy(seen));
            seen.extend_from_slice(&buf[..n]);
        }
    };
    if tokio::time::timeout(Duration::from_secs(10), read).await.is_err() {
        panic!("no {needle:?}: {}", String::from_utf8_lossy(seen));
    }
    String::from_utf8_lossy(&seen[start..]).into_owned()
}

/// Logs in over telnet as Q3DEF, runs `WX`, and returns what came back up to
/// the next prompt.
async fn run_gateway(telnet: std::net::SocketAddr) -> String {
    use tokio::io::AsyncWriteExt;
    let mut s = tokio::net::TcpStream::connect(telnet).await.unwrap();
    let mut seen = Vec::new();
    read_to(&mut s, &mut seen, "login:").await;
    s.write_all(b"Q3DEF\r\n").await.unwrap();
    read_to(&mut s, &mut seen, "Password").await;
    s.write_all(b"gate-pass\r\n").await.unwrap();
    read_to(&mut s, &mut seen, "X >").await;
    s.write_all(b"WX\r\n").await.unwrap();
    let out = read_to(&mut s, &mut seen, "X >").await;
    let _ = s.write_all(b"B\r\n").await;
    out
}

/// F118: a configured gateway doesn't connect out from an isolated station,
/// before or after a reload of `[mailbox]`; the same config without
/// isolation does connect.
async fn gateway_reaches_out(isolated: bool) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let finger = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let finger_addr = finger.local_addr().unwrap();
    let (hits_tx, mut hits) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = finger.accept().await {
            let _ = hits_tx.send(());
            let mut buf = [0u8; 64];
            let _ = c.read(&mut buf).await;
            let _ = c.write_all(b"Sunny, 20 C\r\n").await;
        }
    });
    let telnet = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let telnet_addr = telnet.local_addr().unwrap();
    drop(telnet);
    let ep = pipe(if isolated { "gateway-isolated" } else { "gateway-connected" }, &dir);
    let write_config = |description: &str| {
        let config = format!(
            "[station]\ncallsign = \"Q1ABC\"\nisolated = {isolated}\n\
             [paths]\ndata_dir = '{data}'\n\
             [admin]\nsocket = '{ep}'\n\
             [telnet]\nlisten = [\"{telnet_addr}\"]\n\
             [[mailbox.gateway]]\nname = \"WX\"\nkind = \"finger\"\n\
             target = \"nyc@{finger_addr}\"\ndescription = \"{description}\"\n",
            data = dir.path().display(),
            ep = ep.display(),
        );
        let path = dir.path().join("ferrite.toml");
        std::fs::write(&path, config).unwrap();
        path
    };
    let path = write_config("weather");
    {
        let mut store = ferrite_store::Store::open(&dir.path().join("ferrite.db")).unwrap();
        store
            .transaction(|tx| {
                let id = tx.upsert_user(&ferrite_store::UserRecord {
                    login: "Q3DEF".into(),
                    callsign: Some("Q3DEF".into()),
                    ..Default::default()
                })?;
                tx.set_roles(id, "user")?;
                tx.set_password_hash(id, &ferrite_store::auth::hash_password("gate-pass").unwrap())
            })
            .unwrap();
    }
    let daemon = tokio::spawn(ferrite_daemon::run(ferrite_config::load(&path).unwrap()));
    for _ in 0..200 {
        if admin::request(&ep, &Request::Status).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let first = run_gateway(telnet_addr).await;
    // A reload of `[mailbox]` (the gateway list is live) changes nothing.
    write_config("weather, reloaded");
    let reloaded = admin::request(&ep, &Request::Reload).await.unwrap();
    assert!(matches!(reloaded, Response::Ok { .. }), "{reloaded:?}");
    let second = run_gateway(telnet_addr).await;
    daemon.abort();

    let connected = hits.try_recv().is_ok();
    for out in [&first, &second] {
        if isolated {
            assert!(out.contains("gateways are off while this station is isolated"), "{out}");
            assert!(!out.contains("Sunny"), "{out}");
        } else {
            assert!(out.contains("Sunny, 20 C"), "{out}");
        }
    }
    connected
}

#[tokio::test(flavor = "multi_thread")]
async fn an_isolated_station_has_no_gateways() {
    assert!(!gateway_reaches_out(true).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connected_station_has_its_gateways() {
    assert!(gateway_reaches_out(false).await);
}
