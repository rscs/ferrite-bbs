//! Operator tools checked end to end: the routing rehearsal, config
//! conversion, certificate rotation, and APRS receive-only. Temporary
//! directories and loopback only. Fake calls throughout.

use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use ferrite_store::{NewMessage, Store};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ferrite-bbs")).current_dir(dir).args(args).output().unwrap()
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)
}

fn rehearse(dir: &Path, corpus: &str, extra: &[&str]) -> Output {
    let mut args = vec![
        "route",
        "simulate",
        "--callsign",
        "Q1ABC",
        "--routes",
        "routes.toml",
        "--corpus",
        corpus,
    ];
    args.extend_from_slice(extra);
    cli(dir, &args)
}

/// F78: a corpus that doesn't exist fails without being created, and one
/// with nothing in it fails unless that's said to be fine.
#[test]
fn a_rehearsal_needs_a_real_corpus() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(d.join("routes.toml"), "").unwrap();
    let out = rehearse(d, "typo.db", &[]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(!d.join("typo.db").exists(), "not created");

    drop(Store::open(&d.join("empty.db")).unwrap());
    let before = std::fs::read(d.join("empty.db")).unwrap();
    let out = rehearse(d, "empty.db", &[]);
    assert!(!out.status.success() && text(&out).contains("nothing was compared"), "{}", text(&out));
    assert!(rehearse(d, "empty.db", &["--allow-empty"]).status.success());
    assert_eq!(std::fs::read(d.join("empty.db")).unwrap(), before, "opened read-only");
}

/// F79: mail that was only forwarded is replayed, and where it was queued
/// is compared; what's left out is counted by reason.
#[test]
fn forwarding_only_mail_is_replayed() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    {
        let mut s = Store::open(&d.join("live.db")).unwrap();
        s.transaction(|tx| {
            let id = tx.insert_message(&NewMessage {
                origin: "test".into(),
                to_addr: Some("pat@example.org".into()),
                kind: Some('P'),
                raw: b"Subject: queued\r\n\r\nbody\r\n".to_vec(),
                ..Default::default()
            })?;
            tx.queue_forward(id, "SMTP")?;
            // A Sent upload: never filed or queued.
            tx.insert_message(&NewMessage {
                origin: "imap:Q3DEF".into(),
                raw: b"Subject: sent\r\n\r\nx\r\n".to_vec(),
                ..Default::default()
            })?;
            Ok(())
        })
        .unwrap();
        assert_eq!(s.corpus().unwrap().len(), 1);
        assert_eq!(s.corpus().unwrap()[0].forwarded, ["SMTP"]);
        assert_eq!(
            s.corpus_left_out().unwrap(),
            ferrite_store::CorpusLeftOut { killed: 0, unfiled: 1 }
        );
    }
    std::fs::write(d.join("routes.toml"), "[[internet]]\ndeliver = [\"!smtp\"]\n").unwrap();
    let out = rehearse(d, "live.db", &[]);
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("replayed 1 messages (1 forwarded only): 1 placed as stored"), "{t}");
    assert!(
        t.contains("forwarding compared for 1") && t.contains("1 never filed or queued"),
        "{t}"
    );

    // Rules that would send it elsewhere: a difference.
    std::fs::write(d.join("routes.toml"), "[[internet]]\ndeliver = [\"pat\"]\n").unwrap();
    let out = rehearse(d, "live.db", &[]);
    assert!(!out.status.success(), "{}", text(&out));
}

const AUTOEXEC: &str =
    "ax25 mycall q1abc\naprs server add aprs.example.org 14580\naprs logon call Q1ABC-4 12345\n";

fn convert(d: &Path, autoexec: &str, secrets: Option<&str>) -> Output {
    std::fs::write(d.join("autoexec.nos"), autoexec).unwrap();
    let mut args = vec!["convert-jnos-config", "autoexec.nos", "--output", "station.toml"];
    if let Some(s) = secrets {
        args.extend_from_slice(&["--secrets", s]);
    }
    cli(d, &args)
}

/// F80: the config names the secrets file asked for: another name, or
/// another directory, even with an unrelated secrets.toml beside it.
#[test]
fn the_config_names_the_chosen_secrets_file() {
    for secrets in ["other.toml", "private/other.toml"] {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::create_dir(d.join("private")).unwrap();
        std::fs::write(d.join("secrets.toml"), "aprs_passcode = 11111\n").unwrap();
        let out = convert(d, AUTOEXEC, Some(secrets));
        assert!(out.status.success(), "{secrets}: {}", text(&out));
        let loaded = ferrite_config::load(&d.join("station.toml")).unwrap();
        assert_eq!(loaded.secrets.aprs_passcode, Some(12345), "{secrets}");
    }
}

/// F81: a conversion that can't finish leaves nothing behind, so it can be
/// run again: a missing directory, the same file twice, or output that
/// doesn't load.
#[test]
fn a_failed_conversion_leaves_nothing() {
    let cases: [(&str, Option<&str>); 3] = [
        (AUTOEXEC, Some("missing/other.toml")),
        (AUTOEXEC, Some("station.toml")),
        (
            "ax25 mycall q1abc\naprs server add aprs.example.org 14580\naprs logon call Q1ABC-4 99999\n",
            None,
        ),
    ];
    for (autoexec, secrets) in cases {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let out = convert(d, autoexec, secrets);
        assert!(!out.status.success(), "{secrets:?}: {}", text(&out));
        let left: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "autoexec.nos")
            .collect();
        assert!(left.is_empty(), "{secrets:?}: left {left:?}");
        // And the same conversion, fixed, works.
        let out = convert(d, AUTOEXEC, None);
        assert!(out.status.success(), "retry: {}", text(&out));
    }
}

/// F82: receive-only (-1) survives conversion and loads.
#[test]
fn receive_only_survives_conversion() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let out = convert(
        d,
        "ax25 mycall q1abc\naprs server add aprs.example.org 14580\naprs logon call Q1ABC-4 -1\n",
        None,
    );
    assert!(out.status.success(), "{}", text(&out));
    let loaded = ferrite_config::load(&d.join("station.toml")).unwrap();
    assert_eq!(loaded.secrets.aprs_passcode, Some(-1));
}

/// F82: a receive-only client logs what it hears and sends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_receive_only_client_listens_and_never_beacons() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("aprs.log");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = ferrite_aprs::Config {
        server: Some(listener.local_addr().unwrap().to_string()),
        log: Some(log.clone()),
        beacon: ferrite_aprs::Beacon {
            interval_minutes: 10,
            status: Some("test beacon".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(ferrite_aprs::run(cfg, "Q1ABC".into(), -1, rx));
    let (sock, _) = listener.accept().await.unwrap();
    let mut c = BufReader::new(sock);
    let mut l = String::new();
    c.read_line(&mut l).await.unwrap();
    assert!(l.contains(" pass -1 "), "{l}");
    c.get_mut()
        .write_all(b"# logresp Q1ABC unverified, server TEST\r\nQ2XYZ>APRS,TCPIP*:>heard here\r\n")
        .await
        .unwrap();
    l.clear();
    let sent = tokio::time::timeout(Duration::from_secs(7), c.read_line(&mut l)).await;
    task.abort();
    assert!(matches!(sent, Err(_) | Ok(Ok(0))), "sent: {l}");
    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(logged.contains("Q2XYZ>APRS,TCPIP*:>heard here"), "{logged}");
}

/// F83: a new certificate is noticed by its contents, even with the old
/// files' times kept; one half-written (cert without its key) is refused and
/// the old one stays until the pair is complete.
#[test]
fn certificate_rotation_by_content() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    let stamp = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let pair = || {
        let c = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        (c.cert.pem(), c.signing_key.serialize_pem())
    };
    let write = |path: &Path, body: &str| {
        std::fs::write(path, body).unwrap();
        std::fs::OpenOptions::new().write(true).open(path).unwrap().set_modified(stamp).unwrap();
    };
    let (c1, k1) = pair();
    write(&cert, &c1);
    write(&key, &k1);
    let tls = ferrite_tls::Tls::load(&cert, &key).unwrap();
    let first = tls.fingerprint();
    assert!(!tls.reload_if_changed().unwrap(), "nothing changed");

    let (c2, k2) = pair();
    write(&cert, &c2);
    assert!(tls.reload_if_changed().is_err(), "the new cert with the old key doesn't load");
    assert_eq!(tls.fingerprint(), first, "the old one stays in use");
    write(&key, &k2);
    assert!(tls.reload_if_changed().unwrap(), "same times, new contents");
    assert_ne!(tls.fingerprint(), first);
}
