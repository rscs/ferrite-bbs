//! The CLI and a daemon of another version (A36.2): `status` and `ready`
//! talk to whatever daemon is running, which after an upgrade or a rollback
//! may not be the same build. A report from the shipped release still reads;
//! fields added or dropped since, and states this build doesn't know, are
//! tolerated; and `ready` says when it can't read an answer, rather than
//! calling it no answer. Fake calls only.

use std::path::PathBuf;
use std::process::Command;

use ferrite_daemon::admin::{Request, Response};
use ferrite_daemon::registry::{ListenerState, StatusReport};

/// A status report from 0.1.0, as its daemon sent it (pid, build, and times
/// rounded off). Never regenerate it: it stands for daemons already out there.
const SHIPPED: &str = include_str!("fixtures/status-0.1.0.json");

fn shipped() -> serde_json::Value {
    serde_json::from_str(SHIPPED).unwrap()
}

#[test]
fn the_shipped_report_still_reads() {
    let r: StatusReport = serde_json::from_value(shipped()).unwrap();
    assert_eq!(r.version, "0.1.0");
    assert!(r.ready);
    assert_eq!(r.listeners.len(), 1);
    assert_eq!(r.listeners[0].name, "telnet");
    assert_eq!(r.listeners[0].state, ListenerState::Listening);
    assert_eq!(r.config.pointer("/station/callsign").unwrap(), "Q1ABC");
    // And as the admin endpoint frames it.
    let mut line = shipped();
    line["result"] = "status".into();
    let Response::Status(r) = serde_json::from_value(line).unwrap() else { panic!("not a status") };
    assert_eq!(r.version, "0.1.0");
}

#[test]
fn optional_fields_may_be_missing() {
    let mut old = shipped();
    let o = old.as_object_mut().unwrap();
    for field in [
        "build",
        "capacity",
        "listeners",
        "links",
        "partners",
        "partners_refreshed_at",
        "sessions",
        "pending_restart",
        "reloaded_at",
        "forward_generation",
        "config_generation",
        "stopped_workers",
    ] {
        o.remove(field);
    }
    let r: StatusReport = serde_json::from_value(old.clone()).unwrap();
    assert!(r.ready && r.capacity.is_empty() && r.stopped_workers.is_empty());
    assert!(r.listeners.is_empty() && r.links.is_empty() && r.sessions.is_empty());

    // Without `ready` at all, the daemon isn't taken to be ready.
    old.as_object_mut().unwrap().remove("ready");
    let r: StatusReport = serde_json::from_value(old).unwrap();
    assert!(!r.ready);
}

#[test]
fn extra_fields_are_ignored() {
    let mut newer = shipped();
    newer["something_new"] = serde_json::json!({"nested": [1, 2, 3]});
    newer["listeners"][0]["also_new"] = "x".into();
    let r: StatusReport = serde_json::from_value(newer).unwrap();
    assert_eq!(r.listeners[0].state, ListenerState::Listening);
}

#[test]
fn an_unfamiliar_listener_state_reads_as_unknown() {
    let mut newer = shipped();
    newer["listeners"][0]["state"] = serde_json::json!({"state": "draining", "until": 5});
    let r: StatusReport = serde_json::from_value(newer).unwrap();
    assert_eq!(r.listeners[0].state, ListenerState::Unknown);
    // Known states are unchanged on the wire.
    let failed = ListenerState::Failed { error: "boom".into() };
    let json = serde_json::to_value(&failed).unwrap();
    assert_eq!(json, serde_json::json!({"state": "failed", "error": "boom"}));
}

/// A stand-in daemon on the admin endpoint that answers every connection
/// with `reply`, whatever it's asked.
fn fake_daemon(
    name: &str,
    reply: String,
) -> (PathBuf, tempfile::TempDir, std::thread::JoinHandle<()>) {
    let dir = tempfile::tempdir().unwrap();
    let ep = if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\ferrite-bbs-compat-{}-{name}", std::process::id()))
    } else {
        dir.path().join(format!("{name}.sock"))
    };
    let (up_tx, up_rx) = std::sync::mpsc::channel();
    let thread = {
        let ep = ep.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(serve_once(ep, reply, up_tx));
        })
    };
    up_rx.recv().unwrap();
    (ep, dir, thread)
}

/// Answers one connection: reads the request line, sends `reply`.
async fn serve_once(ep: PathBuf, reply: String, up: std::sync::mpsc::Sender<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    #[cfg(unix)]
    let stream = {
        let listener = tokio::net::UnixListener::bind(&ep).unwrap();
        up.send(()).unwrap();
        listener.accept().await.unwrap().0
    };
    #[cfg(windows)]
    let stream = {
        let server = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .create(&ep)
            .unwrap();
        up.send(()).unwrap();
        server.connect().await.unwrap();
        server
    };
    let (read, mut write) = tokio::io::split(stream);
    let mut line = String::new();
    BufReader::new(read).read_line(&mut line).await.unwrap();
    let _: Request = serde_json::from_str(&line).unwrap();
    write.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
    write.flush().await.unwrap();
    // Hold the connection open while the client reads.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
}

fn ready(ep: &std::path::Path) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ferrite-bbs"))
        .args(["ready", "--wait", "0", "--socket"])
        .arg(ep)
        .output()
        .unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn ready_says_when_it_cannot_read_the_answer() {
    let (ep, _dir, daemon) = fake_daemon("garbled", r#"{"result": "status", "version": 7"#.into());
    let (ok, stderr) = ready(&ep);
    daemon.join().unwrap();
    assert!(!ok);
    assert!(stderr.contains("couldn't read its reply"), "{stderr}");
    assert!(stderr.contains("different version"), "{stderr}");
    assert!(!stderr.contains("no answer"), "{stderr}");
}

#[test]
fn ready_names_a_state_it_does_not_know() {
    let mut report = shipped();
    report["result"] = "status".into();
    report["ready"] = false.into();
    report["listeners"][0]["state"] = serde_json::json!({"state": "draining"});
    let (ep, _dir, daemon) = fake_daemon("unknown", report.to_string());
    let (ok, stderr) = ready(&ep);
    daemon.join().unwrap();
    assert!(!ok);
    assert!(
        stderr.contains("telnet 0.0.0.0:2300: in a state this ferrite-bbs doesn't know"),
        "{stderr}"
    );
}
