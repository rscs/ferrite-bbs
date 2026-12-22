//! The daemon's lifecycle: preflight, reloads and what `status` says after
//! them, readiness, and shutdown. Real daemons on loopback ports, run in the
//! test with their own shutdown trigger. Fake calls throughout.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use ferrite_daemon::admin::{self, Request, Response};
use ferrite_daemon::registry::StatusReport;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ferrite-bbs"))
}

/// `check-config` on a config of `[station]` plus `extra`: whether it passed.
fn preflight(extra: &str) -> (bool, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bbs.toml");
    std::fs::write(&path, format!("[station]\ncallsign = 'Q1ABC'\nisolated = true\n{extra}"))
        .unwrap();
    let out = bin().arg("--config").arg(&path).arg("check-config").output().unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    (out.status.success(), text)
}

/// Internet mail without `[station] hostname` would go out from BBS
/// addresses nobody can reply to: check-config says so. With it, no warning.
#[test]
fn internet_mail_without_a_hostname_is_warned_about() {
    for (hostname, warned) in [("", true), ("hostname = 'bbs.example.org'\n", false)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bbs.toml");
        std::fs::write(&path, format!("[station]\ncallsign = 'Q1ABC'\n{hostname}")).unwrap();
        std::fs::write(dir.path().join("routes.toml"), "[[internet]]\ndeliver = ['!smtp']\n")
            .unwrap();
        let out = bin().arg("--config").arg(&path).arg("check-config").output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}");
        assert_eq!(err.contains("set [station] hostname"), warned, "{hostname:?}: {err}");
    }
}

/// F59: an expiry time that isn't a time of day is refused, not replaced.
#[test]
fn an_impossible_expiry_time_is_refused() {
    for bad in ["25:90", "24:00", "2:5", "noon", "02:15:00"] {
        let (ok, text) = preflight(&format!("[expire]\nat = '{bad}'"));
        assert!(!ok, "{bad}: {text}");
        assert!(text.contains("expire.at"), "{bad}: {text}");
    }
    for good in ["02:15", "2:15", "23:59", "00:00"] {
        assert!(preflight(&format!("[expire]\nat = '{good}'")).0, "{good}");
    }
}

/// F60: preflight loads the TLS files as startup does.
#[test]
fn preflight_loads_the_tls_files() {
    let (ok, text) = preflight(
        "[tls]\ncert = 'missing.crt'\nkey = 'missing.key'\n[web]\nlisten_tls = ['127.0.0.1:8443']",
    );
    assert!(!ok, "{text}");
    assert!(text.contains("[tls]"), "{text}");
}

/// A free loopback port (bound and released).
fn free_port() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

/// A daemon in the test: its files, its admin endpoint, and how to stop it.
struct Daemon {
    dir: tempfile::TempDir,
    config: PathBuf,
    base: String,
    endpoint: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

impl Daemon {
    /// Starts a daemon with `[station]` (isolated or not), `extra`, and a
    /// routes file `routes` (none if `None`). Waits for its admin endpoint.
    async fn start(name: &str, isolated: bool, extra: &str, routes: Option<&str>) -> Daemon {
        Self::start_draining(name, isolated, extra, routes, Duration::from_secs(5)).await
    }

    async fn start_draining(
        name: &str,
        isolated: bool,
        extra: &str,
        routes: Option<&str>,
        drain: Duration,
    ) -> Daemon {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = if cfg!(windows) {
            PathBuf::from(format!(r"\\.\pipe\ferrite-lifecycle-{}-{name}", std::process::id()))
        } else {
            dir.path().join("admin.sock")
        };
        let base = format!(
            "[station]\ncallsign = 'Q1ABC'\nisolated = {isolated}\n[paths]\ndata_dir = '.'\n\
             [admin]\nsocket = '{}'\n",
            endpoint.display()
        );
        let config = dir.path().join("bbs.toml");
        std::fs::write(&config, format!("{base}{extra}")).unwrap();
        if let Some(r) = routes {
            std::fs::write(dir.path().join("routes.toml"), r).unwrap();
        }
        let loaded = ferrite_config::load(&config).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(ferrite_daemon::run_until(
            loaded,
            async move {
                let _ = rx.await;
            },
            drain,
        ));
        let d = Daemon { dir, config, base, endpoint, stop: Some(tx), task: Some(task) };
        for _ in 0..250 {
            if matches!(d.request(&Request::Status).await, Some(Response::Status(_))) {
                return d;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the daemon didn't come up");
    }

    async fn request(&self, r: &Request) -> Option<Response> {
        admin::request(&self.endpoint, r).await.ok()
    }

    async fn status(&self) -> StatusReport {
        match self.request(&Request::Status).await {
            Some(Response::Status(s)) => *s,
            other => panic!("{other:?}"),
        }
    }

    /// Rewrites the config as `[station]` with `isolated`, plus `extra`, and
    /// reloads.
    async fn reload_with(&self, isolated: bool, extra: &str) -> Response {
        let text = self
            .base
            .replace(&format!("isolated = {}", !isolated), &format!("isolated = {isolated}"));
        std::fs::write(&self.config, format!("{text}{extra}")).unwrap();
        self.request(&Request::Reload).await.unwrap()
    }

    fn routes(&self) -> PathBuf {
        self.dir.path().join("routes.toml")
    }

    /// Triggers shutdown and waits for the daemon to end; how long it took.
    async fn shut_down(mut self) -> Duration {
        let t = Instant::now();
        let _ = self.stop.take().unwrap().send(());
        self.task.take().unwrap().await.unwrap().unwrap();
        t.elapsed()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
    }
}

fn isolated(s: &StatusReport) -> Option<bool> {
    s.config["station"]["isolated"].as_bool()
}

/// F56: after a reload, status shows what's in effect, with the files'
/// version separately, in both directions. Turning isolation off by reload
/// doesn't make status say traffic flows, and turning it on doesn't claim
/// nothing goes out.
#[tokio::test(flavor = "multi_thread")]
async fn status_shows_whats_in_effect_after_a_reload() {
    let d = Daemon::start("effective-on", true, "", None).await;
    assert!(matches!(d.reload_with(false, "").await, Response::Ok { .. }));
    let s = d.status().await;
    assert_eq!(isolated(&s), Some(true), "still isolated");
    assert_eq!(s.proposed.as_ref().map(|p| p["station"]["isolated"].as_bool()), Some(Some(false)));
    assert_eq!(s.pending_restart, ["[station]"]);
    // And it still behaves isolated.
    let kick = d.request(&Request::ForwardKick { partner: None }).await;
    assert!(
        matches!(&kick, Some(Response::Error { message }) if message.contains("isolated")),
        "{kick:?}"
    );
    d.shut_down().await;

    let d = Daemon::start("effective-off", false, "", None).await;
    assert!(matches!(d.reload_with(true, "").await, Response::Ok { .. }));
    let s = d.status().await;
    assert_eq!(isolated(&s), Some(false), "not isolated yet: traffic still flows");
    assert_eq!(s.pending_restart, ["[station]"]);
    d.shut_down().await;
}

/// F57: putting a setting back clears its restart warning; another change
/// still waiting keeps its own.
#[tokio::test(flavor = "multi_thread")]
async fn reverting_a_change_clears_its_warning() {
    let port = free_port();
    let telnet = format!("[telnet]\nlisten = ['{port}']\n");
    let d = Daemon::start("revert", true, &telnet, None).await;
    let moved = format!("[telnet]\nlisten = ['{}']\n", free_port());
    assert!(matches!(d.reload_with(false, &moved).await, Response::Ok { .. }));
    assert_eq!(d.status().await.pending_restart, ["[station]", "[telnet]"]);
    assert!(matches!(d.reload_with(true, &moved).await, Response::Ok { .. }));
    assert_eq!(d.status().await.pending_restart, ["[telnet]"], "only the one still changed");
    assert!(matches!(d.reload_with(true, &telnet).await, Response::Ok { .. }));
    let s = d.status().await;
    assert!(s.pending_restart.is_empty(), "{:?}", s.pending_restart);
    assert!(s.proposed.is_none());
    d.shut_down().await;
}

/// F58: a routes file that disappears fails the reload and the rules stay;
/// when it's back, reloads work; an empty file clears the rules. A station
/// that never had one keeps the defaults.
#[tokio::test(flavor = "multi_thread")]
async fn a_vanished_routes_file_keeps_the_rules() {
    let partner = "[[partner]]\ncall = 'Q2XYZ'\nqueues = ['q2xyz']\n";
    let d = Daemon::start("routes", false, "", Some(partner)).await;
    let saved = d.dir.path().join("saved.toml");
    std::fs::rename(d.routes(), &saved).unwrap();
    let r = d.request(&Request::Reload).await.unwrap();
    assert!(matches!(&r, Response::Error { message } if message.contains("missing")), "{r:?}");
    let kick = d.request(&Request::ForwardKick { partner: Some("Q2XYZ".into()) }).await;
    assert!(matches!(kick, Some(Response::Ok { .. })), "the partner is still known: {kick:?}");

    std::fs::rename(&saved, d.routes()).unwrap();
    let r = d.request(&Request::Reload).await.unwrap();
    assert!(matches!(&r, Response::Ok { message } if message.contains("1 partner")), "{r:?}");
    std::fs::write(d.routes(), "").unwrap();
    let r = d.request(&Request::Reload).await.unwrap();
    assert!(matches!(&r, Response::Ok { message } if message.contains("0 partners")), "{r:?}");
    d.shut_down().await;

    let d = Daemon::start("no-routes", true, "", None).await;
    let r = d.request(&Request::Reload).await.unwrap();
    assert!(
        matches!(&r, Response::Ok { message } if message.contains("built-in defaults")),
        "{r:?}"
    );
    d.shut_down().await;
}

/// F59 on reload: an impossible expiry time is refused there too.
#[tokio::test(flavor = "multi_thread")]
async fn reload_refuses_an_impossible_expiry_time() {
    let d = Daemon::start("clock", true, "", None).await;
    let r = d.reload_with(true, "[expire]\nat = '25:90'\n").await;
    assert!(matches!(&r, Response::Error { message } if message.contains("expire.at")), "{r:?}");
    d.shut_down().await;
}

/// F63: partners are checked against the rules as they are now: after a
/// reload that replaces Q2XYZ with Q3DEF, Q3DEF is accepted at once and
/// Q2XYZ refused, and status lists only Q3DEF.
#[tokio::test(flavor = "multi_thread")]
async fn kicks_use_the_current_partners() {
    let d = Daemon::start("partners", false, "", Some("[[partner]]\ncall = 'Q2XYZ'\n")).await;
    std::fs::write(d.routes(), "[[partner]]\ncall = 'Q3DEF'\n").unwrap();
    assert!(matches!(d.request(&Request::Reload).await, Some(Response::Ok { .. })));
    let new = d.request(&Request::ForwardKick { partner: Some("Q3DEF".into()) }).await;
    assert!(
        matches!(&new, Some(Response::Ok { message }) if message.contains("status")),
        "{new:?}"
    );
    let old = d.request(&Request::ForwardKick { partner: Some("Q2XYZ".into()) }).await;
    assert!(
        matches!(&old, Some(Response::Error { message }) if message.contains("no forwarding partner")),
        "{old:?}"
    );
    let calls: Vec<String> = d.status().await.partners.into_iter().map(|p| p.call).collect();
    assert_eq!(calls, ["Q3DEF"]);
    d.shut_down().await;
}

/// `ferrite-bbs ready` against a daemon: its exit status.
fn ready(config: &Path, wait: u64) -> bool {
    bin()
        .arg("--config")
        .arg(config)
        .args(["ready", "--wait", &wait.to_string()])
        .status()
        .unwrap()
        .success()
}

/// F61: a listener that can't bind leaves the daemon running but not ready:
/// status, the health page, and `ferrite-bbs ready` all say so. With every
/// listener up, it is ready.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_listener_means_not_ready() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let web = free_port();
    let extra = format!(
        "[telnet]\nlisten = ['{}']\n[web]\nlisten = ['{web}']\n",
        taken.local_addr().unwrap()
    );
    let d = Daemon::start("not-ready", true, &extra, None).await;
    let config = d.config.clone();
    assert!(!tokio::task::spawn_blocking(move || ready(&config, 1)).await.unwrap());
    let s = d.status().await;
    assert!(!s.ready);
    let mut stream = tokio::net::TcpStream::connect(web).await.unwrap();
    stream.write_all(b"GET /health HTTP/1.0\r\nHost: x\r\n\r\n").await.unwrap();
    let mut body = String::new();
    let mut r = BufReader::new(stream);
    while r.read_line(&mut body).await.unwrap() > 0 {}
    assert!(body.contains("\"status\":\"degraded\"") && body.contains("\"ready\":false"), "{body}");
    d.shut_down().await;
    drop(taken);

    let extra = format!("[telnet]\nlisten = ['{}']\n", free_port());
    let d = Daemon::start("ready", true, &extra, None).await;
    let config = d.config.clone();
    assert!(tokio::task::spawn_blocking(move || ready(&config, 10)).await.unwrap());
    assert!(d.status().await.ready);
    d.shut_down().await;
}

/// F62: shutdown waits for work under way. An SMTP delivery whose far end is
/// slow to answer finishes and is recorded before the daemon returns.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_lets_a_delivery_finish() {
    // A far end that takes a second and a half to accept the message.
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let far = sink.local_addr().unwrap();
    let (in_data_tx, in_data) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (sock, _) = sink.accept().await.unwrap();
        let (r, mut w) = sock.into_split();
        let mut r = BufReader::new(r);
        w.write_all(b"220 slow\r\n").await.unwrap();
        let (mut data, mut line, mut tell) = (false, String::new(), Some(in_data_tx));
        loop {
            line.clear();
            if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let l = line.trim_end().to_ascii_uppercase();
            if data {
                if l == "." {
                    data = false;
                    if let Some(t) = tell.take() {
                        let _ = t.send(());
                    }
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    w.write_all(b"250 kept\r\n").await.unwrap();
                }
                continue;
            }
            let reply: &[u8] = match l.as_str() {
                "DATA" => {
                    data = true;
                    b"354 go on\r\n"
                }
                "QUIT" => {
                    let _ = w.write_all(b"221 bye\r\n").await;
                    return;
                }
                _ => b"250 ok\r\n",
            };
            w.write_all(reply).await.unwrap();
        }
    });

    // A message waiting for internet delivery, in the database the daemon
    // will open.
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ferrite.db");
    let id = {
        let mut s = ferrite_store::Store::open(&db).unwrap();
        s.transaction(|tx| {
            let id = tx.insert_message(&ferrite_store::NewMessage {
                kind: Some('P'),
                to_addr: Some("pat@example.org".into()),
                from_addr: Some("q3def@q1abc.example.org".into()),
                raw: b"To: pat@example.org\r\nSubject: out\r\n\r\nbody\r\n".to_vec(),
                origin: "test".into(),
                ..Default::default()
            })?;
            tx.queue_forward(id, "SMTP")?;
            Ok(id)
        })
        .unwrap()
    };
    let d = start_with_db(&db, far).await;
    in_data.await.unwrap();
    let took = d.shut_down().await;
    assert!(took >= Duration::from_millis(1000), "it waited for the delivery: {took:?}");
    let s = ferrite_store::Store::open(&db).unwrap();
    assert_eq!(
        s.delivery_state(&ferrite_store::QueueKey::new(id, "SMTP", None)).unwrap().as_deref(),
        Some("sent"),
        "recorded before exit"
    );
}

/// A non-isolated daemon whose data directory holds `db`, sending internet
/// mail through `far`.
async fn start_with_db(db: &Path, far: SocketAddr) -> Daemon {
    let dir = db.parent().unwrap();
    let endpoint = if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\ferrite-lifecycle-{}-withdb", std::process::id()))
    } else {
        dir.join("admin.sock")
    };
    let base = format!(
        "[station]\ncallsign = 'Q1ABC'\nisolated = false\n[paths]\ndata_dir = '.'\n\
         [admin]\nsocket = '{}'\n[smtp]\nsmarthost = '{far}'\n",
        endpoint.display()
    );
    let config = dir.join("bbs.toml");
    std::fs::write(&config, &base).unwrap();
    let loaded = ferrite_config::load(&config).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(ferrite_daemon::run_until(
        loaded,
        async move {
            let _ = rx.await;
        },
        Duration::from_secs(10),
    ));
    let d = Daemon {
        dir: tempfile::tempdir().unwrap(),
        config,
        base,
        endpoint,
        stop: Some(tx),
        task: Some(task),
    };
    for _ in 0..250 {
        if matches!(d.request(&Request::Status).await, Some(Response::Status(_))) {
            return d;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the daemon didn't come up");
}

/// Shutdown with a connection open that never ends on its own: the daemon
/// waits for it only up to the drain time, then returns.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_doesnt_wait_forever_for_a_session() {
    let port = free_port();
    let d = Daemon::start_draining(
        "idle",
        true,
        &format!("[telnet]\nlisten = ['{port}']\n"),
        None,
        Duration::from_secs(1),
    )
    .await;
    let _idle = tokio::net::TcpStream::connect(port).await.unwrap();
    for _ in 0..100 {
        if !d.status().await.sessions.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let took = d.shut_down().await;
    assert!(took >= Duration::from_millis(900), "it waited for the session: {took:?}");
    assert!(took < Duration::from_secs(5), "but not for ever: {took:?}");
}

/// F74: two ports to one neighbor are refused, with both named.
#[test]
fn one_port_per_neighbor() {
    let (ok, text) = preflight(
        "[netrom]\ncall = 'Q1ABC-7'\n\
         [[axip]]\nname = 'a'\nkind = 'udp'\nbind = '127.0.0.1:0'\npeer = '127.0.0.1:11001'\nneighbor = 'Q2XYZ-7'\n\
         [[axip]]\nname = 'b'\nkind = 'udp'\nbind = '127.0.0.1:0'\npeer = '127.0.0.1:11002'\nneighbor = 'q2xyz-7'",
    );
    assert!(!ok, "{text}");
    assert!(text.contains("b and a both reach neighbor Q2XYZ-7"), "{text}");
}

/// F75: a node or neighbor call startup couldn't read is refused, by name.
#[test]
fn node_calls_are_checked() {
    let (ok, text) = preflight(
        "[netrom]\ncall = 'INVALIDNODE-7'\n[[axip]]\nname = 'a'\nkind = 'udp'\npeer = '127.0.0.1:11001'\nneighbor = 'Q2XYZ-7'",
    );
    assert!(!ok && text.contains("netrom.call"), "{text}");
    let (ok, text) = preflight(
        "[netrom]\ncall = 'Q1ABC-7'\n[[axip]]\nname = 'a'\nkind = 'udp'\npeer = '127.0.0.1:11001'\nneighbor = 'Q2XYZ-99'",
    );
    assert!(!ok && text.contains("[[axip]] a: neighbor"), "{text}");
    let (ok, text) = preflight(
        "[netrom]\ncall = 'Q1ABC-7'\n[[axip]]\nname = 'a'\nkind = 'udp'\npeer = '127.0.0.1:11001'\nneighbor = 'QNODE'",
    );
    assert!(ok, "a letters-only neighbor is fine: {text}");
}
