//! What `status` and the control commands report (passes 34 and 35): one
//! status reads one configuration generation; a full command channel is
//! "busy" and a closed one "stopped"; a worker that ended is listed once and
//! makes the daemon not ready. Registry only; no network. Fake calls.

use std::sync::{Arc, Barrier};

use ferrite_daemon::registry::Registry;

fn registry() -> Arc<Registry> {
    let config = toml::from_str("[station]\ncallsign = 'Q1ABC'").unwrap();
    Arc::new(Registry::new("review".into(), &config))
}

/// A34.1: the effective config, the proposed one, the pending restarts,
/// and the generation in one status always come from the same reload.
/// (Taken from the review's test; it found mismatches within a few hundred
/// reads before the fix.)
#[test]
fn one_status_has_one_config_generation() {
    let r = registry();
    let publish = |r: &Registry, n: u64| {
        r.reloaded(
            serde_json::json!({"sequence": n}),
            Some(serde_json::json!({"sequence": n})),
            vec![n.to_string()],
            n,
        );
    };
    publish(&r, 1);
    let gate = Arc::new(Barrier::new(2));
    let writer = {
        let (r, gate) = (r.clone(), gate.clone());
        std::thread::spawn(move || {
            gate.wait();
            for n in 2..=10001 {
                publish(&r, n);
            }
        })
    };
    gate.wait();
    let mut first = None;
    for _ in 0..10000 {
        let s = r.status();
        let actual = s.config["sequence"].as_u64().unwrap();
        let file = s.proposed.unwrap()["sequence"].as_u64().unwrap();
        let pending = s.pending_restart[0].parse::<u64>().unwrap();
        if [actual, file, pending] != [s.config_generation; 3] {
            first = Some((actual, file, pending, s.config_generation));
            break;
        }
    }
    writer.join().unwrap();
    assert_eq!(first, None, "(effective, proposed, pending, generation)");
}

/// A34.2: a full channel means "try again"; a closed one means the worker
/// has gone, which no retry fixes.
#[test]
fn busy_and_stopped_are_different_answers() {
    let r = registry();
    let (tx, rx) = tokio::sync::mpsc::channel::<Option<String>>(1);
    r.set_kick(tx);
    assert!(r.kick(None).is_ok());
    let busy = r.kick(None).unwrap_err();
    assert!(busy.contains("busy; try again"), "{busy}");
    drop(rx);
    let gone = r.kick(None).unwrap_err();
    assert!(gone.contains("has stopped") && gone.contains("status"), "{gone}");

    let (tx, rx) = tokio::sync::mpsc::channel::<()>(1);
    r.set_broadcast(tx);
    assert!(r.broadcast().is_ok());
    assert!(r.broadcast().unwrap_err().contains("busy"));
    drop(rx);
    assert!(r.broadcast().unwrap_err().contains("has stopped"));
}

/// A34.2: a worker that ended while serving makes the daemon not ready, and
/// status lists it once, with how it ended.
#[test]
fn a_stopped_worker_is_listed_and_not_ready() {
    let r = registry();
    r.startup_done();
    assert!(r.ready(), "nothing to wait for");
    assert!(r.status().stopped_workers.is_empty());
    r.worker_stopped("forwarding", "panicked: out of cheese");
    assert!(!r.ready());
    let s = r.status();
    assert_eq!(s.stopped_workers.len(), 1);
    assert_eq!(
        (s.stopped_workers[0].name.as_str(), s.stopped_workers[0].how.as_str()),
        ("forwarding", "panicked: out of cheese")
    );
    // The status JSON carries it, and an older report without the field
    // still reads.
    let json = serde_json::to_value(&s).unwrap();
    assert_eq!(json["stopped_workers"][0]["name"], "forwarding");
    let mut old = json.clone();
    old.as_object_mut().unwrap().remove("stopped_workers");
    let back: ferrite_daemon::registry::StatusReport = serde_json::from_value(old).unwrap();
    assert!(back.stopped_workers.is_empty());
}

/// The reloader over a temporary telnet config, with an in-memory permit
/// list: what a reload reports, and what it changed.
fn reload_telnet(
    start: (u16, &str),
    next: (u16, &str),
) -> (String, ferrite_daemon::registry::StatusReport, ferrite_core::Live<Vec<ferrite_config::Cidr>>)
{
    use ferrite_core::Live;
    use ferrite_daemon::reload::{ForwardSettings, PermitOf, Reloader};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("station.toml");
    let write = |(port, permit): (u16, &str)| {
        std::fs::write(
            &path,
            format!(
                "[station]\ncallsign = 'Q1ABC'\nisolated = true\n[paths]\ndata_dir = '.'\n\
                 [telnet]\nlisten = ['127.0.0.1:{port}']\npermit = ['{permit}']\n"
            ),
        )
        .unwrap();
    };
    write(start);
    let loaded = ferrite_config::load(&path).unwrap();
    let c = loaded.config;
    let r = Arc::new(Registry::new("review".into(), &c));
    let routes = Default::default();
    let settings = ForwardSettings::initial(&c, &loaded.secrets, &routes);
    let of: PermitOf = |c| c.telnet.permit.clone();
    let live = Live::new(of(&c).unwrap());
    let reload = Reloader::new(
        path.clone(),
        c.clone(),
        loaded.secrets,
        Live::new(routes),
        Live::new(c.mailbox),
        Live::new(None),
        Live::new(settings),
        Live::new(c.expire),
        vec![(live.clone(), of)],
        r.clone(),
    );
    write(next);
    let message = reload.reload().unwrap();
    (message, r.status(), live)
}

/// A35.1: one edit that moves a port and changes its access list. The list
/// applies at once on the old port, and the reply says so as well as the
/// restart; port-only and permit-only edits report as before. (The mixed
/// case is the review's test.)
#[test]
fn a_mixed_listener_edit_reports_both_effects() {
    let (message, status, live) = reload_telnet((2300, "127.0.0.0/8"), (2323, "192.0.2.0/24"));
    assert_eq!(status.pending_restart, ["[telnet]"]);
    assert_eq!(status.config["telnet"]["listen"][0], "127.0.0.1:2300");
    assert_eq!(status.proposed.unwrap()["telnet"]["listen"][0], "127.0.0.1:2323");
    assert!(!ferrite_config::permits(&live.get(), "127.0.0.1".parse().unwrap()));
    assert!(message.contains("needs a restart: [telnet]"), "{message}");
    assert!(message.contains("applied [telnet] permit"), "{message}");

    let (message, _, _) = reload_telnet((2300, "127.0.0.0/8"), (2323, "127.0.0.0/8"));
    assert!(message.contains("needs a restart: [telnet]"), "{message}");
    assert!(!message.contains("permit"), "port only: {message}");

    let (message, status, _) = reload_telnet((2300, "127.0.0.0/8"), (2300, "192.0.2.0/24"));
    assert!(message.contains("applied [telnet] permit"), "{message}");
    assert!(!message.contains("restart"), "permit only: {message}");
    assert!(status.pending_restart.is_empty());
}
