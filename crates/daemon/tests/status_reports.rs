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
