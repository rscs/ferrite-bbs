//! Recovery commands and what they say: `forward requeue` by delivery, the
//! reasons it gives, inspection commands that don't create databases, and a
//! failed queue poll told apart from an empty queue. Temporary files only.
//! Fake calls throughout.

use std::path::Path;
use std::process::{Command, Output};

use ferrite_store::{NewMessage, Store};

/// A database with one message whose SMTP deliveries are in `states`
/// (address, state); returns its path holder and the message id.
fn queued(dir: &Path, states: &[(&str, &str)]) -> i64 {
    let mut s = Store::open(&dir.join("station.db")).unwrap();
    s.transaction(|tx| {
        let id = tx.insert_message(&NewMessage {
            origin: "test".into(),
            to_addr: Some("team".into()),
            raw: b"Subject: test\r\n\r\nbody\r\n".to_vec(),
            ..Default::default()
        })?;
        for (to, state) in states {
            let to = (!to.is_empty()).then_some(*to);
            tx.queue_delivery(id, "SMTP", to, false)?;
            tx.set_delivery_state(&ferrite_store::QueueKey::new(id, "SMTP", to), state, None)?;
        }
        Ok(id)
    })
    .unwrap()
}

fn requeue(dir: &Path, id: i64, extra: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ferrite-bbs"));
    c.args(["forward", "requeue", &id.to_string(), "--db"]).arg(dir.join("station.db")).args(extra);
    c.output().unwrap()
}

fn states(dir: &Path, id: i64) -> Vec<(String, String)> {
    let s = Store::open(&dir.join("station.db")).unwrap();
    s.deliveries(id)
        .unwrap()
        .into_iter()
        .map(|d| (d.recipient.unwrap_or_default(), d.state))
        .collect()
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)
}

const MIXED: &[(&str, &str)] = &[
    ("one@example.org", "offered"),
    ("two@example.org", "rejected"),
    ("three@example.org", "deferred"),
];

fn pair(a: &str, b: &str) -> (String, String) {
    (a.into(), b.into())
}

/// F102: by default only the delivery whose outcome is unknown goes back;
/// every delivery is listed with its state. `--to` picks one; `--all` all
/// that can go.
#[test]
fn requeue_chooses_deliveries() {
    let dir = tempfile::tempdir().unwrap();
    let id = queued(dir.path(), MIXED);
    let out = requeue(dir.path(), id, &[]);
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    for a in ["one@example.org", "two@example.org", "three@example.org"] {
        assert!(t.contains(a), "{a}: {t}");
    }
    assert!(t.contains("one@example.org: offered -> pending"), "{t}");
    assert_eq!(
        states(dir.path(), id),
        [
            pair("one@example.org", "pending"),
            pair("three@example.org", "deferred"),
            pair("two@example.org", "rejected")
        ],
        "the others keep their state"
    );

    let out = requeue(dir.path(), id, &["--to", "two@example.org"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(states(dir.path(), id)[2], pair("two@example.org", "pending"));
    assert_eq!(states(dir.path(), id)[1], pair("three@example.org", "deferred"), "untouched");

    let out = requeue(dir.path(), id, &["--all"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(states(dir.path(), id).iter().all(|(_, s)| s == "pending"));
}

/// F103: when nothing can go back, it says why, per delivery, and fails.
#[test]
fn requeue_gives_its_reasons() {
    for (state, reason) in [("held", "waits for a hold"), ("sent", "already delivered")] {
        let dir = tempfile::tempdir().unwrap();
        let id = queued(dir.path(), &[("", state)]);
        let out = requeue(dir.path(), id, &[]);
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(!out.status.success(), "{state}");
        assert!(err.contains(state) && err.contains(reason), "{state}: {err}");
        assert!(err.contains("team"), "the message's own To is shown: {err}");
        assert_eq!(states(dir.path(), id), [pair("", state)], "unchanged");
    }
    let dir = tempfile::tempdir().unwrap();
    let id = queued(dir.path(), &[]);
    let out = requeue(dir.path(), id, &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("isn't in the SMTP queue"));
}

/// F104: listing users on a database that doesn't exist fails and leaves
/// nothing behind.
#[test]
fn user_list_needs_a_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("typo.db");
    let out = Command::new(env!("CARGO_BIN_EXE_ferrite-bbs"))
        .args(["user", "list", "--db"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!out.status.success() && !path.exists(), "{}", text(&out));
}

/// F105: a poll that can't read the queue is a failure, not an empty queue.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_poll_isnt_an_empty_queue() {
    let client = |store| ferrite_smtp::Client {
        store,
        hostname: "q1abc.example.org".into(),
        smarthost: Some("127.0.0.1:9".into()),
        give_up: std::time::Duration::from_secs(86_400),
        unrecorded: Default::default(),
        internet_sender: None,
        source: None,
    };
    let stopped = ferrite_store::StoreHandle::spawn(Store::open_in_memory().unwrap());
    stopped.shutdown();
    while stopped.is_alive() {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let c = client(stopped);
    assert!(c.poll().await.is_err(), "the store is gone");
    assert!(c.uncertain().await.is_err());
    let c = client(ferrite_store::StoreHandle::spawn(Store::open_in_memory().unwrap()));
    assert_eq!(c.poll().await, Ok(0), "empty, and said so");
    assert_eq!(c.uncertain().await, Ok(vec![]));
}

/// F110: the CLI takes roles as SETROLE and the web do.
#[test]
fn the_cli_parses_roles_like_everyone_else() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("station.db");
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ferrite-bbs"))
            .args(["user"])
            .args(args)
            .args(["--db"])
            .arg(&db)
            .output()
            .unwrap()
    };
    let out = cli(&["add", "Q3DEF", "--roles", "user"]);
    assert!(out.status.success(), "{}", text(&out));
    let roles = || Store::open(&db).unwrap().user_by_login("Q3DEF").unwrap().unwrap().roles;
    for (input, ok, after) in [
        ("user sysop bogus", false, "user"),
        ("", false, "user"),
        ("User, SYSOP user", true, "user,sysop"),
    ] {
        let out = cli(&["roles", "Q3DEF", input]);
        assert_eq!(out.status.success(), ok, "{input:?}: {}", text(&out));
        assert_eq!(roles(), after, "{input:?}");
    }
}
