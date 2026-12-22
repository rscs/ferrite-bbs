//! F120: a delivery whose final reply never came is told apart from one
//! that failed before the peer could have it, and from an explicit refusal,
//! and it stays identifiable after a restart. Fake addresses throughout.

use std::path::Path;
use std::time::Duration;

use ferrite_store::{NewMessage, QueueKey, Store, StoreHandle};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// How the fake peer ends the session.
#[derive(Clone, Copy, Debug)]
enum Peer {
    /// Hangs up after RCPT, before DATA.
    CloseBeforeData,
    /// Reads the whole message and its terminator, then hangs up unanswered.
    CloseAfterEnd,
    /// Answers the terminator with 451.
    Refuse,
    /// Answers the terminator with 250.
    Accept,
}

async fn peer(how: Peer) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (r, mut w) = socket.into_split();
        let mut lines = BufReader::new(r).lines();
        w.write_all(b"220 ready\r\n").await.unwrap();
        for (prefix, reply) in [("EHLO", "250 ok"), ("MAIL", "250 ok"), ("RCPT", "250 ok")] {
            assert!(lines.next_line().await.unwrap().unwrap().starts_with(prefix));
            w.write_all(format!("{reply}\r\n").as_bytes()).await.unwrap();
        }
        if let Peer::CloseBeforeData = how {
            return;
        }
        assert!(lines.next_line().await.unwrap().unwrap().starts_with("DATA"));
        w.write_all(b"354 go\r\n").await.unwrap();
        while lines.next_line().await.unwrap().unwrap() != "." {}
        match how {
            Peer::Refuse => w.write_all(b"451 try later\r\n").await.unwrap(),
            Peer::Accept => w.write_all(b"250 queued\r\n").await.unwrap(),
            // Hangs up unanswered.
            _ => return,
        }
        let _ = lines.next_line().await;
    });
    (addr, task)
}

fn queue_one(path: &Path) -> i64 {
    let mut s = Store::open(path).unwrap();
    s.transaction(|tx| {
        let id = tx.insert_message(&NewMessage {
            origin: "test".into(),
            raw: b"Message-ID: <note-1@example.net>\r\nSubject: hello\r\n\r\ntest\r\n".to_vec(),
            to_addr: Some("user@example.org".into()),
            from_addr: Some("from@example.net".into()),
            ..Default::default()
        })?;
        tx.queue_forward(id, "SMTP")?;
        Ok(id)
    })
    .unwrap()
}

/// One attempt against a peer that ends as `how`; then the store is closed
/// and opened again, as after a restart, and returns the delivery's state
/// and what's listed as unresolved.
async fn after(how: Peer) -> (String, Vec<ferrite_store::Unresolved>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ferrite.db");
    let id = queue_one(&path);
    let (addr, task) = peer(how).await;
    let store = StoreHandle::spawn(Store::open(&path).unwrap());
    let client = ferrite_smtp::Client {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        smarthost: Some(addr),
        give_up: Duration::from_secs(86400),
        unrecorded: Default::default(),
        internet_sender: None,
        source: None,
    };
    let tried = tokio::time::timeout(Duration::from_secs(10), client.run_once()).await.unwrap();
    assert_eq!(tried, 1, "{how:?}");
    task.await.unwrap();
    drop(client);
    store.shutdown();

    // Reopened.
    let s = Store::open(&path).unwrap();
    let state = s.delivery_state(&QueueKey::new(id, "SMTP", None)).unwrap().unwrap();
    (state, s.forward_unresolved("SMTP").unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_confirmed_acceptance_counts_as_delivered() {
    // Before DATA: the peer can't have it. Retried, nothing noted.
    let (state, unresolved) = after(Peer::CloseBeforeData).await;
    assert_eq!(state, "deferred");
    assert!(unresolved.is_empty(), "{unresolved:?}");

    // After the terminator, unanswered: retried, and noted with the peer and
    // the phase, where the operator can find it after the restart.
    let (state, unresolved) = after(Peer::CloseAfterEnd).await;
    assert_eq!(state, "deferred", "retry semantics are kept");
    assert_eq!(unresolved.len(), 1, "{unresolved:?}");
    let u = &unresolved[0];
    assert_eq!(u.address, "user@example.org");
    assert_eq!(u.msgid, "<note-1@example.net>");
    let what = u.unconfirmed.as_deref().unwrap();
    assert!(
        what.contains("127.0.0.1:") && what.contains("no reply after the end of data"),
        "{what}"
    );
    assert!(u.unconfirmed_at.is_some());

    // An explicit refusal settles it: deferred, nothing uncertain.
    let (state, unresolved) = after(Peer::Refuse).await;
    assert_eq!(state, "deferred");
    assert!(unresolved.is_empty(), "{unresolved:?}");

    // Only a 250 is a delivery.
    let (state, unresolved) = after(Peer::Accept).await;
    assert_eq!(state, "sent");
    assert!(unresolved.is_empty(), "{unresolved:?}");
}

/// The CLI lists the same, from the database alone, with what to do.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_lists_unconfirmed_deliveries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ferrite.db");
    let id = queue_one(&path);
    let mut s = Store::open(&path).unwrap();
    let key = QueueKey::new(id, "SMTP", None);
    s.claim_delivery(&key, jiff::Timestamp::now().as_second()).unwrap().unwrap();
    s.transaction(|tx| {
        tx.finish_delivery(&key, "deferred", Some(0))?;
        tx.note_unconfirmed(&key, "192.0.2.25:25: no reply after the end of data (closed)")
    })
    .unwrap();
    drop(s);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ferrite-bbs"))
        .args(["forward", "unresolved", "--db"])
        .arg(&path)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("SMTP: 1 deliveries with an unconfirmed outcome"), "{text}");
    assert!(
        text.contains(&format!("message {id} <note-1@example.net> to user@example.org: deferred")),
        "{text}"
    );
    assert!(text.contains("no reply after the end of data"), "{text}");
    assert!(text.contains("may arrive twice"), "{text}");
}
