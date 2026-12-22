//! F129, F130: an SMTP delivery's retry window starts when it became
//! eligible (queued, released, or requeued), not when the message arrived;
//! and its next attempt counts from when the last one ended. A loopback peer
//! answers every message with 451, slowly if asked. Fake addresses.

use std::path::Path;
use std::time::Duration;

use ferrite_store::{NewMessage, QueueKey, Store, StoreHandle};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// A peer that takes `n` messages and refuses each with 451 after `delay`.
async fn refusing_peer(n: usize, delay: Duration) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        for _ in 0..n {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut lines = BufReader::new(r).lines();
            w.write_all(b"220 ready\r\n").await.unwrap();
            for reply in ["250 ok", "250 ok", "250 ok", "354 go"] {
                lines.next_line().await.unwrap();
                w.write_all(format!("{reply}\r\n").as_bytes()).await.unwrap();
            }
            while lines.next_line().await.unwrap().unwrap() != "." {}
            tokio::time::sleep(delay).await;
            w.write_all(b"451 try later\r\n").await.unwrap();
            let _ = lines.next_line().await;
        }
    });
    addr
}

fn client(store: &StoreHandle, peer: String, give_up: Duration) -> ferrite_smtp::Client {
    ferrite_smtp::Client {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        smarthost: Some(peer),
        give_up,
        unrecorded: Default::default(),
        internet_sender: None,
        source: None,
    }
}

/// One message to user@example.org, received at `received_at`, queued for
/// SMTP (held first, if `held`).
fn queue(path: &Path, received_at: Option<i64>, held: bool) -> i64 {
    let mut s = Store::open(path).unwrap();
    s.transaction(|tx| {
        let id = tx.insert_message(&NewMessage {
            origin: "test".into(),
            raw: b"Subject: hello\r\n\r\ntest\r\n".to_vec(),
            to_addr: Some("user@example.org".into()),
            from_addr: Some("from@example.net".into()),
            received_at,
            ..Default::default()
        })?;
        tx.queue_delivery(id, "SMTP", None, held)?;
        Ok(id)
    })
    .unwrap()
}

fn state(path: &Path, id: i64) -> (String, Option<i64>) {
    let s = Store::open(path).unwrap();
    let state = s.delivery_state(&QueueKey::new(id, "SMTP", None)).unwrap().unwrap();
    let eligible = s.forward_queue("SMTP", 10).unwrap().into_iter().find(|m| m.message_id == id);
    (state, eligible.and_then(|m| m.eligible_at))
}

/// F129: old mail that waited (in a hold, or for a sysop's requeue) gets a
/// whole retry window from when it became eligible; mail without an arrival
/// time keeps the window it started with, however often it's retried; and
/// the window survives a restart, being in the database.
#[tokio::test(flavor = "multi_thread")]
async fn the_retry_window_starts_when_a_delivery_is_eligible() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ferrite.db");
    let day = Duration::from_secs(86_400);

    // Received at the epoch, held, then released: within its window.
    let held = queue(&path, Some(1), true);
    {
        let mut s = Store::open(&path).unwrap();
        s.transaction(|tx| tx.queue_delivery(held, "SMTP", None, false)).unwrap();
    }
    // Received at the epoch, rejected, then requeued by a sysop.
    let requeued = queue(&path, Some(1), false);
    {
        let mut s = Store::open(&path).unwrap();
        let key = QueueKey::new(requeued, "SMTP", None);
        s.transaction(|tx| tx.set_delivery_state(&key, "rejected", None).map(|_| ())).unwrap();
        let r = s
            .transaction(|tx| tx.requeue_deliveries(requeued, "SMTP", ferrite_store::Requeue::All))
            .unwrap();
        assert!(r[0].requeued);
    }
    // No arrival time at all.
    let undated = queue(&path, None, false);
    let (_, undated_window) = state(&path, undated);
    assert!(undated_window.is_some());

    let store = StoreHandle::spawn(Store::open(&path).unwrap());
    let c = client(&store, refusing_peer(3, Duration::ZERO).await, day);
    assert_eq!(c.run_once().await, 3);
    store.shutdown();
    for id in [held, requeued, undated] {
        assert_eq!(state(&path, id).0, "deferred", "message {id} is within its window");
    }
    // Retried: the window doesn't move with each attempt.
    {
        let mut s = Store::open(&path).unwrap();
        let key = QueueKey::new(undated, "SMTP", None);
        s.claim_delivery(&key, i64::MAX).unwrap().unwrap();
        s.transaction(|tx| tx.finish_delivery(&key, "deferred", None)).unwrap();
    }
    assert_eq!(state(&path, undated).1, undated_window, "the same window after a retry");
}

/// F130: the next attempt counts from when the failed one ended, not from
/// the start of the pass: a peer that takes two seconds to refuse leaves a
/// deadline at least a full backoff after its answer. And the give-up check
/// uses that time too, on either side of the cutoff.
#[tokio::test(flavor = "multi_thread")]
async fn the_next_attempt_counts_from_the_end_of_the_last() {
    let slow = Duration::from_secs(2);
    for (give_up, want) in
        [(Duration::from_secs(60), "deferred"), (Duration::from_secs(1), "rejected")]
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ferrite.db");
        let id = queue(&path, None, false);
        let store = StoreHandle::spawn(Store::open(&path).unwrap());
        let c = client(&store, refusing_peer(1, slow).await, give_up);
        let started = jiff::Timestamp::now().as_second();
        assert_eq!(c.run_once().await, 1);
        store.shutdown();
        let s = Store::open(&path).unwrap();
        let key = QueueKey::new(id, "SMTP", None);
        assert_eq!(
            s.delivery_state(&key).unwrap().as_deref(),
            Some(want),
            "give up after {give_up:?}"
        );
        if want == "deferred" {
            let next = s.forward_queue("SMTP", 10).unwrap();
            let m = next.iter().find(|m| m.message_id == id).unwrap();
            let due = s
                .queue_keys("SMTP", Some(started + 60 + 1), 10)
                .unwrap()
                .iter()
                .any(|k| k.message_id == m.message_id);
            assert!(!due, "not due a backoff after the pass began: the slow answer counts");
            let due = s.queue_keys("SMTP", Some(started + 60 + 4), 10).unwrap();
            assert_eq!(due.len(), 1, "due a backoff after the answer");
        }
    }
}
