//! F138: what expiry kills is kept until a purge, and a purge takes only
//! what nothing needs. Twelve cycles of 100 bulletins, each delivered, then
//! expired and purged, reopening the file every cycle, next to messages a
//! purge must keep: one still filed elsewhere, one held, one in its
//! sender's Sent view, one with a deferred delivery, one whose delivery was
//! unconfirmed. Synthetic data.

use ferrite_store::{AreaKind, Hold, NewMessage, QueueKey, Store};

const CYCLES: usize = 12;
const BATCH: usize = 100;
const SIZE: usize = 4096;

fn bulletin(bid: &str, origin: &str) -> NewMessage {
    let mut raw = format!("Subject: {bid}\r\n\r\n").into_bytes();
    raw.resize(SIZE, b'x');
    NewMessage {
        bid: Some(bid.into()),
        kind: Some('B'),
        date_sent: Some(1),
        raw,
        origin: origin.into(),
        to_addr: Some("tech@ww".into()),
        ..Default::default()
    }
}

#[test]
fn purging_keeps_what_is_needed_and_bounds_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ferrite.db");

    // The ones that must survive, each also filed in tech, which expiry kills.
    let keep = {
        let mut s = Store::open(&path).unwrap();
        s.transaction(|tx| {
            let tech = tx.ensure_area("tech", None, AreaKind::Public, true)?;
            let archive = tx.ensure_area("archive", None, AreaKind::Public, true)?;
            // Recent, so expiry leaves it; killed in tech by hand.
            let elsewhere = tx.insert_message(&NewMessage {
                date_sent: Some(i64::MAX / 2),
                ..bulletin("K1_Q1ABC", "test")
            })?;
            let in_tech = tx.add_to_area(elsewhere, tech, None)?;
            tx.add_to_area(elsewhere, archive, None)?;
            assert!(tx.kill(tech, in_tech)?);
            let held = tx.insert_message(&bulletin("K2_Q1ABC", "test"))?;
            tx.add_to_area(held, tech, Some(&Hold::Manual))?;
            let sent = tx.insert_message(&bulletin("K3_Q1ABC", "mailbox:Q3DEF"))?;
            tx.add_to_area(sent, tech, None)?;
            let deferred = tx.insert_message(&bulletin("K4_Q1ABC", "test"))?;
            tx.add_to_area(deferred, tech, None)?;
            tx.queue_delivery(deferred, "SMTP", Some("pat@example.org"), false)?;
            let key = QueueKey::new(deferred, "SMTP", Some("pat@example.org"));
            tx.set_delivery_state(&key, "deferred", Some(i64::MAX))?;
            let unconfirmed = tx.insert_message(&bulletin("K5_Q1ABC", "test"))?;
            tx.add_to_area(unconfirmed, tech, None)?;
            tx.queue_forward(unconfirmed, "SMTP")?;
            let key = QueueKey::new(unconfirmed, "SMTP", None);
            tx.set_delivery_state(&key, "rejected", None)?;
            tx.note_unconfirmed(&key, "192.0.2.25:25: no reply after the end of data (closed)")?;
            Ok([elsewhere, held, sent, deferred, unconfirmed])
        })
        .unwrap()
    };

    let mut sizes = Vec::new();
    let mut last_uid = 0;
    for cycle in 0..CYCLES {
        let mut s = Store::open(&path).unwrap();
        s.transaction(|tx| {
            let tech = tx.ensure_area("tech", None, AreaKind::Public, true)?;
            for n in 0..BATCH {
                let id = tx.insert_message(&bulletin(&format!("{cycle}_{n}_Q2XYZ"), "test"))?;
                let uid = tx.add_to_area(id, tech, None)?;
                assert!(uid > last_uid, "numbering never goes back");
                last_uid = uid;
                tx.queue_forward(id, "Q2XYZ")?;
                tx.set_delivery_state(&QueueKey::new(id, "Q2XYZ", None), "sent", None)?;
            }
            Ok(())
        })
        .unwrap();
        // Expired: the batch, and the survivors' tech filings (the held one
        // excepted, as holds always are).
        s.transaction(|tx| tx.expire_bulletins(1_000)).unwrap();
        let before = s.storage_report().unwrap();
        assert_eq!(before.retained_messages, BATCH as i64 + 3, "kept until purged");
        // A preview says what a purge takes and changes nothing.
        let now = s.storage_report().unwrap();
        let preview = s.purgeable(i64::MAX).unwrap();
        assert_eq!(preview.messages, BATCH as i64, "cycle {cycle}: the batch, nothing else");
        assert_eq!(s.storage_report().unwrap(), now);
        let purged = s.transaction(|tx| tx.purge(i64::MAX)).unwrap();
        assert_eq!(purged, preview);
        assert_eq!(purged.raw_bytes, (BATCH * SIZE) as i64);
        s.checkpoint().unwrap();
        drop(s);

        // Reopened: only the survivors, every one as it was.
        let s = Store::open(&path).unwrap();
        let r = s.storage_report().unwrap();
        assert_eq!(r.messages, 5, "cycle {cycle}: {r:?}");
        assert_eq!(r.bid_history, ((cycle + 1) * BATCH) as i64, "purged BIDs remembered");
        assert!(s.bid_seen(&format!("{cycle}_0_Q2XYZ")).unwrap(), "a purged BID is still refused");
        for id in keep {
            assert!(s.message_raw(id).unwrap().is_some(), "cycle {cycle}: message {id} kept");
        }
        let archive = s.area_id("archive").unwrap().unwrap();
        assert_eq!(s.list_area(archive, 0).unwrap().len(), 1, "still filed elsewhere");
        assert_eq!(s.held_messages().unwrap().len(), 1, "still held");
        assert_eq!(s.sent_by(0, "Q3DEF").unwrap().len(), 1, "still in its sender's Sent");
        assert_eq!(
            s.delivery_state(&QueueKey::new(keep[3], "SMTP", Some("pat@example.org")))
                .unwrap()
                .as_deref(),
            Some("deferred")
        );
        assert_eq!(s.forward_unresolved("SMTP").unwrap().len(), 1, "the unconfirmed one listed");
        drop(s);
        sizes.push(std::fs::metadata(&path).unwrap().len());
    }
    // Steady state: freed pages are reused, so the file stops growing.
    eprintln!("file bytes after each cycle: {sizes:?}");
    let (second, last) = (sizes[1], sizes[CYCLES - 1]);
    assert!(last <= second + second / 10, "the file settles: {sizes:?}");
}
