//! What posting puts in the forward queue: per-recipient deliveries, holds
//! that keep deliveries waiting until release, and BIDs nobody has used.
//! Fake calls throughout.

use ferrite_core::MessageType;
use ferrite_mailbox::{Filed, Post, post, post_all};
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Hold, Store};

const ROUTES: &str = r#"
[alias]
team = ["a@example.org", "b@example.net"]

[[internet]]
to = "old@example.org"
rewrite = "new@example.net"

[[internet]]
deliver = ["!smtp"]

[[flood]]
category = "review"
deliver = ["tech"]
hold = "review"

[[partner]]
call = "Q2XYZ"
areas = ["tech"]

[[partner]]
call = "Q4GHI"
areas = ["tech"]
"#;

fn station() -> Station {
    Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] }
}

fn store() -> Store {
    let mut s = Store::open_in_memory().unwrap();
    s.transaction(|tx| tx.ensure_area("tech", None, AreaKind::Public, true).map(|_| ())).unwrap();
    s
}

fn message<'a>(to: &'a str, kind: MessageType) -> Post<'a> {
    Post {
        kind,
        to,
        from: "q3def",
        subject: "Test",
        body: b"body\r\n",
        bid: None,
        origin: "test",
        received_from: None,
        raw: None,
        received: None,
        force_hold: None,
        date_sent: None,
    }
}

fn routes() -> Routes {
    Routes::parse("t", ROUTES).unwrap()
}

/// (queue, recipient, state) for each of a message's deliveries.
fn deliveries(s: &Store, id: i64) -> Vec<(String, String, String)> {
    s.deliveries(id)
        .unwrap()
        .into_iter()
        .map(|d| (d.partner, d.recipient.unwrap_or_default(), d.state))
        .collect()
}

fn row(q: &str, r: &str, state: &str) -> (String, String, String) {
    (q.into(), r.into(), state.into())
}

fn tech(s: &Store) -> i64 {
    s.area_id("tech").unwrap().unwrap()
}

/// F27: a rewritten internet address is where it goes. The message itself,
/// headers and all, is as it was sent.
#[test]
fn a_rewrite_changes_where_it_goes() {
    let mut s = store();
    let sent =
        post(&mut s, &routes(), &station(), &message("old@example.org", MessageType::Personal))
            .unwrap();
    let q = s.forward_queue("SMTP", 10).unwrap();
    assert_eq!(q.len(), 1, "{sent:?}");
    assert_eq!(q[0].recipient.as_deref(), Some("new@example.net"));
    assert_eq!(q[0].to_addr.as_deref(), Some("old@example.org"));
    assert!(String::from_utf8_lossy(&q[0].raw).contains("To: old@example.org"));
}

/// F28: an alias naming two internet addresses makes two deliveries, each
/// with its own state.
#[test]
fn an_alias_fans_out() {
    let mut s = store();
    let sent =
        post(&mut s, &routes(), &station(), &message("team", MessageType::Personal)).unwrap();
    assert_eq!(sent.forward, ["SMTP"]);
    assert_eq!(
        deliveries(&s, sent.message_id),
        [row("SMTP", "a@example.org", "pending"), row("SMTP", "b@example.net", "pending")]
    );
    s.transaction(|tx| {
        tx.set_delivery_state(
            &ferrite_store::QueueKey::new(sent.message_id, "SMTP", Some("a@example.org")),
            "sent",
            None,
        )
        .map(|_| ())
    })
    .unwrap();
    let q = s.forward_queue("SMTP", 10).unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].recipient.as_deref(), Some("b@example.net"), "the other still waits");
}

/// F30: a bulletin a rule holds doesn't go to the partners carrying its area
/// until it's released.
#[test]
fn a_rule_hold_keeps_it_from_partners() {
    let mut s = store();
    let sent =
        post(&mut s, &routes(), &station(), &message("review@ww", MessageType::Bulletin)).unwrap();
    assert_eq!(sent.filings[0].hold.as_deref(), Some("review"));
    assert!(sent.forward.is_empty(), "nothing ready to go: {sent:?}");
    assert!(s.forward_queue("Q4GHI", 10).unwrap().is_empty(), "nothing offered before release");
    assert_eq!(
        deliveries(&s, sent.message_id),
        [row("Q2XYZ", "", "held"), row("Q4GHI", "", "held")]
    );
    let area = tech(&s);
    assert!(s.transaction(|tx| tx.set_hold(area, 1, None)).unwrap());
    assert_eq!(s.forward_queue("Q4GHI", 10).unwrap().len(), 1, "released: it goes");
    assert_eq!(s.forward_queue("Q2XYZ", 10).unwrap().len(), 1);
}

/// Posts a bulletin to tech with a forced hold, as forwarding does for one
/// too old or looping. `from`: the partner it came from.
fn forced(s: &mut Store, hold: Hold, from: Option<&str>) -> i64 {
    let mut p = message("tech@ww", MessageType::Bulletin);
    p.force_hold = Some(hold);
    p.received_from = from;
    let sent = post(s, &routes(), &station(), &p).unwrap();
    assert!(sent.forward.is_empty());
    sent.message_id
}

/// F31: releasing an age hold sends it, by any release: one message, or all
/// of an area's. Never back to the partner it came from.
#[test]
fn releasing_an_age_hold_sends_it() {
    for bulk in [false, true] {
        let mut s = store();
        let id = forced(&mut s, Hold::Age, Some("Q2XYZ"));
        assert_eq!(deliveries(&s, id), [row("Q4GHI", "", "held")], "not back to Q2XYZ");
        assert!(s.forward_queue("Q4GHI", 10).unwrap().is_empty());
        let area = tech(&s);
        if bulk {
            assert_eq!(s.transaction(|tx| tx.release_all(area, None)).unwrap(), 1);
        } else {
            assert!(s.transaction(|tx| tx.set_hold(area, 1, None)).unwrap());
        }
        assert_eq!(s.forward_queue("Q4GHI", 10).unwrap().len(), 1, "bulk={bulk}");
        assert!(s.forward_queue("Q2XYZ", 10).unwrap().is_empty(), "bulk={bulk}");
    }
}

/// Releasing again changes nothing: a delivery already made stays made.
#[test]
fn a_second_release_is_harmless() {
    let mut s = store();
    let id = forced(&mut s, Hold::Age, None);
    let area = tech(&s);
    s.transaction(|tx| tx.release_all(area, None)).unwrap();
    s.transaction(|tx| tx.set_offer_state(id, "Q4GHI", "sent")).unwrap();
    // Released, it's message 2 now (new mail gets the next number).
    assert!(s.transaction(|tx| tx.set_hold(area, 2, None)).unwrap());
    assert_eq!(s.transaction(|tx| tx.release_all(area, None)).unwrap(), 0);
    assert_eq!(deliveries(&s, id), [row("Q2XYZ", "", "pending"), row("Q4GHI", "", "sent")]);
}

/// A loop isn't forwarded when released: forwarding is what loops.
#[test]
fn a_released_loop_is_only_filed() {
    let mut s = store();
    let id = forced(&mut s, Hold::Loop, Some("Q2XYZ"));
    assert!(deliveries(&s, id).is_empty());
    let area = tech(&s);
    assert_eq!(s.transaction(|tx| tx.release_all(area, None)).unwrap(), 1);
    assert!(deliveries(&s, id).is_empty());
}

/// Killing a held message turns it away: what waited isn't sent.
#[test]
fn killing_a_held_message_refuses_it() {
    let mut s = store();
    let id = forced(&mut s, Hold::Age, None);
    let area = tech(&s);
    assert!(s.transaction(|tx| tx.kill(area, 1)).unwrap());
    assert!(deliveries(&s, id).is_empty());
}

/// Holding a message that is waiting to go stops it; releasing lets it go.
#[test]
fn holding_stops_a_waiting_delivery() {
    let mut s = store();
    let sent =
        post(&mut s, &routes(), &station(), &message("tech@ww", MessageType::Bulletin)).unwrap();
    assert_eq!(s.forward_queue("Q4GHI", 10).unwrap().len(), 1);
    let area = tech(&s);
    assert!(s.transaction(|tx| tx.set_hold(area, 1, Some(&Hold::Manual))).unwrap());
    assert!(s.forward_queue("Q4GHI", 10).unwrap().is_empty());
    assert!(s.transaction(|tx| tx.set_hold(area, 1, None)).unwrap());
    assert_eq!(deliveries(&s, sent.message_id).len(), 2);
    assert_eq!(s.forward_queue("Q4GHI", 10).unwrap().len(), 1);
}

/// A rule hold on mail that is only forwarded, never filed, files a held
/// copy, so there is something to release.
#[test]
fn a_held_delivery_has_a_copy_to_release() {
    let routes = Routes::parse(
        "t",
        "[[internet]]\nto = \"*@slow.example.org\"\ndeliver = [\"!smtp\"]\nhold = \"check\"\n",
    )
    .unwrap();
    let mut s = store();
    let sent =
        post(&mut s, &routes, &station(), &message("pat@slow.example.org", MessageType::Personal))
            .unwrap();
    assert_eq!(sent.filings.len(), 1);
    assert_eq!(
        (sent.filings[0].area.as_str(), sent.filings[0].hold.as_deref()),
        ("hold", Some("check"))
    );
    assert!(s.forward_queue("SMTP", 10).unwrap().is_empty());
    let hold = s.area_id("hold").unwrap().unwrap();
    assert!(s.transaction(|tx| tx.set_hold(hold, 1, None)).unwrap());
    assert_eq!(s.forward_queue("SMTP", 10).unwrap().len(), 1);
}

/// F29: a generated BID is one nobody has used: not a stored message's, not
/// one in the history, through a run of them, and not one the same batch
/// brings.
#[test]
fn generated_bids_are_unused() {
    let routes = Routes::parse("t", "").unwrap();
    let mut s = store();
    let mut p = message("tech@ww", MessageType::Bulletin);
    p.bid = Some("1_Q1ABC");
    post(&mut s, &routes, &station(), &p).unwrap();
    s.transaction(|tx| {
        tx.record_bid("2_Q1ABC", 1, "history")?;
        tx.record_bid("3_Q1ABC", 1, "history")?;
        tx.record_bid("9_Q1ABC", 1, "history")
    })
    .unwrap();
    p.bid = None;
    let first = post(&mut s, &routes, &station(), &p).unwrap();
    let second = post(&mut s, &routes, &station(), &p).unwrap();
    assert_eq!((first.bid.as_str(), second.bid.as_str()), ("4_Q1ABC", "5_Q1ABC"));

    // One batch: a generated BID steps around one the batch brings, wherever
    // in the batch that is.
    let mut given = message("tech@ww", MessageType::Bulletin);
    given.bid = Some("7_Q1ABC");
    let made = message("tech@ww", MessageType::Bulletin);
    let mut made2 = message("tech@ww", MessageType::Bulletin);
    made2.subject = "Second";
    let filed = post_all(&mut s, &routes, &station(), &[made, made2, given]).unwrap();
    let bids: Vec<String> = filed
        .iter()
        .map(|f| match f {
            Filed::Posted(p) => p.bid.clone(),
            Filed::Duplicate(b) => panic!("duplicate {b}"),
        })
        .collect();
    assert_eq!(bids, ["6_Q1ABC", "8_Q1ABC", "7_Q1ABC"]);
    let next = post(&mut s, &routes, &station(), &p).unwrap();
    assert_eq!(next.bid, "A_Q1ABC", "past 9, which is in the history");
}

/// F111: one delivery is named one way, by `QueueKey`, and each action
/// changes exactly its row: here, one message with its own To and two other
/// addresses over SMTP, and one BBS offer. The BBS-wide calls refuse SMTP.
#[test]
fn each_delivery_is_its_own_row() {
    use ferrite_store::QueueKey;
    let mut s = store();
    let sent =
        post(&mut s, &routes(), &station(), &message("tech@ww", MessageType::Bulletin)).unwrap();
    let id = sent.message_id;
    let own = QueueKey::new(id, "SMTP", None);
    let a = QueueKey::new(id, "SMTP", Some("a@example.org"));
    let b = QueueKey::new(id, "SMTP", Some("b@example.net"));
    s.transaction(|tx| {
        for k in [&own, &a, &b] {
            tx.queue_delivery(id, "SMTP", k.recipient.as_deref(), false)?;
        }
        tx.set_delivery_state(&b, "deferred", Some(5_000))?;
        // Routing the same BBS offer again doesn't make a second one.
        tx.queue_forward(id, "Q4GHI")
    })
    .unwrap();
    let state = |s: &Store, k: &QueueKey| s.delivery_state(k).unwrap().unwrap();

    // A claim, an outcome, a requeue: each touches only its own row.
    assert!(s.claim_delivery(&a, i64::MAX).unwrap().is_some());
    assert_eq!(
        (state(&s, &own), state(&s, &a), state(&s, &b)),
        ("pending".into(), "offered".into(), "deferred".into())
    );
    assert!(s.transaction(|tx| tx.finish_delivery(&a, "sent", None)).unwrap());
    assert_eq!((state(&s, &own), state(&s, &b)), ("pending".into(), "deferred".into()));
    assert!(s.transaction(|tx| tx.set_delivery_state(&own, "rejected", None)).unwrap());
    let report = s
        .transaction(|tx| {
            tx.requeue_deliveries(id, "SMTP", ferrite_store::Requeue::To("b@example.net"))
        })
        .unwrap();
    assert_eq!(report.iter().filter(|r| r.requeued).count(), 1);
    assert_eq!(
        (state(&s, &own), state(&s, &a), state(&s, &b)),
        ("rejected".into(), "sent".into(), "pending".into())
    );

    // The BBS offer: one, set and read as a whole; SMTP refused there.
    let offers: Vec<_> =
        s.deliveries(id).unwrap().into_iter().filter(|d| d.partner == "Q4GHI").collect();
    assert_eq!(offers.len(), 1, "one offer");
    assert_eq!(s.transaction(|tx| tx.set_offer_state(id, "Q4GHI", "sent")).unwrap(), 1);
    assert_eq!(s.offer_state(id, "Q4GHI").unwrap().as_deref(), Some("sent"));
    assert!(s.offer_state(id, "SMTP").is_err());
    assert!(s.transaction(|tx| tx.set_offer_state(id, "SMTP", "sent")).is_err());
}

/// One message filed in areas `a` and `b`, with a delivery to Q2XYZ; `a`
/// and `b` held as given. Returns the store (file-backed, in `dir`), the
/// message, and the two areas.
fn filed_twice(
    dir: &std::path::Path,
    a_hold: Option<Hold>,
    b_hold: Option<Hold>,
    b_killed: bool,
) -> (Store, i64, i64, i64) {
    let mut s = Store::open(&dir.join("ferrite.db")).unwrap();
    let (id, a, b) = s
        .transaction(|tx| {
            let id = tx.insert_message(&ferrite_store::NewMessage {
                origin: "test".into(),
                raw: b"Subject: twice\r\n\r\nbody\r\n".to_vec(),
                ..Default::default()
            })?;
            let a = tx.ensure_area("a", None, AreaKind::Public, true)?;
            let b = tx.ensure_area("b", None, AreaKind::Public, true)?;
            tx.add_to_area(id, a, None)?;
            tx.add_to_area(id, b, None)?;
            tx.queue_forward(id, "Q2XYZ")?;
            if let Some(h) = &a_hold {
                assert!(tx.set_hold(a, 1, Some(h))?);
            }
            if let Some(h) = &b_hold {
                assert!(tx.set_hold(b, 1, Some(h))?);
            }
            if b_killed {
                assert!(tx.kill(b, 1)?);
            }
            Ok((id, a, b))
        })
        .unwrap();
    (s, id, a, b)
}

/// What a sysop and the queue see: per area, (uid, held) of live filings;
/// the hold queue's size; the delivery's state.
/// An area's live filings as (uid, held).
type Filings = Vec<(i64, bool)>;

fn seen(s: &Store, id: i64, a: i64, b: i64) -> (Filings, Filings, usize, String) {
    let area =
        |x| s.list_area(x, 1).unwrap().into_iter().map(|e| (e.uid, e.held.is_some())).collect();
    // A refused (killed) message's deliveries are dropped: "gone".
    let state = s
        .delivery_state(&ferrite_store::QueueKey::new(id, "Q2XYZ", None))
        .unwrap()
        .unwrap_or_else(|| "gone".into());
    (area(a), area(b), s.held_messages().unwrap().len(), state)
}

/// F121, F122: a move onto a live copy held differently is refused and
/// changes nothing; a copy is unaffected; equal holds, different reasons, no
/// hold, a killed target, and a move within an area work as before. Each
/// result is read again after reopening the store, and the held filing that
/// remains can still be released (or refused) as usual.
#[test]
fn refiling_onto_a_copy_keeps_holds_and_visibility() {
    use ferrite_store::Refiled;
    let manual = || Some(Hold::Manual);
    struct Case {
        name: &'static str,
        a: Option<Hold>,
        b: Option<Hold>,
        b_killed: bool,
        keep: bool,
        to_b: bool,
        result: fn(Refiled) -> bool,
        after: (Filings, Filings, usize, &'static str),
    }
    let cases = [
        Case {
            name: "held source, visible target, move: refused",
            a: manual(),
            b: None,
            b_killed: false,
            keep: false,
            to_b: true,
            result: |r| r == Refiled::Conflict(1),
            after: (vec![(1, true)], vec![(1, false)], 1, "held"),
        },
        Case {
            name: "held source, visible target, copy: unchanged",
            a: manual(),
            b: None,
            b_killed: false,
            keep: true,
            to_b: true,
            result: |r| r == Refiled::AlreadyThere(1),
            after: (vec![(1, true)], vec![(1, false)], 1, "held"),
        },
        Case {
            name: "visible source, held target, move: refused",
            a: None,
            b: manual(),
            b_killed: false,
            keep: false,
            to_b: true,
            result: |r| r == Refiled::Conflict(1),
            after: (vec![(1, false)], vec![(1, true)], 1, "held"),
        },
        Case {
            name: "visible source, held target, copy: unchanged",
            a: None,
            b: manual(),
            b_killed: false,
            keep: true,
            to_b: true,
            result: |r| r == Refiled::AlreadyThere(1),
            after: (vec![(1, false)], vec![(1, true)], 1, "held"),
        },
        Case {
            name: "both held alike, move",
            a: manual(),
            b: manual(),
            b_killed: false,
            keep: false,
            to_b: true,
            result: |r| r == Refiled::AlreadyThere(1),
            after: (vec![], vec![(1, true)], 1, "held"),
        },
        Case {
            name: "held for different reasons, move",
            a: Some(Hold::Age),
            b: manual(),
            b_killed: false,
            keep: false,
            to_b: true,
            result: |r| r == Refiled::AlreadyThere(1),
            after: (vec![], vec![(1, true)], 1, "held"),
        },
        Case {
            name: "neither held, move",
            a: None,
            b: None,
            b_killed: false,
            keep: false,
            to_b: true,
            result: |r| r == Refiled::AlreadyThere(1),
            after: (vec![], vec![(1, false)], 0, "pending"),
        },
        Case {
            name: "held source, killed target, move: filed anew, still held",
            a: manual(),
            b: None,
            b_killed: true,
            keep: false,
            to_b: true,
            result: |r| matches!(r, Refiled::Copied(n) if n > 1),
            after: (vec![], vec![(2, true)], 1, "held"),
        },
        Case {
            name: "held, moved within its own area",
            a: manual(),
            b: None,
            b_killed: false,
            keep: false,
            to_b: false,
            result: |r| r == Refiled::AlreadyThere(1),
            after: (vec![(1, true)], vec![(1, false)], 1, "held"),
        },
    ];
    for c in cases {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, id, a, b) = filed_twice(dir.path(), c.a, c.b, c.b_killed);
        let target = if c.to_b { b } else { a };
        let r = s.transaction(|tx| tx.copy_or_move(a, 1, target, c.keep)).unwrap();
        assert!((c.result)(r), "{}: {r:?}", c.name);
        drop(s);
        let mut s = Store::open(&dir.path().join("ferrite.db")).unwrap();
        let (in_a, in_b, held, state) = seen(&s, id, a, b);
        let (want_a, want_b, want_held, want_state) = &c.after;
        assert_eq!(
            (&in_a, &in_b, held, state.as_str()),
            (want_a, want_b, *want_held, *want_state),
            "{}",
            c.name
        );

        // The held filing left is released the usual way, and then the
        // delivery goes; or killed, and then it doesn't.
        if held == 1 {
            let (area, uid) = {
                let h = &s.held_messages().unwrap()[0];
                (h.1, h.2.uid)
            };
            let release = !c.name.contains("different");
            s.transaction(
                |tx| {
                    if release { tx.set_hold(area, uid, None) } else { tx.kill(area, uid) }
                },
            )
            .unwrap();
            let (_, _, held, state) = seen(&s, id, a, b);
            assert_eq!(held, 0, "{}", c.name);
            let want = if release { "pending" } else { "gone" };
            let queued = s.forward_queue("Q2XYZ", 10).unwrap().len();
            assert_eq!((state.as_str(), queued), (want, usize::from(release)), "{}", c.name);
        }
    }
}
