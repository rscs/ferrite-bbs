//! Two stations forward to each other with FBB B1 compression over a
//! binary-clean connection, as on a NET/ROM circuit. Fake calls.

mod support;

use ferrite_core::MessageType;
use ferrite_fwd::{Forwarder, Sid, Summary};
use ferrite_mailbox::{Post, Terminal};
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Store, StoreHandle, Table};
use support::Pipe;

fn station(call: &str, partner: &str) -> Forwarder {
    station_with(call, partner, Store::open_in_memory().unwrap())
}

fn station_with(call: &str, partner: &str, mut store: Store) -> Forwarder {
    store
        .transaction(|tx| tx.ensure_area("tech", None, AreaKind::Public, true).map(|_| ()))
        .unwrap();
    let routes = format!(
        "[[partner]]\ncall = \"{partner}\"\nareas = [\"tech\"]\nqueues = [\"{q}\"]\n\n\
         [[hierarchical]]\nhost = \"*.ny.usa.noam\"\ndeliver = [\"{q}\"]\n",
        q = partner.to_ascii_lowercase()
    );
    Forwarder {
        store: StoreHandle::spawn(store),
        routes: ferrite_core::Live::new(Routes::parse("t", &routes).unwrap()),
        station: Station { callsign: call.parse().unwrap(), hosts: vec![] },
        hierarchy: format!("{call}.#NYC.NY.USA.NOAM"),
        hold_older_than: ferrite_core::Live::new(None),
        sessions: Default::default(),
    }
}

async fn post(f: &Forwarder, to: &str, kind: MessageType, subject: &str, body: &[u8]) -> String {
    let (routes, station, to, subject, body) =
        (f.routes.get(), f.station.clone(), to.to_string(), subject.to_string(), body.to_vec());
    let from = format!(
        "{}@{}",
        station.callsign.base().to_ascii_lowercase(),
        f.hierarchy.to_ascii_lowercase()
    );
    f.store
        .call(move |s| {
            ferrite_mailbox::post(
                s,
                &routes,
                &station,
                &Post {
                    kind,
                    to: &to,
                    from: &from,
                    subject: &subject,
                    body: &body,
                    bid: None,
                    origin: "test",
                    received_from: None,
                    raw: None,
                    received: None,
                    force_hold: None,
                    date_sent: None,
                },
            )
        })
        .await
        .unwrap()
        .unwrap()
        .bid
}

/// One session: `caller` calls `answerer`. Returns both summaries and what
/// each side wrote.
async fn session(caller: &Forwarder, answerer: &Forwarder) -> (Summary, Summary, Vec<u8>, Vec<u8>) {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let mut ta = Pipe::new(a);
    let mut tb = Pipe::new(b);
    let caller_call = caller.station.callsign.base().to_string();
    let answerer_call = answerer.station.callsign.base().to_string();
    let answering = async {
        // What the mailbox does on a NET/ROM circuit: the B1 SID and a prompt.
        tb.write_text(&format!("{}\n>\n", ferrite_mailbox::SID_B1)).await.unwrap();
        let sid = Sid::parse(&tb.read_line().await.unwrap().unwrap()).unwrap();
        assert!(sid.b1(), "the caller offers B1 on a binary connection: {sid}");
        let s = answerer.answer(&mut tb, &caller_call, &sid).await.unwrap();
        drop(tb.stream);
        (s, tb.written)
    };
    let calling = async {
        let s = caller.call(&mut ta, &answerer_call).await.unwrap();
        drop(ta.stream);
        (s, ta.written)
    };
    let ((c, cw), (a, aw)) = tokio::join!(calling, answering);
    (c, a, cw, aw)
}

async fn area_bodies(f: &Forwarder, area: &str) -> Vec<String> {
    let area = area.to_string();
    f.store
        .call(move |s| -> ferrite_store::Result<Vec<String>> {
            let Some(id) = s.area_id(&area)? else { return Ok(vec![]) };
            let mut out = Vec::new();
            for e in s.list_area(id, 0)? {
                let (_, raw) = s.read_message(id, e.uid, 0)?.unwrap();
                out.push(
                    String::from_utf8_lossy(&raw.raw).to_string() + &format!("\nHELD={:?}", e.held),
                );
            }
            Ok(out)
        })
        .await
        .unwrap()
        .unwrap()
}

/// The text lines written, skipping binary message blocks.
fn lines(written: &[u8]) -> Vec<String> {
    let mut text = Vec::new();
    let mut i = 0;
    while i < written.len() {
        if written[i] == 0x01 {
            i += 2 + usize::from(written[i + 1]);
            while written[i] == 0x02 {
                i += 2 + usize::from(written[i + 1]);
            }
            assert_eq!(written[i], 0x04, "a block ends with EOT");
            i += 2;
            text.push(b'\r');
        } else {
            text.push(written[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&text)
        .split('\r')
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn b1_exchange_both_ways_in_batches() {
    let a = station("Q1ABC", "Q2XYZ");
    let b = station("Q2XYZ", "Q1ABC");
    // Seven bulletins: two batches. One is long enough for many blocks, with
    // 8-bit text.
    let long = "Line of a long bulletin, café.\r\n".repeat(300);
    let mut bids = Vec::new();
    for i in 0..7 {
        let body = if i == 0 { long.clone() } else { format!("Bulletin {i}.\r\n") };
        bids.push(
            post(&a, "tech@ww", MessageType::Bulletin, &format!("Subject {i}"), body.as_bytes())
                .await,
        );
    }
    post(
        &b,
        "q3def@q3def.#nyc.ny.usa.noam",
        MessageType::Personal,
        "For Q3DEF",
        b"Personal from B.\r\n",
    )
    .await;

    let (caller, answerer, cw, aw) = session(&a, &b).await;
    assert_eq!((caller.sent, caller.received), (7, 1), "{caller:?}");
    assert_eq!((answerer.sent, answerer.received), (1, 7), "{answerer:?}");

    // The shape of the exchange, as JNOS runs it.
    let cl = lines(&cw);
    assert_eq!(cl[0], ferrite_mailbox::SID_B1);
    assert!(cl[1].starts_with("FA B Q1ABC WW TECH "), "{cl:?}");
    assert_eq!(cl.iter().filter(|l| l.starts_with("FA ")).count(), 7);
    assert_eq!(cl.iter().filter(|l| *l == "F>").count(), 2, "batches of five: {cl:?}");
    let al = lines(&aw);
    assert!(al.contains(&"FS +++++".to_string()) && al.contains(&"FS ++".to_string()), "{al:?}");
    assert!(al.iter().any(|l| l.starts_with("FA P Q2XYZ Q3DEF.#NYC.NY.USA.NOAM Q3DEF ")), "{al:?}");
    // B runs out first and says FF; A, with nothing left either, ends it.
    assert_eq!(al.last().map(String::as_str), Some("FF"), "{al:?}");
    assert_eq!(cl.last().map(String::as_str), Some("FQ"), "{cl:?}");

    // B filed every bulletin, text intact, with A's R: line and a blank line
    // before the body.
    let tech = area_bodies(&b, "tech").await;
    assert_eq!(tech.len(), 7);
    let first = tech.iter().find(|m| m.contains("Subject 0")).unwrap();
    assert!(first.contains(&long), "long 8-bit body intact");
    assert!(first.contains("@:Q1ABC.#NYC.NY.USA.NOAM"), "{first}");
    assert!(first.contains(&format!("Message-Id: <{}@", bids[0])), "BID kept");
    assert!(b.store.call(|s| s.forward_queue("Q1ABC", 10)).await.unwrap().unwrap().is_empty());

    // A got B's personal message (held as a loop: routing sends it back to B).
    let held = area_bodies(&a, "hold").await;
    assert_eq!(held.len(), 1, "{held:?}");
    assert!(held[0].contains("Personal from B."));

    // Nothing left: the caller says FF, the answerer FQ.
    let (caller, answerer, cw, aw) = session(&a, &b).await;
    assert_eq!((caller.sent, caller.received, answerer.sent, answerer.received), (0, 0, 0, 0));
    assert_eq!(lines(&cw)[1..], ["FF".to_string()]);
    assert_eq!(lines(&aw).last().map(String::as_str), Some("FQ"));

    // Offering B a message it already has is answered "-".
    let id = a.store.call(|s| s.corpus().map(|c| c[0].id)).await.unwrap().unwrap();
    a.store
        .call(move |s| {
            s.transaction(|tx| {
                tx.queue_forward(id, "Q2XYZ")?;
                tx.set_offer_state(id, "Q2XYZ", "pending").map(|_| ())
            })
        })
        .await
        .unwrap()
        .unwrap();
    let (caller, answerer, _, aw) = session(&a, &b).await;
    assert_eq!((caller.declined_by_partner, answerer.declined_by_us), (1, 1));
    assert!(lines(&aw).contains(&"FS -".to_string()));
    assert_eq!(b.store.call(|s| s.count(Table::Messages)).await.unwrap().unwrap(), 8);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_corrupt_block_ends_the_session_without_storing() {
    use ferrite_fwd::fbb;
    let b = station("Q2XYZ", "Q1ABC");
    let (x, y) = tokio::io::duplex(64 * 1024);
    let mut caller = Pipe::new(x);
    let mut tb = Pipe::new(y);
    let answering = async {
        let sid = Sid::parse("[JNOS-2.0-B1FHIM$]").unwrap();
        b.answer(&mut tb, "Q1ABC", &sid).await
    };
    let calling = async {
        caller.write_text("FA B Q1ABC WW TECH 77_Q1ABC 20\nF>\n").await.unwrap();
        assert_eq!(caller.read_line().await.unwrap().as_deref(), Some("FS +"));
        let mut block = fbb::encode_message("Bad", b"R:x\r\n\r\nHello\r\n");
        let n = block.len();
        block[n - 3] ^= 0x55; // a data byte, so the checksum fails
        caller.write_bytes(&block).await.unwrap();
        caller.read_line().await.unwrap()
    };
    let (result, reply) = tokio::join!(answering, calling);
    assert!(result.is_err(), "{result:?}");
    assert!(reply.unwrap_or_default().starts_with("***"), "the partner is told");
    assert_eq!(b.store.call(|s| s.count(Table::Messages)).await.unwrap().unwrap(), 0);
}

/// One BID offered twice in a batch: a new one is taken once and the repeat
/// deferred (`+=`); offered twice again once it's here, both are refused
/// (`--`), not one refused and one deferred. JNOS answered both ways on the
/// live link.
#[tokio::test(flavor = "multi_thread")]
async fn a_bid_offered_twice_is_deferred_only_while_new() {
    use ferrite_fwd::fbb;
    let b = station("Q2XYZ", "Q1ABC");
    let offer = "FA B Q1ABC WW TECH 78_Q1ABC 20\rFA B Q1ABC WW TECH 78_Q1ABC 20\rF>\r";
    let mut input = offer.as_bytes().to_vec();
    input.extend(fbb::encode_message("Twice", b"R:x\r\n\r\nOffered twice.\r\n"));
    input.extend(offer.as_bytes());
    input.extend(b"FQ\r");
    let mut t = support::Script::new(&input);
    let summary = b.answer(&mut t, "Q1ABC", &Sid::parse("[JNOS-2.0-B1FHIM$]").unwrap()).await;
    let fs: Vec<String> = lines(&t.written).into_iter().filter(|l| l.starts_with("FS ")).collect();
    assert_eq!(fs, ["FS +=", "FS --"], "{summary:?}");
    assert_eq!(b.store.call(|s| s.count(Table::Messages)).await.unwrap().unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn review_b1_abort_after_accept() {
    let a = station("Q1ABC", "Q2XYZ");
    post(&a, "tech@ww", MessageType::Bulletin, "test", b"example\r\n").await;
    let mut t = support::Script::new(
        format!("{}\r>\rFS +\r*** block error\r", ferrite_mailbox::SID_B1).as_bytes(),
    );
    let r = a.call(&mut t, "Q2XYZ").await;
    assert!(t.written.contains(&1));
    let q = a.store.call(|s| s.forward_queue("Q2XYZ", 10)).await.unwrap().unwrap();
    assert_eq!(q.len(), 1, "after remote abort: {r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn review_deferred_batch() {
    let a = station("Q1ABC", "Q2XYZ");
    for _ in 0..501 {
        post(&a, "tech@ww", MessageType::Bulletin, "test", b"data\r\n").await;
    }
    let input =
        format!("{}\r>\r{}FS +\rFF\r", ferrite_mailbox::SID_B1, "FS =====\rFF\r".repeat(100));
    let mut t = support::Script::new(input.as_bytes());
    let summary = a.call(&mut t, "Q2XYZ").await.unwrap();
    assert_eq!(
        summary.sent,
        1,
        "proposals made: {}",
        lines(&t.written).iter().filter(|l| l.starts_with("FA ")).count()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn review_failed_post_ack() {
    let b = station("Q2XYZ", "Q1ABC");
    let mut t = support::Script::new(
        b"SB tech @ ww < Q1ABC $1234567890123\rsubject\rbody\r/EX\r*** Done\r",
    );
    let result = b.answer(&mut t, "Q1ABC", &ferrite_fwd::sid::ours()).await;
    let reply = String::from_utf8_lossy(&t.written);
    assert!(
        !(reply.contains("OK\r>\r") && area_bodies(&b, "tech").await.is_empty()),
        "reply={reply:?}, result={result:?}"
    );
}

/// F15: the peer accepts two messages and the connection drops right after
/// the last block goes out. Nothing confirmed their arrival, so both stay
/// queued, to be offered again.
#[tokio::test(flavor = "multi_thread")]
async fn a_disconnect_after_the_blocks_leaves_them_queued() {
    let a = station("Q1ABC", "Q2XYZ");
    post(&a, "tech@ww", MessageType::Bulletin, "one", b"first\r\n").await;
    post(&a, "tech@ww", MessageType::Bulletin, "two", b"second\r\n").await;
    let mut t = support::Script::new(format!("{}\r>\rFS ++\r", ferrite_mailbox::SID_B1).as_bytes());
    let r = a.call(&mut t, "Q2XYZ").await;
    assert!(r.is_err(), "{r:?}");
    let q = a.store.call(|s| s.forward_queue("Q2XYZ", 10)).await.unwrap().unwrap();
    assert_eq!(q.len(), 2);
}

/// F16 over B1: the receiver can't store what it accepted. It says `***`
/// instead of carrying on, stores nothing, and the sender keeps the message.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_failure_at_the_receiver_keeps_it_queued() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let a = station("Q1ABC", "Q2XYZ");
    let b = station_with("Q2XYZ", "Q1ABC", Store::open(&path).unwrap());
    ferrite_store::rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TRIGGER no_store BEFORE INSERT ON messages BEGIN SELECT RAISE(FAIL, 'injected'); END;")
        .unwrap();
    post(&a, "tech@ww", MessageType::Bulletin, "kept", b"Keep me.\r\n").await;
    let (x, y) = tokio::io::duplex(256 * 1024);
    let (mut ta, mut tb) = (Pipe::new(x), Pipe::new(y));
    let answering = async {
        tb.write_text(&format!("{}\n>\n", ferrite_mailbox::SID_B1)).await.unwrap();
        let sid = Sid::parse(&tb.read_line().await.unwrap().unwrap()).unwrap();
        let r = b.answer(&mut tb, "Q1ABC", &sid).await;
        drop(tb.stream);
        (r, tb.written)
    };
    let calling = async {
        let r = a.call(&mut ta, "Q2XYZ").await;
        drop(ta.stream);
        r
    };
    let (sent, (received, written)) = tokio::join!(calling, answering);
    assert!(received.is_err() && sent.is_err(), "{received:?} {sent:?}");
    assert!(String::from_utf8_lossy(&written).contains("*** not stored"));
    assert_eq!(b.store.call(|s| s.count(Table::Messages)).await.unwrap().unwrap(), 0);
    let q = a.store.call(|s| s.forward_queue("Q2XYZ", 10)).await.unwrap().unwrap();
    assert_eq!(q.len(), 1, "the sender keeps it");
}
