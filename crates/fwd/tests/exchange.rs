//! Two stations forward to each other over the telnet transport. Fake calls.

use ferrite_core::MessageType;
use ferrite_fwd::{Forwarder, Sid, Summary};
use ferrite_mailbox::{Post, Terminal};
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Store, StoreHandle, Table};
use ferrite_telnet::TelnetTerminal;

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

async fn post(f: &Forwarder, to: &str, kind: MessageType, subject: &str, body: &str) -> String {
    let (routes, station, to, subject, body) =
        (f.routes.get(), f.station.clone(), to.to_string(), subject.to_string(), body.to_string());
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
                    body: body.as_bytes(),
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

/// One session: `caller` calls `answerer`, which has `caller` as its partner.
async fn session(caller: &Forwarder, answerer: &Forwarder) -> (Summary, Summary) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let mut ta = TelnetTerminal::new(a, "a");
    let mut tb = TelnetTerminal::new(b, "b");
    let caller_call = caller.station.callsign.base().to_string();
    let answerer_call = answerer.station.callsign.base().to_string();
    let answering = async {
        // What the mailbox does before handing over: its SID and a prompt, then
        // the caller's SID arrives.
        tb.write_text(&format!("{}\n>\n", ferrite_fwd::sid::ours())).await.unwrap();
        let sid = Sid::parse(&tb.read_line().await.unwrap().unwrap()).unwrap();
        answerer.answer(&mut tb, &caller_call, &sid).await.unwrap()
    };
    let calling = async { caller.call(&mut ta, &answerer_call).await.unwrap() };
    let (c, a) = tokio::join!(calling, answering);
    (c, a)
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

#[tokio::test(flavor = "multi_thread")]
async fn two_way_exchange() {
    let a = station("Q1ABC", "Q2XYZ");
    let b = station("Q2XYZ", "Q1ABC");
    let bid_a =
        post(&a, "tech@ww", MessageType::Bulletin, "From A", "Hello from A.\r\nCafé\r\n").await;
    post(
        &b,
        "q3def@q3def.#nyc.ny.usa.noam",
        MessageType::Personal,
        "For Q3DEF",
        "Personal from B.",
    )
    .await;

    let (caller, answerer) = session(&a, &b).await;
    assert_eq!((caller.sent, caller.received), (1, 1), "{caller:?}");
    assert_eq!((answerer.sent, answerer.received), (1, 1), "{answerer:?}");

    // B filed A's bulletin, with A's R: line first in the body, and didn't queue
    // it back to A.
    let tech = area_bodies(&b, "tech").await;
    assert_eq!(tech.len(), 1);
    assert!(tech[0].contains("@:Q1ABC.#NYC.NY.USA.NOAM"), "{}", tech[0]);
    // A blank line after the R: lines, as JNOS sends (ASCII as in B1).
    assert!(
        tech[0].contains(&format!("$:{bid_a}\r\n\r\nHello from A.")),
        "blank line after the R: line:\n{}",
        tech[0]
    );
    assert!(tech[0].contains("Hello from A.\r\nCafé\r\n"), "8-bit text intact:\n{}", tech[0]);
    assert!(tech[0].contains(&format!("Message-Id: <{bid_a}@")), "BID kept:\n{}", tech[0]);
    let b_queue = b.store.call(|s| s.forward_queue("Q1ABC", 10)).await.unwrap().unwrap();
    assert!(b_queue.is_empty(), "nothing goes back to its sender");

    // A got B's personal message; routing sent it to the Q2XYZ queue, but it came
    // from Q2XYZ, so it's held as a loop rather than bounced.
    let held = area_bodies(&a, "hold").await;
    assert_eq!(held.len(), 1, "{held:?}");
    assert!(held[0].contains("Personal from B."));

    // A second session has nothing to do and ends cleanly.
    let (caller, answerer) = session(&a, &b).await;
    assert_eq!((caller.sent, caller.received, answerer.sent, answerer.received), (0, 0, 0, 0));

    // Offering B a message it already has gets NO.
    let id = a.store.call(|s| s.corpus().map(|c| c[0].id)).await.unwrap().unwrap();
    a.store
        .call(move |s| s.transaction(|tx| tx.queue_forward(id, "Q2XYZ")))
        .await
        .unwrap()
        .unwrap();
    a.store
        .call(move |s| s.transaction(|tx| tx.set_offer_state(id, "Q2XYZ", "pending").map(|_| ())))
        .await
        .unwrap()
        .unwrap();
    let (caller, answerer) = session(&a, &b).await;
    assert_eq!((caller.declined_by_partner, answerer.declined_by_us), (1, 1));
    assert_eq!(b.store.call(|s| s.count(Table::Messages)).await.unwrap().unwrap(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_has_been_here_is_held_as_a_loop() {
    let a = station("Q1ABC", "Q2XYZ");
    let b = station("Q2XYZ", "Q1ABC");
    // B has a bulletin whose trail already includes A.
    let body = "R:261219/1451z @:Q1ABC.#NYC.NY.USA.NOAM $:LOOP_Q4GHI\r\n\r\nGoing around.\r\n";
    post(&b, "tech@ww", MessageType::Bulletin, "Looping", body).await;
    let (_, answerer) = session(&a, &b).await;
    assert_eq!(answerer.sent, 1);
    let tech = area_bodies(&a, "tech").await;
    assert_eq!(tech.len(), 1);
    assert!(tech[0].contains("HELD=Some(\"loop\")"), "{}", tech[0]);
    // Held, so A doesn't forward it on.
    assert!(a.store.call(|s| s.forward_queue("Q2XYZ", 10)).await.unwrap().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn review_ascii_roundtrip() {
    let a = station("Q1ABC", "Q2XYZ");
    let b = station("Q2XYZ", "Q1ABC");
    post(&a, "tech@ww", MessageType::Bulletin, "test", "first\r\n/EX\r\nlast paragraph\r\n").await;
    let result = tokio::time::timeout(std::time::Duration::from_secs(4), session(&a, &b)).await;
    let raw = area_bodies(&b, "tech").await;
    assert!(raw.iter().any(|s| s.contains("last paragraph")), "result={result:?} stored={raw:?}");
}

/// F16 over ASCII: the receiver can't store what it accepted. No success
/// prompt follows, it stores nothing, and the sender keeps the message.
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
    post(&a, "tech@ww", MessageType::Bulletin, "kept", "Keep me.\r\n").await;
    let (x, y) = tokio::io::duplex(64 * 1024);
    let mut ta = TelnetTerminal::new(x, "a");
    let mut tb = TelnetTerminal::new(y, "b");
    let answering = async {
        tb.write_text(&format!("{}\n>\n", ferrite_fwd::sid::ours())).await.unwrap();
        let sid = Sid::parse(&tb.read_line().await.unwrap().unwrap()).unwrap();
        let r = b.answer(&mut tb, "Q1ABC", &sid).await;
        drop(tb);
        r
    };
    let calling = async {
        let r = a.call(&mut ta, "Q2XYZ").await;
        drop(ta);
        r
    };
    let (sent, received) = tokio::join!(calling, answering);
    assert!(received.is_err() && sent.is_err(), "{received:?} {sent:?}");
    assert_eq!(b.store.call(|s| s.count(Table::Messages)).await.unwrap().unwrap(), 0);
    let q = a.store.call(|s| s.forward_queue("Q2XYZ", 10)).await.unwrap().unwrap();
    assert_eq!(q.len(), 1, "the sender keeps it");
}

/// F27 over BBS forwarding: a delivery with its own address (a rewrite's
/// result) is proposed to the partner at that address, not the original To.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_goes_to_its_own_address() {
    let a = station("Q1ABC", "Q2XYZ");
    let b = station("Q2XYZ", "Q1ABC");
    let id = a
        .store
        .call(|s| {
            s.transaction(|tx| {
                let id = tx.insert_message(&ferrite_store::NewMessage {
                    kind: Some('P'),
                    bid: Some("77_Q1ABC".into()),
                    to_addr: Some("q3def@q1abc".into()),
                    from_addr: Some("q4ghi@q1abc".into()),
                    subject: Some("Moved".into()),
                    raw: b"To: q3def@q1abc\r\nSubject: Moved\r\n\r\nNew home.\r\n".to_vec(),
                    origin: "test".into(),
                    ..Default::default()
                })?;
                tx.queue_delivery(id, "Q2XYZ", Some("q3def@q2xyz.#nyc.ny.usa.noam"), false)?;
                Ok(id)
            })
        })
        .await
        .unwrap()
        .unwrap();
    session(&a, &b).await;
    let got = b.store.call(|s| s.corpus()).await.unwrap().unwrap();
    let to: Vec<String> = got.iter().filter_map(|m| m.to_addr.clone()).collect();
    assert_eq!(to, ["q3def@q2xyz.#nyc.ny.usa.noam"], "proposed at the delivery's address");
    let state = a.store.call(move |s| s.offer_state(id, "Q2XYZ")).await.unwrap().unwrap();
    assert_eq!(state.as_deref(), Some("sent"));
}

/// One session between stations that know each other by other names:
/// `caller` logs in to `answerer` as `caller_as`, and calls it `answerer_as`.
async fn session_as(
    caller: &Forwarder,
    caller_as: &str,
    answerer: &Forwarder,
    answerer_as: &str,
) -> (Summary, Summary) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let mut ta = TelnetTerminal::new(a, "a");
    let mut tb = TelnetTerminal::new(b, "b");
    let answering = async {
        tb.write_text(&format!("{}\n>\n", ferrite_fwd::sid::ours())).await.unwrap();
        let sid = Sid::parse(&tb.read_line().await.unwrap().unwrap()).unwrap();
        answerer.answer(&mut tb, caller_as, &sid).await.unwrap()
    };
    let calling = async { caller.call(&mut ta, answerer_as).await.unwrap() };
    tokio::join!(calling, answering)
}

/// Stage A: Q2XYZ is reached through the station's own JNOS, also Q1ABC,
/// which logs in as Q2XYZ. JNOS stamps its R: line on what it relays in; with
/// `relay = true` that stamp isn't a loop, a visit below it still is, and
/// ferrite adds no Q1ABC line of its own on the way out (JNOS adds it as it
/// forwards on). Without the flag the relayed bulletin is held as a loop.
async fn through_the_relay(relay: bool) -> (Vec<String>, Vec<String>) {
    // Stands in for JNOS: same call, stamps its R: line when it sends.
    let jnos = station("Q1ABC", "Q2XYZ");
    let ferrite = station("Q1ABC", "Q2XYZ");
    let routes = format!(
        "[[partner]]\ncall = \"Q2XYZ\"\nareas = [\"tech\"]\nqueues = [\"q2xyz\"]\nrelay = {relay}\n"
    );
    ferrite.routes.set(Routes::parse("t", &routes).unwrap());
    let far = "R:261219/1451z @:Q2XYZ.#RICH.NY.USA.NOAM $:FAR_Q2XYZ\r\n\r\nFrom the far side.\r\n";
    post(&jnos, "tech@ww", MessageType::Bulletin, "Far", far).await;
    let around = "R:261219/1451z @:Q2XYZ.#RICH.NY.USA.NOAM $:BACK_Q1ABC\r\n\
                  R:261219/1350z @:Q1ABC.#NYC.NY.USA.NOAM $:BACK_Q1ABC\r\n\r\nBack again.\r\n";
    post(&jnos, "tech@ww", MessageType::Bulletin, "Around", around).await;
    // Queued for ferrite, as JNOS's forward.bbs would (its routing here
    // wouldn't, with Q2XYZ already in the trails).
    jnos.store
        .call(|s| {
            let ids: Vec<i64> = s.corpus()?.iter().map(|m| m.id).collect();
            s.transaction(|tx| {
                for id in ids {
                    tx.queue_forward(id, "Q1ABC")?;
                }
                Ok(())
            })
        })
        .await
        .unwrap()
        .unwrap();
    let (caller, _) = session_as(&jnos, "Q2XYZ", &ferrite, "Q1ABC").await;
    assert_eq!(caller.sent, 2, "{caller:?}");

    // The other way, once ferrite has a bulletin of its own (its BIDs come
    // after the ones it has seen).
    post(&ferrite, "tech@ww", MessageType::Bulletin, "Ours", "From ferrite.\r\n").await;
    let (_, answerer) = session_as(&jnos, "Q2XYZ", &ferrite, "Q1ABC").await;
    assert_eq!(answerer.sent, 1, "{answerer:?}");
    (area_bodies(&ferrite, "tech").await, area_bodies(&jnos, "tech").await)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_stamps_the_trail_once() {
    let (at_ferrite, at_jnos) = through_the_relay(true).await;
    let far = at_ferrite.iter().find(|b| b.contains("From the far side.")).unwrap();
    assert!(far.contains("HELD=None"), "{far}");
    assert_eq!(far.matches("@:Q1ABC").count(), 1, "JNOS's stamp only:\n{far}");
    let around = at_ferrite.iter().find(|b| b.contains("Back again.")).unwrap();
    assert!(around.contains("HELD=Some(\"loop\")"), "a real loop is still one:\n{around}");
    // Ferrite's own bulletin reached JNOS without a Q1ABC line: JNOS adds it
    // when it forwards the bulletin on.
    let ours = at_jnos.iter().find(|b| b.contains("From ferrite.")).unwrap();
    assert!(!ours.contains("@:Q1ABC"), "{ours}");
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_relay_flag_the_stamp_is_a_loop() {
    let (at_ferrite, at_jnos) = through_the_relay(false).await;
    let far = at_ferrite.iter().find(|b| b.contains("From the far side.")).unwrap();
    assert!(far.contains("HELD=Some(\"loop\")"), "{far}");
    let ours = at_jnos.iter().find(|b| b.contains("From ferrite.")).unwrap();
    assert!(ours.contains("@:Q1ABC"), "{ours}");
}

/// The partner turns our login down (JNOS: `Login incorrect`, then `login: `
/// again). The call fails at once, saying so, rather than waiting minutes
/// for a SID that won't come.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_login_fails_at_once() {
    let a = station("Q1ABC", "Q2XYZ");
    let (ours, theirs) = tokio::io::duplex(4096);
    let mut t = TelnetTerminal::new(ours, "a");
    let mut far = TelnetTerminal::new(theirs, "jnos");
    far.write_text("\nLogin incorrect\nlogin: ").await.unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), a.call(&mut t, "Q2XYZ"))
        .await
        .expect("fails at once, not after the read timeout");
    let err = result.expect_err("a refused login is an error");
    assert!(err.to_string().contains("Login incorrect"), "{err}");
}
