//! White Pages: reading updates, learning from forwarded mail, and sending
//! ours. Fake calls throughout.

use ferrite_core::MessageType;
use ferrite_mailbox::{Post, Posted, post, wp};
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Hold, Store, Table, UserRecord};

const ROUTES: &str = r#"
[[flood]]
to = "wp@*"
deliver = ["whitepages"]

[[bare]]
to = "wp@q2xyz"
deliver = ["q2xyz"]

[[partner]]
call = "Q2XYZ"
queues = ["q2xyz"]
"#;

fn station() -> Station {
    Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] }
}

fn base<'a>(to: &'a str, from: &'a str, body: &'a [u8]) -> Post<'a> {
    Post {
        kind: MessageType::Bulletin,
        to,
        from,
        subject: "WP Update",
        body,
        bid: Some("WP1_Q2XYZ"),
        origin: "test",
        received_from: Some("Q2XYZ"),
        raw: None,
        received: None,
        force_hold: None,
        date_sent: None,
    }
}

#[test]
fn updates_are_read_not_filed() {
    let mut s = Store::open_in_memory().unwrap();
    s.transaction(|tx| tx.ensure_area("tech", None, AreaKind::Public, true).map(|_| ())).unwrap();
    let routes = Routes::parse("t", ROUTES).unwrap();
    let body = b"On 261220 Q3DEF/U @ Q3DEF.#NYC.NY.USA.NOAM zip 10591 Pat Tarrytown\r\n\
                 On 261220 Q4GHI/I @ Q4GHI.NNJ.NJ.USA.NOAM zip ? ? ?\r\n";
    let posted =
        post(&mut s, &routes, &station(), &base("wp@ww", "q2xyz@q2xyz.#rich.ny.usa.noam", body))
            .unwrap();
    assert!(posted.filings.is_empty(), "not filed in an area: {:?}", posted.filings);
    let d = s.directory().unwrap();
    assert!(d.wp_users.contains(&("q3def".into(), "q3def".into())));
    assert!(d.wp_bbs.contains(&("q4ghi".into(), "q4ghi.nnj.nj.usa.noam".into())));
    // Learned from the forwarded message's From line too.
    assert!(d.wp_bbs.contains(&("q2xyz".into(), "q2xyz.#rich.ny.usa.noam".into())));
    // Kept for its BID, so the same update isn't processed twice.
    assert!(s.bid_seen("WP1_Q2XYZ").unwrap());
}

#[test]
fn our_users_go_to_each_destination() {
    let mut s = Store::open_in_memory().unwrap();
    s.transaction(|tx| {
        tx.upsert_user(&UserRecord {
            login: "Q3DEF".into(),
            name: Some("Pat Smith".into()),
            home_bbs: Some("Q1ABC.#NYC.NY.USA.NOAM".into()),
            ..Default::default()
        })?;
        // Not registered: not sent.
        tx.upsert_user(&UserRecord { login: "Q4GHI".into(), ..Default::default() })?;
        // A BBS partner account: not sent.
        let id = tx.upsert_user(&UserRecord {
            login: "Q2XYZ".into(),
            home_bbs: Some("Q2XYZ".into()),
            ..Default::default()
        })?;
        tx.set_roles(id, "user,bbs")?;
        // An old entry to age out.
        tx.upsert_wp_user("Q5JKL", "Q5JKL", 1_000, "old")
    })
    .unwrap();
    let routes = Routes::parse("t", ROUTES).unwrap();
    let sent = wp::send_updates(
        &mut s,
        &routes,
        &station(),
        Some("Q1ABC.#NYC.NY.USA.NOAM"),
        &["Q2XYZ".to_string()],
    )
    .unwrap();
    assert_eq!(sent, wp::Sent { sent: 1, failed: vec![] });
    assert_eq!(wp::expire(&mut s, std::time::Duration::from_secs(180 * 86_400)).unwrap(), 1);
    let q = s.forward_queue("Q2XYZ", 10).unwrap();
    assert_eq!(q.len(), 1);
    let text = String::from_utf8_lossy(&q[0].raw);
    assert!(text.contains("Q3DEF/U @ Q1ABC.#NYC.NY.USA.NOAM zip ? Pat ?"), "{text}");
    assert!(!text.contains("Q4GHI") && !text.contains("Q2XYZ/U"), "{text}");
    assert_eq!(q[0].to_addr.as_deref(), Some("wp@q2xyz"));
    assert_eq!(s.count(Table::WpUsers).unwrap(), 0, "the old entry aged out");
}

/// Q3DEF's home BBS in the White Pages, if any.
fn home(s: &Store) -> Option<String> {
    s.directory().unwrap().wp_users.into_iter().find(|(c, _)| c == "q3def").map(|(_, h)| h)
}

/// Posts a WP update (from Q2XYZ) with `body`, under BID `bid`.
fn update(s: &mut Store, bid: &'static str, body: &'static [u8], hold: Option<Hold>) -> Posted {
    let mut p = base("wp@ww", "q2xyz", body);
    p.bid = Some(bid);
    p.force_hold = hold;
    post(s, &Routes::parse("t", ROUTES).unwrap(), &station(), &p).unwrap()
}

/// F49: each update line counts as of its own date. A delayed older one
/// doesn't undo a newer one; on the same date the later arrival wins; a date
/// that isn't a real day teaches nothing; a future date can't outrank what
/// comes after it.
#[test]
fn updates_count_as_of_their_dates() {
    let mut s = Store::open_in_memory().unwrap();
    update(&mut s, "WP1_Q2XYZ", b"On 261220 Q3DEF/U @ Q4GHI.NY.USA.NOAM zip ? Pat ?\r\n", None);
    update(&mut s, "WP2_Q2XYZ", b"On 251220 Q3DEF/U @ Q5JKL.NY.USA.NOAM zip ? Pat ?\r\n", None);
    assert_eq!(home(&s).as_deref(), Some("q4ghi"), "the older update arrived late");
    update(&mut s, "WP3_Q2XYZ", b"On 261220 Q3DEF/U @ Q2XYZ.NY.USA.NOAM zip ? Pat ?\r\n", None);
    assert_eq!(home(&s).as_deref(), Some("q2xyz"), "same date: the later arrival");
    update(&mut s, "WP4_Q2XYZ", b"On 261399 Q3DEF/U @ Q5JKL.NY.USA.NOAM zip ? Pat ?\r\n", None);
    assert_eq!(home(&s).as_deref(), Some("q2xyz"), "no such date");

    let mut s = Store::open_in_memory().unwrap();
    update(&mut s, "WP1_Q2XYZ", b"On 691231 Q3DEF/U @ Q5JKL.NY.USA.NOAM zip ? Pat ?\r\n", None);
    assert_eq!(home(&s).as_deref(), Some("q5jkl"), "2069: the future, counted as now");
    let today = jiff::Timestamp::now().strftime("%y%m%d").to_string();
    let line: &'static str = Box::leak(
        format!("On {today} Q3DEF/U @ Q4GHI.NY.USA.NOAM zip ? Pat ?\r\n").into_boxed_str(),
    );
    update(&mut s, "WP2_Q2XYZ", line.as_bytes(), None);
    assert_eq!(home(&s).as_deref(), Some("q4ghi"), "today's beats a claimed future");
}

/// What forwarded mail says about its sender only fills in what WP updates
/// haven't said.
#[test]
fn a_senders_address_doesnt_override_an_update() {
    let mut s = Store::open_in_memory().unwrap();
    s.transaction(|tx| tx.ensure_area("tech", None, AreaKind::Public, true).map(|_| ())).unwrap();
    let routes = Routes::parse("t", ROUTES).unwrap();
    let mut bulletin = base("tech@ww", "q3def@q5jkl.#nyc.ny.usa.noam", b"hello\r\n");
    bulletin.bid = Some("B1_Q5JKL");
    post(&mut s, &routes, &station(), &bulletin).unwrap();
    assert_eq!(home(&s).as_deref(), Some("q5jkl"), "learned from the sender");
    update(&mut s, "WP1_Q2XYZ", b"On 261220 Q3DEF/U @ Q4GHI.NY.USA.NOAM zip ? Pat ?\r\n", None);
    assert_eq!(home(&s).as_deref(), Some("q4ghi"), "an update replaces it");
    bulletin.bid = Some("B2_Q5JKL");
    post(&mut s, &routes, &station(), &bulletin).unwrap();
    assert_eq!(home(&s).as_deref(), Some("q4ghi"), "a sender's address doesn't undo an update");
}

/// F50: a held update teaches nothing until it's released; killed, it never
/// does.
#[test]
fn a_held_update_waits_for_release() {
    for (release, expect) in [(true, Some("q5jkl")), (false, None)] {
        let mut s = Store::open_in_memory().unwrap();
        let saved = update(
            &mut s,
            "WP1_Q2XYZ",
            b"On 261220 Q3DEF/U @ Q5JKL.NY.USA.NOAM zip ? Pat ?\r\n",
            Some(Hold::Loop),
        );
        assert!(saved.filings[0].hold.is_some());
        assert_eq!(home(&s), None, "held: routing unchanged");
        let hold = s.area_id("hold").unwrap().unwrap();
        if release {
            assert!(s.transaction(|tx| tx.set_hold(hold, 1, None)).unwrap());
        } else {
            assert!(s.transaction(|tx| tx.kill(hold, 1)).unwrap());
        }
        assert_eq!(home(&s).as_deref(), expect, "released: {release}");
    }
}

/// F51: one destination that can't be sent to doesn't stop the others.
#[test]
fn a_refused_destination_doesnt_stop_the_rest() {
    let mut s = Store::open_in_memory().unwrap();
    s.transaction(|tx| {
        tx.upsert_user(&UserRecord {
            login: "Q3DEF".into(),
            home_bbs: Some("Q1ABC".into()),
            ..Default::default()
        })
    })
    .unwrap();
    let routes = Routes::parse(
        "t",
        r#"
[[bare]]
to = "wp@q5jkl"
refuse = true

[[bare]]
to = "wp@q2xyz"
deliver = ["q2xyz"]

[[partner]]
call = "Q2XYZ"
queues = ["q2xyz"]
"#,
    )
    .unwrap();
    let out =
        wp::send_updates(&mut s, &routes, &station(), None, &["Q5JKL".into(), "Q2XYZ".into()])
            .unwrap();
    assert_eq!(out.sent, 1, "{out:?}");
    assert_eq!(out.failed.len(), 1);
    assert_eq!(out.failed[0].0, "Q5JKL");
    assert_eq!(s.forward_queue("Q2XYZ", 10).unwrap().len(), 1);
}

/// F52: expiry is its own step: a stale entry goes and a fresh one stays,
/// with no updates sent at all.
#[test]
fn expiry_needs_no_updates() {
    let mut s = Store::open_in_memory().unwrap();
    let now = jiff::Timestamp::now().as_second();
    s.transaction(|tx| {
        tx.upsert_wp_user("Q4GHI", "Q4GHI", now - 400 * 86_400, "old")?;
        tx.upsert_wp_user("Q5JKL", "Q5JKL", now - 86_400, "new")
    })
    .unwrap();
    assert_eq!(wp::expire(&mut s, std::time::Duration::from_secs(180 * 86_400)).unwrap(), 1);
    let left: Vec<String> = s.directory().unwrap().wp_users.into_iter().map(|(c, _)| c).collect();
    assert_eq!(left, ["q5jkl"]);
}
