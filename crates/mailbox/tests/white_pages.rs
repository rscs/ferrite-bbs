//! White Pages: reading updates, learning from forwarded mail, and sending
//! ours. Fake calls throughout.

use ferrite_core::MessageType;
use ferrite_mailbox::{Post, post, wp};
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Store, Table, UserRecord};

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
        std::time::Duration::from_secs(180 * 86_400),
    )
    .unwrap();
    assert_eq!(sent, 1);
    let q = s.forward_queue("Q2XYZ", 10).unwrap();
    assert_eq!(q.len(), 1);
    let text = String::from_utf8_lossy(&q[0].raw);
    assert!(text.contains("Q3DEF/U @ Q1ABC.#NYC.NY.USA.NOAM zip ? Pat ?"), "{text}");
    assert!(!text.contains("Q4GHI") && !text.contains("Q2XYZ/U"), "{text}");
    assert_eq!(q[0].to_addr.as_deref(), Some("wp@q2xyz"));
    assert_eq!(s.count(Table::WpUsers).unwrap(), 0, "the old entry aged out");
}
