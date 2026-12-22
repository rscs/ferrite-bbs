//! Scripted mailbox sessions against an in-memory store. All calls are fake.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use ferrite_mailbox::{Context, Ended, Identity, Terminal, run};
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Store, StoreHandle, Table, UserRecord};

/// Plays a script of input lines and collects the output. Two lines are
/// stage directions, not input: `(wait)` never answers (for timeouts), and
/// `(mail)` delivers a personal message to Q3DEF, as another session would.
struct Script {
    input: VecDeque<String>,
    output: String,
    store: Option<StoreHandle>,
}

impl Script {
    fn new(lines: &[&str]) -> Self {
        Self {
            input: lines.iter().map(|s| s.to_string()).collect(),
            output: String::new(),
            store: None,
        }
    }
}

impl Terminal for Script {
    async fn read_line(&mut self) -> io::Result<Option<String>> {
        loop {
            match self.input.front().map(String::as_str) {
                Some("(wait)") => std::future::pending::<()>().await,
                Some("(mail)") => {
                    self.input.pop_front();
                    let store = self.store.clone().expect("a store for (mail)");
                    store
                        .call(|s| {
                            s.transaction(|tx| {
                                let a = tx.ensure_area("q3def", None, AreaKind::Private, false)?;
                                let m = tx.insert_message(&ferrite_store::NewMessage {
                                    kind: Some('P'),
                                    subject: Some("Arrived meanwhile".into()),
                                    to_addr: Some("q3def".into()),
                                    raw: b"Subject: Arrived meanwhile\r\n\r\nHello.\r\n".to_vec(),
                                    origin: "test".into(),
                                    ..Default::default()
                                })?;
                                tx.add_to_area(m, a, None)
                            })
                        })
                        .await
                        .unwrap()
                        .unwrap();
                }
                _ => return Ok(self.input.pop_front()),
            }
        }
    }
    async fn write_text(&mut self, text: &str) -> io::Result<()> {
        self.output.push_str(text);
        Ok(())
    }
    async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.output.push_str(&String::from_utf8_lossy(bytes));
        Ok(())
    }
    fn peer(&self) -> String {
        "test".into()
    }
}

const ROUTES: &str = r#"
[[partner]]
call = "Q2XYZ"
areas = ["tech"]
queues = ["q2xyz"]

[[hierarchical]]
host = "*.ny.usa.noam"
deliver = ["q2xyz"]
"#;

fn context(gateways: Vec<ferrite_config::Gateway>) -> (Context, StoreHandle) {
    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            tx.ensure_area("tech", Some("Technical"), AreaKind::Public, true)?;
            for (login, pw, roles) in
                [("Q3DEF", "secret-3", "user"), ("Q1ABC", "sysop-pw", "user,sysop")]
            {
                let id = tx.upsert_user(&UserRecord {
                    login: login.into(),
                    callsign: Some(login.into()),
                    name: Some("Pat".into()),
                    home_bbs: Some("Q1ABC".into()),
                    ..Default::default()
                })?;
                tx.set_password_hash(id, &ferrite_store::auth::hash_password(pw).unwrap())?;
                tx.set_roles(id, roles)?;
                tx.update_profile(id, None, None, None, Some(true))?;
            }
            Ok(())
        })
        .unwrap();
    let handle = StoreHandle::spawn(store);
    let station = Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] };
    let config = ferrite_config::Mailbox { gateway: gateways, ..Default::default() };
    let cx = Context::new(
        handle.clone(),
        Arc::new(Routes::parse("test", ROUTES).unwrap()),
        station,
        Some("Q1ABC.#NYC.NY.USA.NOAM".into()),
        config,
    );
    (cx, handle)
}

async fn session(cx: &Context, lines: &[&str]) -> (Ended, String) {
    let mut t = Script::new(lines);
    let ended = run(&mut t, cx, Identity::Password).await.unwrap();
    (ended, t.output)
}

#[tokio::test]
async fn post_list_read_kill() {
    let (cx, store) = context(vec![]);
    let (ended, out) = session(
        &cx,
        &[
            "q3def",
            "secret-3",
            "SB tech@ww",
            "A new radio",
            "It works.",
            "/EX",
            "A tech",
            "L",
            "R 1",
            "K 1",
            "L",
            "B",
        ],
    )
    .await;
    assert_eq!(ended, Ended::Bye, "{out}");
    assert!(out.contains("[FERRITE-"), "SID sent after login:\n{out}");
    assert!(out.contains("Message queued, BID 1_Q1ABC."), "{out}");
    assert!(out.contains("tech: 1 messages"), "{out}");
    assert!(out.contains("A new radio"), "{out}");
    assert!(out.contains("It works."), "body shown:\n{out}");
    assert!(out.contains("From: q3def@q1abc.#nyc.ny.usa.noam"), "{out}");
    assert!(out.contains("Message 1 killed."), "{out}");
    assert!(out.contains("No messages."), "{out}");
    // Filed in tech and queued for the partner that carries tech.
    let queued = store.call(|s| s.count(Table::ForwardQueue)).await.unwrap().unwrap();
    assert_eq!(queued, 1);
}

#[tokio::test]
async fn personal_mail_routes_to_the_partner_queue() {
    let (cx, store) = context(vec![]);
    let (_, out) = session(
        &cx,
        &["q3def", "secret-3", "SP q4ghi@q4ghi.#nyc.ny.usa.noam", "Hi", "Hello.", "/EX", "B"],
    )
    .await;
    assert!(out.contains("Message queued"), "{out}");
    let (areas, queued) = store
        .call(|s| {
            Ok::<_, ferrite_store::StoreError>((
                s.count(Table::MessageAreas)?,
                s.count(Table::ForwardQueue)?,
            ))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!((areas, queued), (0, 1), "not filed locally; queued for Q2XYZ");
}

#[tokio::test]
async fn failed_logins_and_guests() {
    let (cx, _) = context(vec![]);
    let (ended, out) = session(&cx, &["q3def", "wrong", "q3def", "wrong", "q3def", "wrong"]).await;
    assert_eq!(ended, Ended::LoginFailed);
    assert_eq!(out.matches("Login incorrect.").count(), 3);

    // An unknown callsign gets a guest account that can read but not send.
    let (ended, out) = session(&cx, &["q5jkl", "SP q3def", "B"]).await;
    assert_eq!(ended, Ended::Bye, "{out}");
    assert!(out.contains("logged in as a guest"), "{out}");
    assert!(out.contains("can't send"), "{out}");
    // An account without a password is asked for one like any other, so a
    // login can't be probed, and then refused.
    let (cx, store) = context(vec![]);
    store
        .call(|s| s.transaction(|tx| tx.ensure_user("Q4GHI", Some("Q4GHI")).map(|_| ())))
        .await
        .unwrap()
        .unwrap();
    let (ended, out) = session(&cx, &["q4ghi", "", "q4ghi", "", "q4ghi", ""]).await;
    assert_eq!(ended, Ended::LoginFailed);
    assert_eq!(out.matches("Password: ").count(), 3, "{out}");
    // A name that isn't a callsign is refused.
    let (ended, _) = session(&cx, &["nobody", "", "x", "", "y", ""]).await;
    assert_eq!(ended, Ended::LoginFailed);
}

/// A guest comes back by callsign alone, greeted as on the first visit.
/// Other accounts without a password are still refused, a guest given a
/// password logs in with it, and with guests turned off nobody gets in as one.
#[tokio::test]
async fn a_guest_logs_in_again() {
    let (cx, store) = context(vec![]);
    let (_, first) = session(&cx, &["q5jkl", "B"]).await;
    assert!(first.contains("logged in as a guest"), "{first}");
    let roles = store.call(|s| s.user_by_login("Q5JKL")).await.unwrap().unwrap().unwrap().roles;
    assert_eq!(roles, "user,no-send,guest");
    let (ended, again) = session(&cx, &["q5jkl", "U", "B"]).await;
    assert_eq!(ended, Ended::Bye, "{again}");
    assert!(again.contains("logged in as a guest") && !again.contains("Password:"), "{again}");
    assert!(again.contains("Online: Q5JKL"), "{again}");
    // Still read-only.
    let (_, out) = session(&cx, &["q5jkl", "SP q3def", "B"]).await;
    assert!(out.contains("can't send"), "{out}");

    // Not a guest: an account without a password is still refused.
    store
        .call(|s| s.transaction(|tx| tx.ensure_user("Q4GHI", Some("Q4GHI")).map(|_| ())))
        .await
        .unwrap()
        .unwrap();
    let (ended, _) = session(&cx, &["q4ghi", "", "q4ghi", "", "q4ghi", ""]).await;
    assert_eq!(ended, Ended::LoginFailed);

    // A guest given a password logs in with it, like anyone else.
    store
        .call(|s| {
            let id = s.user_by_login("Q5JKL")?.unwrap().id;
            let hash = ferrite_store::auth::hash_password("guest-pw").unwrap();
            s.transaction(|tx| tx.set_password_hash(id, &hash))
        })
        .await
        .unwrap()
        .unwrap();
    let (ended, out) = session(&cx, &["q5jkl", "nope", "q5jkl", "guest-pw", "B"]).await;
    assert_eq!(ended, Ended::Bye, "{out}");
    assert!(out.contains("Login incorrect.") && !out.contains("logged in as a guest"), "{out}");

    // Guests turned off: a returning guest is refused too.
    let (cx, store) = context(vec![]);
    session(&cx, &["q5jkl", "B"]).await;
    cx.config.set(ferrite_config::Mailbox { guest_login: false, ..Default::default() });
    let (ended, _) = session(&cx, &["q5jkl", "", "q5jkl", "", "q5jkl", ""]).await;
    assert_eq!(ended, Ended::LoginFailed);
    drop(store);
}

#[tokio::test]
async fn sysop_hold_release_move() {
    let (cx, _) = context(vec![]);
    session(
        &cx,
        &[
            "q3def",
            "secret-3",
            "SB tech@ww",
            "one",
            "x",
            "/EX",
            "SB tech@ww",
            "two",
            "y",
            "/EX",
            "B",
        ],
    )
    .await;
    let (_, out) = session(
        &cx,
        &[
            "q1abc",
            "sysop-pw",
            "A tech",
            "HOLD 1 spam",
            "LH",
            "REL ALL",
            "LH",
            "MM 2 hold",
            "L",
            "B",
        ],
    )
    .await;
    assert!(out.contains("1 of 1 held."), "{out}");
    assert!(out.contains("held: manual: spam"), "{out}");
    assert!(out.contains("1 released."), "{out}");
    assert!(out.contains("Message 2 moved to hold as #1."), "{out}");

    // Ordinary users can't use sysop commands, or see held messages.
    let (_, out) = session(&cx, &["q3def", "secret-3", "A tech", "HOLD 1", "B"]).await;
    assert!(out.contains("Unknown command HOLD"), "{out}");
}

/// LF lists the forward queue, by partner; RF reads one of its messages by
/// queue number, filed here or only passing through. Sysops only.
#[tokio::test]
async fn sysop_lists_and_reads_the_forward_queue() {
    let (cx, _) = context(vec![]);
    let (_, out) = session(&cx, &["q1abc", "sysop-pw", "LF", "B"]).await;
    assert!(out.contains("Nothing is waiting to be forwarded."), "{out}");
    session(
        &cx,
        &[
            "q3def",
            "secret-3",
            "SB tech@ww",
            "Coax for sale",
            "RG-8, 30 m.",
            "/EX",
            "SP q4ghi@q4ghi.#nyc.ny.usa.noam",
            "Sked",
            "Tuesday, 2 m.",
            "/EX",
            "B",
        ],
    )
    .await;
    let (_, out) =
        session(&cx, &["q1abc", "sysop-pw", "LF", "LF q5jkl", "RF 1", "RF 2", "RF 99", "RF", "B"])
            .await;
    assert!(out.contains("Queue# Partner"), "{out}");
    let rows: Vec<&str> = out.lines().filter(|l| l.contains(" Q2XYZ ")).collect();
    assert_eq!(rows.len(), 2, "{out}");
    assert!(
        rows[0].starts_with("     1 Q2XYZ     B") && rows[0].contains("Coax for sale"),
        "{out}"
    );
    assert!(rows[1].contains("q4ghi@q4ghi.") && rows[1].contains("Sked"), "{out}");
    assert!(out.contains("Nothing is waiting to be forwarded for Q5JKL."), "{out}");
    assert!(out.contains("Queued message #1") && out.contains("Filed: tech #1"), "{out}");
    assert!(out.contains("RG-8, 30 m."), "{out}");
    assert!(out.contains("Filed: nowhere here (passing through)"), "{out}");
    assert!(
        out.contains("Forward: Q2XYZ, pending, 0 tries") && out.contains("Tuesday, 2 m."),
        "{out}"
    );
    assert!(out.contains("No message 99 in the forward queue."), "{out}");
    assert!(out.contains("Read which? (RF n, with n from LF)"), "{out}");

    let (_, out) = session(&cx, &["q3def", "secret-3", "LF", "RF 1", "B"]).await;
    assert!(out.contains("Unknown command LF") && out.contains("Unknown command RF"), "{out}");
}

/// A forwarding partner (the `bbs` role) gets the SID and a bare prompt,
/// as JNOS gives one: no greeting, area, or command menu. A person still
/// gets them.
#[tokio::test]
async fn a_partner_gets_only_the_sid_and_a_prompt() {
    let (cx, store) = context(vec![]);
    store
        .call(|s| {
            s.transaction(|tx| {
                let id = tx.upsert_user(&UserRecord {
                    login: "Q2XYZ".into(),
                    callsign: Some("Q2XYZ".into()),
                    ..Default::default()
                })?;
                tx.set_roles(id, "user,bbs")
            })
        })
        .await
        .unwrap()
        .unwrap();
    let (ended, out) = session_as(&cx, radio("Q2XYZ"), &["[JNOS-2.0-B1FHIM$]"]).await;
    assert!(matches!(ended, Ended::Forwarding { .. }), "{ended:?}");
    let after_sid = out.split_once("$]\n").map(|(_, rest)| rest).unwrap_or(&out);
    assert_eq!(after_sid, ">\n", "the whole session after the SID:\n{out}");
    let (_, out) = session_as(&cx, radio("Q3DEF"), &["B"]).await;
    // (Test users are in expert mode: the prompt is the area name.)
    assert!(out.contains("Hello Pat") && out.contains("q3def> "), "{out}");
}

#[tokio::test]
async fn a_forwarding_sid_hands_over() {
    let (cx, _) = context(vec![]);
    let (ended, _) = session(&cx, &["q1abc", "sysop-pw", "[JNOS-2.0-B1FHIM$]"]).await;
    assert_eq!(
        ended,
        Ended::Forwarding { login: "Q1ABC".into(), sid: "[JNOS-2.0-B1FHIM$]".into() }
    );
}

#[tokio::test]
async fn finger_gateway() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"nyc\r\n");
        s.write_all(b"Sunny, 20 C\r\n").await.unwrap();
    });
    let g = ferrite_config::Gateway {
        name: "WX".into(),
        kind: ferrite_config::GatewayKind::Finger,
        target: format!("nyc@{addr}"),
        description: Some("weather".into()),
    };
    let (cx, _) = context(vec![g]);
    let (_, out) = session(&cx, &["q3def", "secret-3", "wx", "B"]).await;
    assert!(out.contains("Sunny, 20 C"), "{out}");
}

#[tokio::test]
async fn nodes_command() {
    let (cx, _) = context(vec![]);
    let (_, out) = session(&cx, &["q3def", "secret-3", "NODES", "B"]).await;
    assert!(out.contains("No NET/ROM nodes known."), "{out}");

    *cx.nodes.lock().unwrap() = vec![
        ferrite_mailbox::NodeInfo {
            alias: "QXYZ".into(),
            call: "Q2XYZ-7".into(),
            routes: vec![("Q2XYZ-7".into(), 203, 6)],
        },
        ferrite_mailbox::NodeInfo {
            alias: "BBSDEF".into(),
            call: "Q3DEF-4".into(),
            routes: vec![("Q2XYZ-7".into(), 161, 5), ("Q4GHI-7".into(), 160, 1)],
        },
    ];
    let (_, out) = session(
        &cx,
        &["q3def", "secret-3", "NODES", "NODES bbsdef", "NODES BBS", "NODES zzz", "B"],
    )
    .await;
    // The list, by alias, with the best route.
    let list = out.find("BBSDEF  Q3DEF-4").expect("list row");
    assert!(list < out.find("QXYZ    Q2XYZ-7").expect("second row"), "{out}");
    assert!(out.contains("2 nodes."), "{out}");
    // One node's routes.
    assert!(out.contains("BBSDEF (Q3DEF-4): 2 routes"), "{out}");
    assert!(
        out.contains("2. via Q4GHI-7    quality 160   lapses after 1 more broadcast unheard"),
        "{out}"
    );
    // A filter.
    assert!(out.contains("1 node. NODES <alias>"), "{out}");
    assert!(out.contains("No nodes match ZZZ."), "{out}");
}

/// The RRI/DTN batch format, pasted at the prompt by an ordinary user: each
/// message is `ST zip@NTSst < station of origin`, the town line as the
/// subject, the radiogram, and /EX. The station of origin is the operator.
#[tokio::test]
async fn an_rri_batch_pasted_at_the_prompt() {
    let (cx, store) = context(vec![]);
    let (_, out) = session(
        &cx,
        &[
            "q3def",
            "secret-3",
            "ST 52548@NTSIA < Q3DEF",
            "P CHILLICOTHE Q4GHI",
            "",
            "100 P Q3DEF 14 PLANO TX FEB 14",
            "PAT EXAMPLE Q4GHI",
            "CHILLICOTHE IA 52548",
            "BT",
            "NEED EXTENDED NET SUPPORT X",
            "PLEASE ADVISE SCHEDULE 73",
            "BT",
            "PAT Q3DEF",
            "",
            "/EX",
            "ST 54457 @ NTSWI < Q3DEF-5",
            "P NEKOOSA Q5JKL",
            "",
            "101 P Q3DEF 14 PLANO TX FEB 14",
            "BT",
            "SECOND MESSAGE",
            "BT",
            "",
            "/EX",
            "ST 10001@NTSNY < Q5JKL",
            "B",
        ],
    )
    .await;
    assert_eq!(out.matches("Message queued").count(), 2, "{out}");
    assert!(
        out.contains("Only the sysop can send as someone else."),
        "another call still isn't allowed:\n{out}"
    );
    let kinds: Vec<(Option<char>, Option<String>)> = store
        .call(|s| s.corpus().map(|c| c.into_iter().map(|m| (m.kind, m.to_addr)).collect()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        kinds,
        [(Some('T'), Some("52548@ntsia".into())), (Some('T'), Some("54457@ntswi".into()))]
    );
}

/// PAGE sets the page length, saved with the account; long output stops at
/// the more-prompt, Enter continues, Q drops the rest.
#[tokio::test]
async fn paging_at_the_prompt() {
    let (cx, _) = context(vec![]);
    let (_, out) = session(&cx, &["q3def", "secret-3", "PAGE 5", "?", "", "q", "PAGE", "B"]).await;
    assert!(out.contains("Paging: 5 lines per page."), "{out}");
    assert_eq!(out.matches("-- more: Enter continues, Q stops --").count(), 2, "{out}");
    assert!(!out.contains("PASSWD          change"), "Q dropped the end of the help:\n{out}");
    // Saved: the next login pages the same way; PAGE 0 turns it off.
    let (_, out) = session(&cx, &["q3def", "secret-3", "PAGE", "PAGE 0", "?", "B"]).await;
    assert!(out.contains("Paging: 5 lines per page."), "{out}");
    assert!(out.contains("Paging is off."), "{out}");
    assert!(!out.contains("-- more"), "{out}");
    assert!(out.contains("PASSWD          change"), "{out}");
    // Out of range.
    let (_, out) = session(&cx, &["q3def", "secret-3", "PAGE 2", "B"]).await;
    assert!(out.contains("Usage: PAGE n"), "{out}");
}

/// Read marks for Q3DEF in an area, oldest first.
async fn read_marks(store: &StoreHandle, area: &'static str) -> Vec<bool> {
    store
        .call(move |s| {
            let uid = s.user_by_login("Q3DEF")?.unwrap().id;
            let Some(area) = s.area_id(area)? else { return Ok(vec![]) };
            Ok::<_, ferrite_store::StoreError>(
                s.list_area(area, uid)?.into_iter().map(|e| e.read).collect(),
            )
        })
        .await
        .unwrap()
        .unwrap()
}

/// Two bulletins in tech, posted by Q3DEF.
const TWO_BULLETINS: [&str; 10] = [
    "q3def",
    "secret-3",
    "SB tech@ww",
    "one",
    "first",
    "/EX",
    "SB tech@ww",
    "two",
    "second",
    "/EX",
];

async fn with_bulletins(cx: &Context, then: &[&str]) -> String {
    let lines: Vec<&str> = TWO_BULLETINS.iter().chain(then).copied().collect();
    session(cx, &lines).await.1
}

/// F32: Q at the more-prompt stops the command. What wasn't shown in full
/// stays unread: the message it stopped in, and the ones after it.
#[tokio::test]
async fn q_at_the_pager_leaves_the_rest_unread() {
    let (cx, store) = context(vec![]);
    let out = with_bulletins(&cx, &["A tech", "PAGE 4", "R 1 2", "Q", "B"]).await;
    assert!(out.contains("-- more") && !out.contains("Message #2"), "{out}");
    assert_eq!(read_marks(&store, "tech").await, [false, false], "{out}");
}

/// A message shown in full before the user stops stays read.
#[tokio::test]
async fn messages_shown_before_q_stay_read() {
    let (cx, store) = context(vec![]);
    let out = with_bulletins(&cx, &["A tech", "PAGE 12", "R 1 2", "Q", "B"]).await;
    assert!(out.contains("Message #2") && out.contains("-- more"), "{out}");
    assert!(!out.contains("second"), "stopped inside #2: {out}");
    assert_eq!(read_marks(&store, "tech").await, [true, false], "{out}");
}

/// Going away at the more-prompt, by disconnecting or by not answering,
/// is the same as Q.
#[tokio::test]
async fn disconnect_or_timeout_at_the_pager() {
    let (cx, store) = context(vec![]);
    let out = with_bulletins(&cx, &["A tech", "PAGE 4", "R 1 2"]).await;
    assert!(out.contains("-- more"), "{out}");
    assert_eq!(read_marks(&store, "tech").await, [false, false], "disconnect: {out}");

    let (mut cx, store) = context(vec![]);
    cx.idle_timeout = std::time::Duration::from_millis(200);
    let out = with_bulletins(&cx, &["A tech", "PAGE 4", "R 1 2", "(wait)"]).await;
    assert!(out.contains("-- more"), "{out}");
    assert_eq!(read_marks(&store, "tech").await, [false, false], "timeout: {out}");
}

/// RM stops at Q too, and KM afterwards kills nothing unseen.
#[tokio::test]
async fn rm_stops_at_q_and_km_spares_the_rest() {
    let (cx, store) = context(vec![]);
    let (_, seed) = session(
        &cx,
        &[
            "q1abc", "sysop-pw", "SP q3def", "First", "a", "/EX", "SP q3def", "Second", "b", "/EX",
            "B",
        ],
    )
    .await;
    assert!(seed.contains("Message queued"), "{seed}");
    let (_, out) = session(&cx, &["q3def", "secret-3", "PAGE 4", "RM", "Q", "KM", "B"]).await;
    assert!(out.contains("-- more") && out.contains("0 read messages killed"), "{out}");
    assert_eq!(read_marks(&store, "q3def").await, [false, false], "{out}");
}

/// F33: SR without a number replies to the message last read only in the
/// area it was read in. After KM or A moves elsewhere, it asks; after RM it
/// replies to what RM showed.
#[tokio::test]
async fn reply_needs_a_number_after_changing_area() {
    let (cx, _) = context(vec![]);
    let (_, seed) =
        session(&cx, &["q1abc", "sysop-pw", "SP q3def", "Private subject", "unread", "/EX", "B"])
            .await;
    assert!(seed.contains("Message queued"), "{seed}");
    for change in ["KM", "A q3def"] {
        let out = with_bulletins(&cx, &["PAGE 0", "A tech", "R 1", change, "SR", "B"]).await;
        assert!(out.contains("Reply to which message?"), "{change}: {out}");
        assert!(
            !out.contains("Re: Private subject") && !out.contains("Re: one"),
            "{change}: {out}"
        );
    }
    let out = with_bulletins(&cx, &["PAGE 0", "A tech", "R 1", "RM", "SR", "/ABORT", "B"]).await;
    assert!(out.contains("Re: Private subject") && !out.contains("Re: one"), "{out}");
    // In the same area it still works.
    let out = with_bulletins(&cx, &["PAGE 0", "A tech", "R 1", "SR", "/ABORT", "B"]).await;
    assert!(out.contains("Replying to") && out.contains("Re: one"), "{out}");
}

/// F34: a personal mailbox made during the session (by the user's own
/// message, or mail from elsewhere) is seen at once.
#[tokio::test]
async fn a_new_personal_mailbox_is_seen_at_once() {
    let (cx, store) = context(vec![]);
    let (_, out) =
        session(&cx, &["q3def", "secret-3", "SP q3def", "Selftest", "body", "/EX", "L", "B"]).await;
    assert!(out.contains("Message queued"), "{out}");
    assert_eq!(store.call(|s| s.count(Table::MessageAreas)).await.unwrap().unwrap(), 1);
    assert!(out.contains("Selftest"), "{out}");

    let (cx, store) = context(vec![]);
    let mut t = Script::new(&["q3def", "secret-3", "L", "(mail)", "L", "R 1", "B"]);
    t.store = Some(store.clone());
    run(&mut t, &cx, Identity::Password).await.unwrap();
    let out = t.output;
    assert!(out.contains("No messages.") && out.contains("Arrived meanwhile"), "{out}");
    assert!(out.contains("Hello."), "{out}");
}

/// F31 at the BBS prompt: a sysop's HOLD stops a bulletin's forwarding and
/// RELEASE resumes it.
#[tokio::test]
async fn hold_and_release_at_the_prompt() {
    let (cx, store) = context(vec![]);
    let queued =
        || async { store.call(|s| s.forward_queue("Q2XYZ", 10)).await.unwrap().unwrap().len() };
    let (_, out) =
        session(&cx, &["q1abc", "sysop-pw", "SB tech@ww", "Held", "body", "/EX", "B"]).await;
    assert!(out.contains("Message queued"), "{out}");
    assert_eq!(queued().await, 1);
    let (_, out) = session(&cx, &["q1abc", "sysop-pw", "A tech", "HOLD 1 check", "B"]).await;
    assert!(out.contains("1 of 1 held"), "{out}");
    assert_eq!(queued().await, 0, "held: not offered");
    let (_, out) = session(&cx, &["q1abc", "sysop-pw", "A tech", "RELEASE 1", "B"]).await;
    assert_eq!(queued().await, 1, "released: it goes: {out}");
}

/// F110: SETROLE takes everything after the call, parsed as every interface
/// parses roles; anything wrong leaves the roles as they were.
#[tokio::test]
async fn setrole_parses_the_whole_line() {
    let (cx, store) = context(vec![]);
    let roles = || async {
        store.call(|s| s.user_by_login("Q3DEF")).await.unwrap().unwrap().unwrap().roles
    };
    for (input, said, after) in [
        ("SETROLE Q3DEF user sysop bogus", "Not changed: unknown role", "user"),
        ("SETROLE Q3DEF", "Usage: SETROLE", "user"),
        ("SETROLE Q3DEF User, SYSOP user", "Roles of Q3DEF: user,sysop.", "user,sysop"),
        ("SETROLE Q1ABC user", "your own sysop role", "user,sysop"),
    ] {
        let (_, out) = session(&cx, &["q1abc", "sysop-pw", input, "B"]).await;
        assert!(out.contains(said), "{input}: {out}");
        assert_eq!(roles().await, after, "{input}");
    }
}

/// F121, F122 at the prompt: MM onto a copy that's held while this one
/// isn't is refused and says why; nothing moves.
#[tokio::test]
async fn mm_onto_a_copy_held_differently_is_refused() {
    let (cx, store) = context(vec![]);
    let (_, out) =
        session(&cx, &["q3def", "secret-3", "SB tech@ww", "Twice filed", "Body.", "/EX", "B"])
            .await;
    assert!(out.contains("Message"), "{out}");
    let uid = store
        .call(|s| {
            let tech = s.area_id("tech")?.unwrap();
            let uid = s.list_area(tech, 0)?.last().unwrap().uid;
            s.transaction(|tx| {
                let review = tx.ensure_area("review", None, AreaKind::Public, true)?;
                if let ferrite_store::Refiled::Copied(u) =
                    tx.copy_or_move(tech, uid, review, true)?
                {
                    tx.set_hold(review, u, Some(&ferrite_store::Hold::Manual))?;
                }
                Ok(uid)
            })
        })
        .await
        .unwrap()
        .unwrap();
    let (_, out) =
        session(&cx, &["q1abc", "sysop-pw", "A tech", &format!("MM {uid} review"), "L", "B"]).await;
    assert!(out.contains(&format!("Message {uid} not moved: review already has it")), "{out}");
    assert!(out.contains("Twice filed"), "still listed in tech: {out}");
}

/// A session that logged in as `identity`, with `lines` typed.
async fn session_as(cx: &Context, identity: Identity, lines: &[&str]) -> (Ended, String) {
    let mut t = Script::new(lines);
    let ended = run(&mut t, cx, identity).await.unwrap();
    (ended, t.output)
}

fn radio(call: &str) -> Identity {
    Identity::Callsign(call.parse().unwrap())
}

async fn ssh(store: &StoreHandle, login: &'static str) -> Identity {
    Identity::Account(store.call(move |s| s.user_by_login(login)).await.unwrap().unwrap().unwrap())
}

/// The current time step, after waiting out the end of one that has less
/// than five seconds left, so a test's codes stay within the window.
async fn fresh_step() -> i64 {
    use ferrite_mailbox::totp::{STEP, step_at};
    let now = jiff::Timestamp::now().as_second();
    if now.rem_euclid(STEP) > STEP - 5 {
        tokio::time::sleep(std::time::Duration::from_secs(
            (STEP - now.rem_euclid(STEP) + 1) as u64,
        ))
        .await;
    }
    step_at(jiff::Timestamp::now().as_second())
}

/// The code for `step` from Q1ABC's secret in use, or its pending one.
async fn code(store: &StoreHandle, step: i64, pending: bool) -> String {
    let t = store
        .call(|s| {
            let id = s.user_by_login("Q1ABC")?.unwrap().id;
            s.totp(id)
        })
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let secret = if pending { t.pending } else { t.secret }.unwrap();
    format!("{:06}", ferrite_mailbox::totp::hotp(&secret, step as u64))
}

/// Over radio, a sysop's callsign gets an ordinary session; a one-time code
/// set up over SSH unlocks sysop commands, once per code. Telnet (by
/// password) is as before, and TOTP is offered only over SSH.
#[tokio::test]
async fn sysop_over_radio_needs_a_one_time_code() {
    let (cx, store) = context(vec![]);
    let (_, out) = session_as(&cx, radio("Q1ABC-3"), &["USERS", "?", "SYSOP 123456", "B"]).await;
    assert!(out.contains("Sysop commands are locked over radio"), "{out}");
    assert!(out.contains("Unknown command USERS"), "{out}");
    assert!(out.contains("SYSOP [code]") && !out.contains("Sysop: LH"), "help: {out}");
    assert!(out.contains("No one-time code is set up"), "{out}");
    // By password over telnet, nothing changes; TOTP isn't offered there.
    let (_, out) = session(&cx, &["q1abc", "sysop-pw", "USERS", "TOTP NEW", "B"]).await;
    assert!(out.contains("Q3DEF") && out.contains("Unknown command TOTP"), "{out}");

    // Set up over SSH: the key and QR code, then a code to confirm.
    let s = fresh_step().await;
    let (_, out) =
        session_as(&cx, ssh(&store, "Q1ABC").await, &["?", "TOTP", "TOTP NEW", "B"]).await;
    assert!(out.contains("TOTP [NEW | code | OFF code]"), "help: {out}");
    assert!(
        out.contains("aren't set up") && out.contains("Key: ") && out.contains('\u{2588}'),
        "{out}"
    );
    let wrong =
        format!("{:06}", (code(&store, s - 1, true).await.parse::<u32>().unwrap() + 1) % 1_000_000);
    let confirm = format!("TOTP {}", code(&store, s - 1, true).await);
    let (_, out) = session_as(
        &cx,
        ssh(&store, "Q1ABC").await,
        &[&format!("TOTP {wrong}"), &confirm, "TOTP", "B"],
    )
    .await;
    assert!(out.contains("doesn't match") && out.contains("are set up (since"), "{out}");

    // Over radio: the code unlocks, once.
    let now = code(&store, s, false).await;
    let (_, out) = session_as(&cx, radio("Q1ABC"), &["SYSOP", &now, "USERS", "SYSOP", "B"]).await;
    assert!(out.contains("One-time code: ") && out.contains("unlocked for this session"), "{out}");
    assert!(out.contains("Q3DEF") && out.contains("already yours"), "{out}");
    let (ended, out) = session_as(
        &cx,
        radio("Q1ABC"),
        &[&format!("SYSOP {now}"), &format!("SYSOP {now}"), &format!("SYSOP {wrong}"), "USERS"],
    )
    .await;
    assert_eq!(ended, Ended::LoginFailed, "three wrong codes end it: {out}");
    assert_eq!(out.matches("That code isn't right.").count(), 2, "a used code is wrong: {out}");
    assert!(out.contains("Too many wrong codes. 73."), "{out}");

    // Not for anyone else, and removed with a current code.
    let (_, out) = session_as(&cx, radio("Q3DEF"), &["SYSOP 123456", "B"]).await;
    assert!(
        out.contains("SYSOP is for sysop accounts.") && !out.contains("locked over radio"),
        "{out}"
    );
    let off = format!("TOTP OFF {}", code(&store, s + 1, false).await);
    let (_, out) = session_as(&cx, ssh(&store, "Q1ABC").await, &["TOTP OFF", &off, "B"]).await;
    assert!(out.contains("ferrite-bbs user totp remove") && out.contains("codes removed"), "{out}");
    let (_, out) = session_as(&cx, radio("Q1ABC"), &["SYSOP 123456", "B"]).await;
    assert!(out.contains("No one-time code is set up"), "{out}");
}

/// Wrong codes across sessions lead to a lockout, which ends the session
/// that hits it; even the right code is refused until it passes.
#[tokio::test]
async fn wrong_codes_lock_sysop_out_for_a_while() {
    let (cx, store) = context(vec![]);
    let s = fresh_step().await;
    session_as(&cx, ssh(&store, "Q1ABC").await, &["TOTP NEW", "B"]).await;
    let confirm = format!("TOTP {}", code(&store, s - 1, true).await);
    session_as(&cx, ssh(&store, "Q1ABC").await, &[&confirm, "B"]).await;
    let right = code(&store, s, false).await;
    let wrong = format!("{:06}", (right.parse::<u32>().unwrap() + 1) % 1_000_000);
    let attempt = format!("SYSOP {wrong}");
    // Two sessions of two wrong codes each, then the fifth locks.
    for _ in 0..2 {
        session_as(&cx, radio("Q1ABC"), &[&attempt, &attempt, "B"]).await;
    }
    let (ended, out) = session_as(&cx, radio("Q1ABC"), &[&attempt, "B"]).await;
    assert_eq!(ended, Ended::LoginFailed);
    assert!(out.contains("refused for this account until"), "{out}");
    let (_, out) =
        session_as(&cx, radio("Q1ABC"), &[&format!("SYSOP {right}"), "USERS", "B"]).await;
    assert!(out.contains("refused for this account until") && !out.contains("Q3DEF"), "{out}");
}
