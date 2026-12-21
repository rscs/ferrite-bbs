//! Scripted mailbox sessions against an in-memory store. All calls are fake.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use ferrite_mailbox::{Context, Ended, Identity, Terminal, run};
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Store, StoreHandle, Table, UserRecord};

/// Plays a script of input lines and collects the output.
struct Script {
    input: VecDeque<String>,
    output: String,
}

impl Script {
    fn new(lines: &[&str]) -> Self {
        Self { input: lines.iter().map(|s| s.to_string()).collect(), output: String::new() }
    }
}

impl Terminal for Script {
    async fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.input.pop_front())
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
