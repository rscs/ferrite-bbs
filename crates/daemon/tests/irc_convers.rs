//! IRC on the convers hub, convers topics from the network, and APRS-IS
//! login handling. In-memory IRC streams, a local hub, and a loopback APRS-IS
//! stand-in; nothing goes to a real network. Fake calls throughout.

use std::sync::Arc;
use std::time::Duration;

use ferrite_convers::{Account, Hub, Options, proto::Line};
use ferrite_store::{Store, StoreHandle, UserRecord};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

fn hub() -> Arc<Hub> {
    Hub::new(Options { host: "q1abc".into(), linked: false, default_channel: 0, max_channels: 20 })
}

fn server(h: &Arc<Hub>) -> Arc<ferrite_irc::Server> {
    server_with(h, false, false)
}

fn server_with(h: &Arc<Hub>, tls_offered: bool, plaintext_auth: bool) -> Arc<ferrite_irc::Server> {
    let mut s = Store::open_in_memory().unwrap();
    let hash = ferrite_store::auth::hash_password("chat-pass").unwrap();
    s.transaction(|tx| {
        for login in ["PAT", "SAM"] {
            let id = tx.upsert_user(&UserRecord { login: login.into(), ..Default::default() })?;
            tx.set_roles(id, "user")?;
            tx.set_password_hash(id, &hash)?;
        }
        Ok(())
    })
    .unwrap();
    Arc::new(ferrite_irc::Server {
        store: StoreHandle::spawn(s),
        hub: h.clone(),
        hostname: "q1abc.example.org".into(),
        tls_offered,
        plaintext_auth,
    })
}

type Client = BufReader<DuplexStream>;

/// Reads lines until one contains `needle`; returns it.
async fn read(c: &mut Client, needle: &str) -> String {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut s = String::new();
            assert!(c.read_line(&mut s).await.unwrap() > 0, "closed waiting for {needle}");
            if s.contains(needle) {
                return s;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no line with {needle:?}"))
}

/// Reads every line up to and including one containing `end`.
async fn read_until(c: &mut Client, end: &str) -> Vec<String> {
    let mut out = Vec::new();
    loop {
        let mut s = String::new();
        assert!(c.read_line(&mut s).await.unwrap() > 0);
        let done = s.contains(end);
        out.push(s);
        if done {
            return out;
        }
    }
}

/// Logs `nick` in (with `caps` requested first, if any) and joins #8.
async fn join(s: Arc<ferrite_irc::Server>, nick: &str, caps: &str) -> Client {
    let (a, b) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move { s.session(a, "127.0.0.1:4000".parse().unwrap()).await.unwrap() });
    let mut c = BufReader::new(b);
    let req =
        if caps.is_empty() { String::new() } else { format!("CAP REQ :{caps}\r\nCAP END\r\n") };
    c.write_all(
        format!(
            "{req}PASS {nick}:chat-pass\r\nNICK {nick}\r\nUSER {nick} 0 * :Test\r\nJOIN #8\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    read(&mut c, " 366 ").await;
    c
}

/// F64: a NOTICE arrives as a NOTICE, to a channel and to a nick; with
/// echo-message on, the sender's echo says NOTICE too. PRIVMSG stays PRIVMSG.
#[tokio::test]
async fn a_notice_stays_a_notice() {
    let s = server(&hub());
    let mut pat = join(s.clone(), "pat", "echo-message").await;
    let mut sam = join(s, "sam", "").await;
    pat.write_all(b"NOTICE #8 :channel notice\r\n").await.unwrap();
    assert!(read(&mut sam, "channel notice").await.contains(" NOTICE #8 :"));
    assert!(read(&mut pat, "channel notice").await.contains(" NOTICE #8 :"), "echo");
    pat.write_all(b"NOTICE sam :direct notice\r\n").await.unwrap();
    assert!(read(&mut sam, "direct notice").await.contains(" NOTICE sam :"));
    pat.write_all(b"PRIVMSG #8 :plain words\r\n").await.unwrap();
    assert!(read(&mut sam, "plain words").await.contains(" PRIVMSG #8 :"));
}

/// F65: NAMES replies fit in 512 bytes with CRLF, list every member once, and
/// end with 366.
#[tokio::test]
async fn names_replies_fit_the_line() {
    let h = hub();
    let mut members = Vec::new();
    let mut nicks = Vec::new();
    for i in 0..40 {
        let nick = format!("member{}{i:02}", "x".repeat(22));
        let account =
            Account { login: nick.clone(), callsign: false, no_send: false, text: String::new() };
        let pair = h.connect(&account, &nick, true).unwrap();
        pair.0.join(8).unwrap();
        members.push(pair);
        nicks.push(nick);
    }
    let mut c = join(server(&h), "pat", "").await;
    c.write_all(b"NAMES #8\r\n").await.unwrap();
    let lines = read_until(&mut c, " 366 ").await;
    let names: Vec<&String> = lines.iter().filter(|l| l.contains(" 353 ")).collect();
    assert!(names.len() > 1, "split over several replies");
    assert!(
        names.iter().all(|l| l.len() <= 512),
        "{:?}",
        names.iter().map(|l| l.len()).collect::<Vec<_>>()
    );
    let listed: Vec<String> = names
        .iter()
        .flat_map(|l| {
            l.trim_end()
                .rsplit_once(" :")
                .unwrap()
                .1
                .split(' ')
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .map(|n| n.trim_start_matches('@').to_string())
        .collect();
    for n in nicks.iter().chain(std::iter::once(&"pat".to_string())) {
        assert_eq!(listed.iter().filter(|x| *x == n).count(), 1, "{n} once");
    }
    assert!(lines.last().unwrap().contains(" 366 "));
}

/// F66: the setter sees the topic as stored, cut to the limit, as an
/// observer and a later query do; with multibyte text too.
#[tokio::test]
async fn the_setter_sees_the_stored_topic() {
    for text in ["x".repeat(270), "é".repeat(300)] {
        let h = hub();
        let s = server(&h);
        let mut pat = join(s.clone(), "pat", "").await;
        let mut sam = join(s, "sam", "").await;
        pat.write_all(format!("TOPIC #8 :{text}\r\n").as_bytes()).await.unwrap();
        let topic_of = |l: String| l.trim_end().split_once(" TOPIC #8 :").unwrap().1.to_string();
        let setter = topic_of(read(&mut pat, " TOPIC #8 :").await);
        let stored = h.topic(8).unwrap().text;
        assert!(stored.chars().count() < text.chars().count(), "it was cut");
        assert_eq!(setter, stored, "setter");
        assert_eq!(topic_of(read(&mut sam, " TOPIC #8 :").await), stored, "observer");
        sam.write_all(b"TOPIC #8\r\n").await.unwrap();
        let q = read(&mut sam, " 332 ").await;
        assert_eq!(q.trim_end().rsplit_once(" :").unwrap().1, stored, "a later query");
    }
}

fn topi(h: &Hub, time: i64, host: &str, text: &str) {
    h.received(Line::Topi {
        name: "sam".into(),
        host: host.into(),
        time,
        channel: 8,
        text: text.into(),
    });
}

/// F67: a topic change from the network replaces only an older one. Ties
/// go the same way whatever the arrival order (by host), and a delayed
/// change can't bring back a topic that was cleared after it.
#[test]
fn older_topics_dont_win() {
    let h = hub();
    topi(&h, 200, "node_a", "current");
    topi(&h, 100, "node_a", "older");
    assert_eq!(h.topic(8).unwrap().text, "current");

    for order in [["node_a", "node_b"], ["node_b", "node_a"]] {
        let h = hub();
        for host in order {
            topi(&h, 300, host, &format!("from {host}"));
        }
        assert_eq!(h.topic(8).unwrap().text, "from node_b", "{order:?}");
    }

    let h = hub();
    topi(&h, 300, "node_a", "set");
    topi(&h, 400, "node_a", "");
    topi(&h, 350, "node_a", "delayed");
    assert!(h.topic(8).is_none(), "cleared stays cleared");
}

/// A loopback APRS-IS stand-in: accepts one connection, reads the login,
/// answers `reply` after `delay`, then reports whether a packet arrives
/// within `window`.
async fn aprs_session(
    listener: &tokio::net::TcpListener,
    reply: &str,
    delay: Duration,
    window: Duration,
) -> Option<String> {
    let (sock, _) = listener.accept().await.unwrap();
    let mut c = BufReader::new(sock);
    let mut l = String::new();
    c.read_line(&mut l).await.unwrap();
    assert!(l.starts_with("user Q1ABC "), "{l}");
    tokio::time::sleep(delay).await;
    c.get_mut()
        .write_all(format!("# logresp Q1ABC {reply}, server TEST\r\n").as_bytes())
        .await
        .unwrap();
    l.clear();
    match tokio::time::timeout(window, c.read_line(&mut l)).await {
        Ok(Ok(n)) if n > 0 => Some(l),
        _ => None,
    }
}

fn aprs(listener: &tokio::net::TcpListener) -> ferrite_aprs::Config {
    ferrite_aprs::Config {
        server: Some(listener.local_addr().unwrap().to_string()),
        beacon: ferrite_aprs::Beacon {
            interval_minutes: 10,
            status: Some("test beacon".into()),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// F68: an unverified login is receive-only: no beacon. A verified one
/// beacons, even when the confirmation comes late.
#[tokio::test(flavor = "multi_thread")]
async fn aprs_beacons_only_when_verified() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(ferrite_aprs::run(aprs(&listener), "Q1ABC".into(), 12345, rx));
    let got = aprs_session(&listener, "unverified", Duration::ZERO, Duration::from_secs(7)).await;
    task.abort();
    assert_eq!(got, None, "unverified: nothing sent");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(ferrite_aprs::run(aprs(&listener), "Q1ABC".into(), 12345, rx));
    let got =
        aprs_session(&listener, "verified", Duration::from_secs(2), Duration::from_secs(8)).await;
    task.abort();
    assert!(got.is_some_and(|l| l.contains("test beacon")), "a late confirmation still beacons");
}

/// F68: the login state is per connection. Verified, then (after a
/// reconnect) unverified: the second connection sends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn aprs_login_state_resets_on_reconnect() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(ferrite_aprs::run(aprs(&listener), "Q1ABC".into(), 12345, rx));
    let first = aprs_session(&listener, "verified", Duration::ZERO, Duration::from_secs(8)).await;
    assert!(first.is_some_and(|l| l.contains("test beacon")));
    // The first connection is dropped here; the client reconnects.
    let second =
        aprs_session(&listener, "unverified", Duration::ZERO, Duration::from_secs(7)).await;
    task.abort();
    assert_eq!(second, None, "the new connection isn't verified");
}

/// The one rule for passwords in the clear, on IRC (which has no STARTTLS):
/// with a TLS port offered, a plain-port login is refused with a pointer to
/// it, by PASS and by SASL alike, unless `plaintext_auth`; a TLS session (or
/// a server with no TLS at all) logs in as ever.
#[tokio::test]
async fn irc_logins_follow_the_one_rule() {
    let h = hub();
    let attempt = |s: Arc<ferrite_irc::Server>, secure: bool, sasl: bool| async move {
        let (a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let peer = "192.0.2.9:4000".parse().unwrap();
            let _ = if secure { s.session_tls(a, peer).await } else { s.session(a, peer).await };
        });
        let mut c = BufReader::new(b);
        let hello = if sasl {
            format!(
                "CAP REQ :sasl
AUTHENTICATE PLAIN
AUTHENTICATE {}
",
                ferrite_core::base64::encode(b"pat pat chat-pass")
            )
        } else {
            "PASS pat:chat-pass
"
            .into()
        };
        c.write_all(
            format!(
                "{hello}NICK pat
USER pat 0 * :Test
CAP END
"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        // The welcome, or a refusal.
        let line = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let mut s = String::new();
                if c.read_line(&mut s).await.unwrap() == 0 {
                    return "closed".to_string();
                }
                if s.contains(" 001 ") || s.contains(" 464 ") || s.contains(" 904 ") {
                    return s;
                }
            }
        })
        .await
        .unwrap();
        line.contains(" 001 ")
    };
    for sasl in [false, true] {
        let how = if sasl { "SASL" } else { "PASS" };
        assert!(
            !attempt(server_with(&h, true, false), false, sasl).await,
            "{how}: plain port, TLS offered"
        );
        assert!(attempt(server_with(&h, true, false), true, sasl).await, "{how}: the TLS port");
        assert!(attempt(server_with(&h, true, true), false, sasl).await, "{how}: plaintext_auth");
        assert!(attempt(server_with(&h, false, false), false, sasl).await, "{how}: no TLS at all");
    }
}
