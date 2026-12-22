//! SMTP in, SMTP out, and POP3, over real TCP on localhost. All calls are fake.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferrite_mailbox::Context;
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Store, StoreHandle, Table, UserRecord};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const ROUTES: &str = r#"
[local]
hosts = ["q1abc.example.org"]

[[internet]]
deliver = ["!smtp"]
"#;

fn mailbox(call: &str, host: &str, routes: &str) -> (Arc<Context>, StoreHandle) {
    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            tx.ensure_area("tech", None, AreaKind::Public, true)?;
            let id = tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
            tx.set_password_hash(id, &ferrite_store::auth::hash_password("pop-pass").unwrap())
        })
        .unwrap();
    let handle = StoreHandle::spawn(store);
    let station = Station { callsign: call.parse().unwrap(), hosts: vec![host.into()] };
    let cx = Context::new(
        handle.clone(),
        Arc::new(Routes::parse("t", routes).unwrap()),
        station,
        None,
        Default::default(),
    );
    (Arc::new(cx), handle)
}

async fn smtp_server(cx: Arc<Context>, host: &str, relay: &[&str]) -> SocketAddr {
    let server = Arc::new(ferrite_smtp::Server {
        plaintext_auth: false,
        mailbox: cx,
        hostname: host.into(),
        relay: relay.iter().map(|r| r.parse().unwrap()).collect(),
        max_size: 100_000,
        tls: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, peer) = listener.accept().await.unwrap();
            let server = server.clone();
            tokio::spawn(async move { server.session(s, peer).await });
        }
    });
    addr
}

/// A minimal line client: send a line, read the reply's last line.
struct Line {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Line {
    async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        Self { r: BufReader::new(r), w }
    }
    async fn reply(&mut self) -> String {
        loop {
            let mut l = String::new();
            self.r.read_line(&mut l).await.unwrap();
            // SMTP multi-line replies continue with "NNN-".
            if l.as_bytes().get(3) != Some(&b'-') {
                return l.trim_end().to_string();
            }
        }
    }
    async fn line(&mut self) -> String {
        let mut l = String::new();
        self.r.read_line(&mut l).await.unwrap();
        l.trim_end().to_string()
    }
    async fn send(&mut self, s: &str) {
        self.w.write_all(format!("{s}\r\n").as_bytes()).await.unwrap();
    }
    async fn cmd(&mut self, s: &str) -> String {
        self.send(s).await;
        self.reply().await
    }
}

async fn send_mail(addr: SocketAddr, from: &str, to: &str, body: &str) -> Vec<String> {
    let mut c = Line::connect(addr).await;
    let mut out = vec![c.reply().await];
    out.push(c.cmd("EHLO client.example.org").await);
    out.push(c.cmd(&format!("MAIL FROM:<{from}>")).await);
    out.push(c.cmd(&format!("RCPT TO:<{to}>")).await);
    if out.last().unwrap().starts_with("250") {
        out.push(c.cmd("DATA").await);
        c.send(&format!("From: {from}\r\nTo: {to}\r\nSubject: test\r\n\r\n{body}\r\n.")).await;
        out.push(c.reply().await);
    }
    out.push(c.cmd("QUIT").await);
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn smtp_in_out_and_pop3() {
    let (cx, store) = mailbox("Q1ABC", "q1abc.example.org", ROUTES);
    let addr = smtp_server(cx.clone(), "q1abc.example.org", &["127.0.0.0/8"]).await;

    // Local delivery, a bulletin by the % form, and relay to another domain.
    let r = send_mail(addr, "pat@client.example.org", "q3def@q1abc.example.org", "personal").await;
    assert!(r.iter().any(|l| l.starts_with("250 2.0.0 OK queued")), "{r:?}");
    let r =
        send_mail(addr, "pat@client.example.org", "tech%ww@q1abc.example.org", "bulletin").await;
    assert!(r.iter().any(|l| l.starts_with("250 2.0.0 OK queued")), "{r:?}");
    // The body line ".dotted", dot-stuffed on the wire as an SMTP client must.
    let r =
        send_mail(addr, "q3def@q1abc.example.org", "pat@elsewhere.example.org", "out\r\n..dotted")
            .await;
    assert!(r.iter().any(|l| l.starts_with("250 2.0.0 OK queued")), "{r:?}");

    let (tech, mine, smtp_q) = store
        .call(|s| {
            let tech = s.list_area(s.area_id("tech")?.unwrap(), 0)?;
            let mine = s.list_area(s.area_id("q3def")?.unwrap(), 0)?;
            Ok::<_, ferrite_store::StoreError>((tech, mine, s.forward_queue("SMTP", 10)?))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!((tech.len(), mine.len(), smtp_q.len()), (1, 1, 1));
    assert_eq!(tech[0].kind, Some('B'));
    assert!(
        String::from_utf8_lossy(&smtp_q[0].raw).starts_with("Received: from client.example.org")
    );

    // Relaying is refused for clients not on the relay list.
    let (cx2, _) = mailbox("Q1ABC", "q1abc.example.org", ROUTES);
    let strict = smtp_server(cx2, "q1abc.example.org", &[]).await;
    let r = send_mail(strict, "x@client.example.org", "pat@elsewhere.example.org", "no").await;
    assert!(r.iter().any(|l| l.starts_with("550 5.7.1 relaying denied")), "{r:?}");

    // Outbound: deliver the queued message to a second station acting as the
    // smarthost, which treats elsewhere.example.org as itself.
    let (far_cx, far_store) =
        mailbox("Q2XYZ", "elsewhere.example.org", "[local]\nhosts = [\"elsewhere.example.org\"]\n");
    let far = smtp_server(far_cx, "elsewhere.example.org", &[]).await;
    let client = ferrite_smtp::Client {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        smarthost: Some(far.to_string()),
        give_up: Duration::from_secs(3600),
        unrecorded: Default::default(),
        internet_sender: None,
        source: None,
    };
    assert_eq!(client.run_once().await, 1);
    assert_eq!(client.run_once().await, 0, "sent; nothing left");
    let got = far_store
        .call(|s| {
            let a = s.area_id("pat")?.expect("delivered to pat");
            Ok::<_, ferrite_store::StoreError>(s.read_message(a, 1, 0)?.unwrap().1.raw)
        })
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&got);
    assert!(text.contains("\r\n.dotted\r\n"), "dot-stuffing round trip:\n{text}");
    assert_eq!(text.matches("Received:").count(), 2, "both stations added a trace line");

    // POP3: fetch the personal message, delete it, and it's gone from the BBS.
    let pop = Arc::new(ferrite_pop3::Server {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        tls: None,
        plaintext_auth: false,
        leases: Default::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (s, peer) = listener.accept().await.unwrap();
        pop.session(s, peer).await
    });
    let mut p = Line::connect(pop_addr).await;
    assert!(p.line().await.starts_with("+OK"));
    assert!(p.cmd("USER q3def").await.starts_with("+OK"));
    assert!(p.cmd("PASS wrong-pass").await.starts_with("-ERR"));
    assert!(p.cmd("USER q3def").await.starts_with("+OK"));
    assert!(p.cmd("PASS pop-pass").await.starts_with("+OK 1 messages"));
    p.send("RETR 1").await;
    let mut retr = Vec::new();
    loop {
        let l = p.line().await;
        if l == "." {
            break;
        }
        retr.push(l);
    }
    assert!(retr[0].starts_with("+OK"));
    assert!(retr.iter().any(|l| l == "personal"), "{retr:?}");
    assert!(p.cmd("DELE 1").await.starts_with("+OK"));
    assert!(p.cmd("STAT").await.starts_with("+OK 0 0"));
    assert!(p.cmd("QUIT").await.contains("1 deleted"));
    let left = store.call(|s| s.list_area(s.area_id("q3def")?.unwrap(), 0)).await.unwrap().unwrap();
    assert!(left.is_empty(), "killed in the BBS too");
    assert_eq!(store.call(|s| s.count(Table::ForwardQueue)).await.unwrap().unwrap(), 1);
}

/// F01: a message's recipients are stored all or nothing. A 250 covers every
/// one; a failure stores none, so the sender's retry can't duplicate any.
#[tokio::test(flavor = "multi_thread")]
async fn recipients_are_stored_all_or_nothing() {
    let (cx, store) = mailbox("Q1ABC", "q1abc.example.org", ROUTES);
    let addr = smtp_server(cx.clone(), "q1abc.example.org", &["127.0.0.0/8"]).await;
    let messages = || async { store.call(|s| s.count(Table::Messages)).await.unwrap().unwrap() };
    let rcpts = ["q3def@q1abc.example.org", "tech%ww@q1abc.example.org"];
    let session = |reload: bool| {
        let cx = cx.clone();
        async move {
            let mut c = Line::connect(addr).await;
            c.reply().await;
            c.cmd("EHLO client.example.org").await;
            c.cmd("MAIL FROM:<q5jkl@example.org>").await;
            for r in rcpts {
                assert!(c.cmd(&format!("RCPT TO:<{r}>")).await.starts_with("250"), "{r}");
            }
            if reload {
                // The rules change between RCPT and DATA: bulletins to @ww
                // are refused now, so the second recipient can't be filed.
                let routes = format!("{ROUTES}\n[[flood]]\nto = \"*@ww\"\nrefuse = true\n");
                cx.routes.set(Routes::parse("t", &routes).unwrap());
            }
            c.cmd("DATA").await;
            c.send("Subject: both\r\n\r\nFor two.\r\n.").await;
            let reply = c.reply().await;
            c.cmd("QUIT").await;
            reply
        }
    };
    let reply = session(true).await;
    assert!(reply.starts_with("451"), "{reply}");
    assert_eq!(messages().await, 0, "nothing stored after a failure");

    cx.routes.set(Routes::parse("t", ROUTES).unwrap());
    let reply = session(false).await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(messages().await, 2, "both recipients stored");
}

/// Queues an outbound message to `to` directly in the store; returns its id.
async fn queue_out(store: &StoreHandle, to: &str) -> i64 {
    let to = to.to_string();
    store
        .call(move |s| {
            s.transaction(|tx| {
                let id = tx.insert_message(&ferrite_store::NewMessage {
                    kind: Some('P'),
                    to_addr: Some(to.clone()),
                    from_addr: Some("q3def@q1abc.example.org".into()),
                    raw: format!("To: {to}\r\nSubject: out\r\n\r\nbody\r\n").into_bytes(),
                    origin: "test".into(),
                    ..Default::default()
                })?;
                tx.queue_forward(id, ferrite_routing::SMTP_QUEUE)?;
                Ok(id)
            })
        })
        .await
        .unwrap()
        .unwrap()
}

async fn smtp_state(store: &StoreHandle, id: i64) -> String {
    store
        .call(move |s| {
            s.delivery_state(&ferrite_store::QueueKey::new(id, ferrite_routing::SMTP_QUEUE, None))
        })
        .await
        .unwrap()
        .unwrap()
        .unwrap_or_default()
}

/// F04: messages waiting out a backoff don't crowd out one that's due.
/// F08: an outcome the store didn't take isn't sent again; it's recorded on
/// the next pass.
#[tokio::test(flavor = "multi_thread")]
async fn the_outbound_queue_finds_whats_due_and_never_resends() {
    let (cx, store) = mailbox("Q1ABC", "q1abc.example.org", ROUTES);
    let _ = cx;
    let (far_cx, _) =
        mailbox("Q2XYZ", "elsewhere.example.org", "[local]\nhosts = [\"elsewhere.example.org\"]\n");
    let far = smtp_server(far_cx, "elsewhere.example.org", &[]).await;
    let client = ferrite_smtp::Client {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        smarthost: Some(far.to_string()),
        give_up: Duration::from_secs(86_400 * 5),
        unrecorded: Default::default(),
        internet_sender: None,
        source: None,
    };
    let tomorrow = jiff::Timestamp::now().as_second() + 86_400;
    for _ in 0..100 {
        let id = queue_out(&store, "pat@elsewhere.example.org").await;
        store
            .call(move |s| {
                s.transaction(|tx| {
                    tx.set_delivery_state(
                        &ferrite_store::QueueKey::new(id, ferrite_routing::SMTP_QUEUE, None),
                        "deferred",
                        Some(tomorrow),
                    )
                    .map(|_| ())
                })
            })
            .await
            .unwrap()
            .unwrap();
    }
    let ready = queue_out(&store, "pat@elsewhere.example.org").await;
    assert_eq!(client.run_once().await, 1, "the one that's due, past the 100 that aren't");
    assert_eq!(smtp_state(&store, ready).await, "sent");

    // As if the far end accepted it but the store didn't take "sent": the
    // claim (offered) was recorded, the outcome wasn't.
    let delivered = queue_out(&store, "pat@elsewhere.example.org").await;
    store
        .call(move |s| {
            s.transaction(|tx| {
                tx.set_delivery_state(
                    &ferrite_store::QueueKey::new(delivered, ferrite_routing::SMTP_QUEUE, None),
                    "offered",
                    None,
                )
                .map(|_| ())
            })
        })
        .await
        .unwrap()
        .unwrap();
    client
        .unrecorded
        .lock()
        .unwrap()
        .insert(ferrite_store::QueueKey::new(delivered, "SMTP", None), ("sent", None, None));
    assert_eq!(client.run_once().await, 0, "not sent again");
    assert_eq!(smtp_state(&store, delivered).await, "sent", "recorded at last");
    assert!(client.unrecorded.lock().unwrap().is_empty());
}

/// An on-disk store (so a second connection can inject faults) with Q3DEF.
fn disk_store(dir: &tempfile::TempDir) -> (StoreHandle, std::path::PathBuf) {
    let path = dir.path().join("ferrite.db");
    let mut store = Store::open(&path).unwrap();
    store
        .transaction(|tx| {
            tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() }).map(|_| ())
        })
        .unwrap();
    (StoreHandle::spawn(store), path)
}

/// Runs SQL on the database from a second connection, e.g. a trigger that
/// makes some update fail.
fn inject(path: &std::path::Path, sql: &str) {
    ferrite_store::rusqlite::Connection::open(path).unwrap().execute_batch(sql).unwrap();
}

/// F08a: delivered, but the "sent" can't be recorded. After a restart (a new
/// client, nothing in memory) it isn't sent again: it's reported as
/// uncertain until a sysop requeues it.
#[tokio::test(flavor = "multi_thread")]
async fn an_unrecorded_delivery_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = disk_store(&dir);
    let (far_cx, far_store) =
        mailbox("Q2XYZ", "elsewhere.example.org", "[local]\nhosts = [\"elsewhere.example.org\"]\n");
    let far = smtp_server(far_cx, "elsewhere.example.org", &[]).await;
    let client = || ferrite_smtp::Client {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        smarthost: Some(far.to_string()),
        give_up: Duration::from_secs(86_400),
        unrecorded: Default::default(),
        internet_sender: None,
        source: None,
    };
    let delivered =
        || async { far_store.call(|s| s.count(Table::Messages)).await.unwrap().unwrap() };
    let id = queue_out(&store, "pat@elsewhere.example.org").await;
    inject(
        &path,
        "CREATE TRIGGER no_sent BEFORE UPDATE OF state ON forward_queue
         WHEN NEW.state = 'sent' BEGIN SELECT RAISE(FAIL, 'injected'); END;",
    );
    assert_eq!(client().run_once().await, 1);
    assert_eq!(delivered().await, 1);
    assert_eq!(smtp_state(&store, id).await, "offered", "in flight, durably");

    // Restart: a fresh client.
    let after = client();
    assert_eq!(after.uncertain().await.unwrap(), [(id, "pat@elsewhere.example.org".to_string())]);
    assert_eq!(after.run_once().await, 0, "not sent again");
    assert_eq!(delivered().await, 1);

    // The sysop requeues it (the database works again): it goes.
    inject(&path, "DROP TRIGGER no_sent;");
    store
        .call(move |s| {
            s.transaction(|tx| tx.requeue_deliveries(id, "SMTP", ferrite_store::Requeue::All))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.run_once().await, 1);
    assert_eq!(smtp_state(&store, id).await, "sent");
}

/// F08b: a deferral that couldn't be recorded at first keeps its retry time
/// when it's recorded later.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_deferral_keeps_its_retry_time() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = disk_store(&dir);
    // Nobody listens here: every attempt is a temporary failure.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let client = ferrite_smtp::Client {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        smarthost: Some(closed.to_string()),
        give_up: Duration::from_secs(86_400),
        unrecorded: Default::default(),
        internet_sender: None,
        source: None,
    };
    let id = queue_out(&store, "pat@elsewhere.example.org").await;
    inject(
        &path,
        "CREATE TRIGGER no_defer BEFORE UPDATE OF state ON forward_queue
         WHEN NEW.state = 'deferred' BEGIN SELECT RAISE(FAIL, 'injected'); END;",
    );
    assert_eq!(client.run_once().await, 1);
    let (state, next, _) =
        client.unrecorded.lock().unwrap()[&ferrite_store::QueueKey::new(id, "SMTP", None)].clone();
    assert_eq!(state, "deferred");
    assert!(next.is_some(), "the retry time is kept");
    inject(&path, "DROP TRIGGER no_defer;");
    assert_eq!(client.run_once().await, 0, "recorded, and not due yet");
    assert_eq!(smtp_state(&store, id).await, "deferred");
    let now = jiff::Timestamp::now().as_second();
    let due = store.call(move |s| s.due_queue("SMTP", now, 10)).await.unwrap().unwrap();
    assert!(due.is_empty(), "its retry time came through");
}

/// A loopback SMTP server that records each RCPT TO and refuses `refuse`
/// with 550.
async fn sink(refuse: &'static str) -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut r = BufReader::new(r);
                w.write_all(b"220 sink\r\n").await.unwrap();
                let (mut data, mut line) = (false, String::new());
                loop {
                    line.clear();
                    if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let l = line.trim_end();
                    if data {
                        if l == "." {
                            data = false;
                            w.write_all(b"250 kept\r\n").await.unwrap();
                        }
                        continue;
                    }
                    let up = l.to_ascii_uppercase();
                    let reply: &[u8] = if up.starts_with("RCPT TO:") {
                        let a = l[8..].trim().trim_matches(['<', '>']).to_string();
                        let refused = a == refuse;
                        log.lock().unwrap().push(a);
                        if refused { b"550 no such user\r\n" } else { b"250 ok\r\n" }
                    } else if up == "DATA" {
                        data = true;
                        b"354 go on\r\n"
                    } else if up == "QUIT" {
                        let _ = w.write_all(b"221 bye\r\n").await;
                        return;
                    } else {
                        b"250 ok\r\n"
                    };
                    w.write_all(reply).await.unwrap();
                }
            });
        }
    });
    (addr, seen)
}

const OUT_ROUTES: &str = r#"
[local]
hosts = ["q1abc.example.org"]

[alias]
team = ["a@example.org", "b@example.net", "a@example.org"]

[[internet]]
to = "old@example.org"
rewrite = "new@example.net"

[[internet]]
to = "*@slow.example.org"
deliver = ["!smtp"]
hold = "check"

[[internet]]
deliver = ["!smtp"]
"#;

/// Posts a personal message from Q3DEF through routing, as the BBS does.
async fn post_out(store: &StoreHandle, to: &str) -> ferrite_mailbox::Posted {
    let to = to.to_string();
    store
        .call(move |s| {
            let routes = Routes::parse("t", OUT_ROUTES).unwrap();
            let station = Station {
                callsign: "Q1ABC".parse().unwrap(),
                hosts: vec!["q1abc.example.org".into()],
            };
            ferrite_mailbox::post(
                s,
                &routes,
                &station,
                &ferrite_mailbox::Post {
                    kind: ferrite_core::MessageType::Personal,
                    to: &to,
                    from: "q3def",
                    subject: "out",
                    body: b"body\r\n",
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
}

fn client_to(store: &StoreHandle, smarthost: SocketAddr) -> ferrite_smtp::Client {
    ferrite_smtp::Client {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        smarthost: Some(smarthost.to_string()),
        give_up: Duration::from_secs(86_400),
        unrecorded: Default::default(),
        internet_sender: None,
        source: None,
    }
}

/// F28 end to end: an alias's two internet addresses are two deliveries, each
/// sent to its own RCPT TO with its own outcome. After a restart neither goes
/// again: one was sent, the other refused for good.
#[tokio::test(flavor = "multi_thread")]
async fn an_alias_is_delivered_to_each_address() {
    let (_, store) = mailbox("Q1ABC", "q1abc.example.org", OUT_ROUTES);
    let (sink, seen) = sink("b@example.net").await;
    let posted = post_out(&store, "team").await;
    assert_eq!(client_to(&store, sink).run_once().await, 2);
    let mut rcpts = seen.lock().unwrap().clone();
    rcpts.sort();
    assert_eq!(rcpts, ["a@example.org", "b@example.net"]);
    let id = posted.message_id;
    let states = store.call(move |s| s.deliveries(id)).await.unwrap().unwrap();
    let states: Vec<(&str, &str)> =
        states.iter().map(|d| (d.recipient.as_deref().unwrap_or(""), d.state.as_str())).collect();
    assert_eq!(states, [("a@example.org", "sent"), ("b@example.net", "rejected")]);

    assert_eq!(client_to(&store, sink).run_once().await, 0, "restarted: nothing goes again");
    assert_eq!(seen.lock().unwrap().len(), 2);
}

/// A smarthost that keeps every line it's sent, message included.
async fn recorder() -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (r, mut w) = sock.into_split();
        let mut r = BufReader::new(r);
        w.write_all(b"220 recorder\r\n").await.unwrap();
        let (mut data, mut line) = (false, String::new());
        loop {
            line.clear();
            if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let l = line.trim_end().to_string();
            log.lock().unwrap().push(l.clone());
            let reply: &[u8] = if data {
                if l != "." {
                    continue;
                }
                data = false;
                b"250 kept\r\n"
            } else if l.eq_ignore_ascii_case("DATA") {
                data = true;
                b"354 go on\r\n"
            } else if l.eq_ignore_ascii_case("QUIT") {
                let _ = w.write_all(b"221 bye\r\n").await;
                return;
            } else {
                b"250 ok\r\n"
            };
            w.write_all(reply).await.unwrap();
        }
    });
    (addr, seen)
}

/// With `[station] hostname`, a BBS user's mail goes to the internet from
/// `user@hostname`, envelope and From: header, so a reply comes back to the
/// SMTP listener there. The stored message keeps its BBS address.
#[tokio::test(flavor = "multi_thread")]
async fn internet_mail_goes_out_from_the_station_hostname() {
    let (_, store) = mailbox("Q1ABC", "q1abc.example.org", OUT_ROUTES);
    let (host, seen) = recorder().await;
    let posted = post_out(&store, "pat@example.org").await;
    let mut client = client_to(&store, host);
    client.internet_sender = Some(ferrite_smtp::InternetSender {
        domain: "bbs.example.org".into(),
        station: "Q1ABC".into(),
    });
    assert_eq!(client.run_once().await, 1);
    let seen = seen.lock().unwrap().clone();
    assert!(seen.contains(&"MAIL FROM:<q3def@bbs.example.org>".to_string()), "{seen:?}");
    let from: Vec<&String> = seen.iter().filter(|l| l.starts_with("From:")).collect();
    assert_eq!(from, ["From: q3def@bbs.example.org"], "{seen:?}");
    let id = posted.message_id;
    let stored = store.call(move |s| s.message_raw(id)).await.unwrap().unwrap().unwrap();
    assert!(String::from_utf8_lossy(&stored).contains("From: q3def\r\n"), "stored as posted");
}

/// F27 end to end: a rewritten address is the RCPT TO.
#[tokio::test(flavor = "multi_thread")]
async fn a_rewritten_address_is_the_rcpt() {
    let (_, store) = mailbox("Q1ABC", "q1abc.example.org", OUT_ROUTES);
    let (sink, seen) = sink("").await;
    post_out(&store, "old@example.org").await;
    assert_eq!(client_to(&store, sink).run_once().await, 1);
    assert_eq!(*seen.lock().unwrap(), ["new@example.net"]);
}

/// F30 at the SMTP worker: held mail isn't sent until a sysop releases it.
#[tokio::test(flavor = "multi_thread")]
async fn held_mail_waits_for_release() {
    let (_, store) = mailbox("Q1ABC", "q1abc.example.org", OUT_ROUTES);
    let (sink, seen) = sink("").await;
    let posted = post_out(&store, "pat@slow.example.org").await;
    assert!(posted.forward.is_empty());
    let client = client_to(&store, sink);
    assert_eq!(client.run_once().await, 0);
    assert!(seen.lock().unwrap().is_empty());
    store
        .call(|s| {
            let hold = s.area_id("hold")?.unwrap();
            s.transaction(|tx| tx.set_hold(hold, 1, None))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.run_once().await, 1);
    assert_eq!(*seen.lock().unwrap(), ["pat@slow.example.org"]);
}
