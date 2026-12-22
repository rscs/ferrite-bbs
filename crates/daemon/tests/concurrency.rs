//! Races and ownership: a delivery changed while a batch is under way, mail
//! released under an open IMAP session, and an HTTPS server cancelled. In
//! memory and on loopback only. Fake calls throughout.

use std::sync::Arc;
use std::time::Duration;

use ferrite_store::{AreaKind, Hold, NewMessage, Store, StoreHandle, UserRecord};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::net::{TcpListener, TcpStream};

/// Accepts one SMTP delivery; returns its RCPT TO line.
async fn accept_mail(s: TcpStream) -> String {
    let mut c = BufReader::new(s);
    c.write_all(b"220 test\r\n").await.unwrap();
    let mut rcpt = String::new();
    for cmd in ["EHLO", "MAIL FROM", "RCPT TO", "DATA"] {
        let mut line = String::new();
        c.read_line(&mut line).await.unwrap();
        assert!(line.starts_with(cmd), "{line}");
        if cmd == "RCPT TO" {
            rcpt = line.trim().into();
        }
        c.write_all(if cmd == "DATA" { b"354 go\r\n" } else { b"250 OK\r\n" }).await.unwrap();
    }
    loop {
        let mut line = String::new();
        assert!(c.read_line(&mut line).await.unwrap() > 0);
        if line == ".\r\n" {
            break;
        }
    }
    c.write_all(b"250 saved\r\n").await.unwrap();
    rcpt
}

/// Two queued internet messages (to one@ and two@), filed in tech.
fn two_queued() -> (StoreHandle, i64, i64, i64) {
    let mut s = Store::open_in_memory().unwrap();
    let (area, first, second) = s
        .transaction(|tx| {
            let a = tx.ensure_area("tech", None, AreaKind::Public, true)?;
            let mut ids = Vec::new();
            for user in ["one", "two"] {
                let id = tx.insert_message(&NewMessage {
                    origin: "test".into(),
                    kind: Some('P'),
                    raw: b"Subject: test\r\n\r\nhello\r\n".to_vec(),
                    to_addr: Some(format!("{user}@example.org")),
                    ..Default::default()
                })?;
                tx.add_to_area(id, a, None)?;
                tx.queue_forward(id, "SMTP")?;
                ids.push(id);
            }
            Ok((a, ids[0], ids[1]))
        })
        .unwrap();
    (StoreHandle::spawn(s), area, first, second)
}

fn client(store: &StoreHandle, far: std::net::SocketAddr) -> ferrite_smtp::Client {
    ferrite_smtp::Client {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        smarthost: Some(far.to_string()),
        give_up: Duration::from_secs(86_400),
        unrecorded: Default::default(),
        internet_sender: None,
        source: None,
    }
}

/// Runs a batch over the two messages; while the first delivery is held at
/// its greeting, `change` runs. Returns how many were attempted and any
/// second RCPT the far end saw.
async fn batch_with_change<F>(change: F) -> (StoreHandle, i64, usize, Option<String>)
where
    F: FnOnce(&mut Store, i64, i64) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (store, area, _, second) = two_queued();
    let c = client(&store, listener.local_addr().unwrap());
    let mut batch = tokio::spawn(async move { c.run_once().await });
    let (first, _) = listener.accept().await.unwrap();
    store.call(move |s| change(s, area, second)).await.unwrap();
    assert_eq!(accept_mail(first).await, "RCPT TO:<one@example.org>");
    let mut extra = None;
    let attempts = tokio::select! {
        r = &mut batch => r.unwrap(),
        conn = listener.accept() => {
            extra = Some(accept_mail(conn.unwrap().0).await);
            batch.await.unwrap()
        }
    };
    (store, second, attempts, extra)
}

/// F98: a delivery held after the batch read the queue isn't sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_held_mid_batch_isnt_sent() {
    let (store, second, attempts, extra) = tokio::time::timeout(
        Duration::from_secs(10),
        batch_with_change(|s, area, _| {
            assert!(s.transaction(|tx| tx.set_hold(area, 2, Some(&Hold::Manual))).unwrap());
        }),
    )
    .await
    .unwrap();
    assert_eq!((attempts, extra), (1, None));
    let rows = store.call(move |s| s.deliveries(second)).await.unwrap().unwrap();
    assert_eq!(rows[0].state, "held");
}

/// F98: a delivery another writer completed after the batch read the queue
/// isn't sent again.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_completed_mid_batch_isnt_sent() {
    let (store, second, attempts, extra) = tokio::time::timeout(
        Duration::from_secs(10),
        batch_with_change(|s, _, second| {
            let key = ferrite_store::QueueKey::new(second, "SMTP", None);
            s.transaction(|tx| tx.set_delivery_state(&key, "sent", None)).unwrap();
        }),
    )
    .await
    .unwrap();
    assert_eq!((attempts, extra), (1, None));
    let rows = store.call(move |s| s.deliveries(second)).await.unwrap().unwrap();
    assert_eq!(rows[0].state, "sent");
}

/// F98: a hold placed once an attempt is in flight doesn't stop it; the
/// attempt's outcome stands, and a later release doesn't send it again.
/// And an outcome doesn't overwrite a sysop's requeue made meanwhile.
#[test]
fn claims_and_outcomes() {
    let mut s = Store::open_in_memory().unwrap();
    let (area, id) = s
        .transaction(|tx| {
            let a = tx.ensure_area("tech", None, AreaKind::Public, true)?;
            let id = tx.insert_message(&NewMessage {
                kind: Some('P'),
                raw: b"Subject: x\r\n\r\ny\r\n".to_vec(),
                origin: "test".into(),
                ..Default::default()
            })?;
            tx.add_to_area(id, a, None)?;
            tx.queue_forward(id, "SMTP")?;
            Ok((a, id))
        })
        .unwrap();
    let key = ferrite_store::QueueKey::new(id, "SMTP", None);
    assert!(s.claim_delivery(&key, i64::MAX).unwrap().is_some());
    assert!(s.claim_delivery(&key, i64::MAX).unwrap().is_none(), "claimed once");
    s.transaction(|tx| tx.set_hold(area, 1, Some(&Hold::Manual))).unwrap();
    assert!(s.transaction(|tx| tx.finish_delivery(&key, "sent", None)).unwrap());
    s.transaction(|tx| tx.release_all(area, None)).unwrap();
    assert_eq!(s.deliveries(id).unwrap()[0].state, "sent", "not queued again by the release");

    // A requeue while in flight: the late outcome doesn't overwrite it.
    s.transaction(|tx| tx.set_delivery_state(&key, "deferred", None)).unwrap();
    assert!(s.claim_delivery(&key, i64::MAX).unwrap().is_some());
    s.transaction(|tx| tx.requeue_deliveries(id, "SMTP", ferrite_store::Requeue::All).map(|_| ()))
        .unwrap();
    assert!(!s.transaction(|tx| tx.finish_delivery(&key, "rejected", None)).unwrap());
    assert_eq!(s.deliveries(id).unwrap()[0].state, "pending");
}

type Session = BufReader<DuplexStream>;

async fn imap(store: StoreHandle, login: &str) -> Session {
    let server = Arc::new(ferrite_imap::Server {
        plaintext_auth: false,
        store,
        hostname: "q1abc.example.org".into(),
        tls: None,
        poll: Duration::from_secs(10),
    });
    let (a, b) = tokio::io::duplex(65536);
    tokio::spawn(server.session(a, "127.0.0.1:4000".parse().unwrap()));
    let mut c = BufReader::new(b);
    command(&mut c, &format!("LOGIN {login} imap-pass")).await;
    c
}

async fn command(c: &mut Session, cmd: &str) -> String {
    tokio::time::timeout(Duration::from_secs(30), async {
        c.write_all(format!("t {cmd}\r\n").as_bytes()).await.unwrap();
        let mut all = String::new();
        loop {
            let mut line = String::new();
            assert!(c.read_line(&mut line).await.unwrap() > 0);
            if line.starts_with("t ") {
                assert!(line.starts_with("t OK"), "{cmd} {line}");
                return all;
            }
            all.push_str(&line);
        }
    })
    .await
    .unwrap()
}

/// F99: mail released below the highest UID reaches open sessions as new
/// mail, with UIDs in order; a sysop's session, which saw it held, sees the
/// old UID go and the new one come, still read if they'd read it.
#[tokio::test]
async fn released_mail_reaches_open_sessions() {
    let mut s = Store::open_in_memory().unwrap();
    let hash = ferrite_store::auth::hash_password("imap-pass").unwrap();
    let area = s
        .transaction(|tx| {
            let mut op = 0;
            for (login, roles) in [("Q3DEF", "user"), ("Q1ABC", "user,sysop")] {
                let u =
                    tx.upsert_user(&UserRecord { login: login.into(), ..Default::default() })?;
                tx.set_password_hash(u, &hash)?;
                tx.set_roles(u, roles)?;
                op = u;
            }
            let a = tx.ensure_area("tech", None, AreaKind::Public, true)?;
            for i in 1..=3 {
                let id = tx.insert_message(&NewMessage {
                    raw: format!("Subject: note {i}\r\n\r\nbody\r\n").into_bytes(),
                    subject: Some(format!("note {i}")),
                    origin: "test".into(),
                    ..Default::default()
                })?;
                tx.add_to_area(id, a, None)?;
            }
            tx.set_hold(a, 2, Some(&Hold::Manual))?;
            tx.mark_read(op, a, 2)?;
            Ok(a)
        })
        .unwrap();
    let store = StoreHandle::spawn(s);
    let mut user = imap(store.clone(), "q3def").await;
    let mut op = imap(store.clone(), "q1abc").await;
    assert!(command(&mut user, "SELECT tech").await.contains("* 2 EXISTS"));
    assert!(command(&mut op, "SELECT tech").await.contains("* 3 EXISTS"));
    store.call(move |s| s.transaction(|tx| tx.set_hold(area, 2, None))).await.unwrap().unwrap();

    let sync = command(&mut user, "NOOP").await;
    assert!(sync.contains("* 3 EXISTS"), "{sync}");
    assert_eq!(command(&mut user, "UID SEARCH ALL").await.trim(), "* SEARCH 1 3 4");
    let sync = command(&mut op, "NOOP").await;
    assert!(sync.contains("* 2 EXPUNGE") && sync.contains("* 3 EXISTS"), "{sync}");
    let flags = command(&mut op, "UID FETCH 4 (FLAGS)").await;
    assert!(flags.contains("\\Seen"), "the sysop had read it: {flags}");
    let flags = command(&mut user, "UID FETCH 4 (FLAGS)").await;
    assert!(!flags.contains("\\Seen"), "new to the user: {flags}");
}

fn web() -> ferrite_web::Web {
    let cx = Arc::new(ferrite_mailbox::Context::new(
        StoreHandle::spawn(Store::open_in_memory().unwrap()),
        Arc::new(ferrite_routing::Routes::default()),
        ferrite_routing::Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] },
        None,
        Default::default(),
    ));
    ferrite_web::Web::new(cx, vec![], || serde_json::json!({}))
}

fn tls(dir: &std::path::Path) -> Arc<ferrite_tls::Tls> {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key) = (dir.join("test.pem"), dir.join("test.key"));
    std::fs::write(&cert, pair.cert.pem()).unwrap();
    std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
    ferrite_tls::Tls::load(&cert, &key).unwrap()
}

/// F100: dropping the HTTPS server frees its port at once: before any
/// connection, and with a handshake in progress (which stops too).
#[tokio::test]
async fn cancelling_https_frees_the_port() {
    let dir = tempfile::tempdir().unwrap();
    for mid_handshake in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut serving = Box::pin(web().serve_tls(listener, tls(dir.path())));
        let _client = if mid_handshake {
            // Connects, and never says hello: the handshake waits.
            let c = TcpStream::connect(addr).await.unwrap();
            for _ in 0..5 {
                tokio::select! {
                    biased;
                    r = &mut serving => panic!("ended {r:?}"),
                    () = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
            Some(c)
        } else {
            tokio::select! {
                biased;
                r = &mut serving => panic!("ended {r:?}"),
                () = tokio::task::yield_now() => {}
            }
            None
        };
        drop(serving);
        tokio::task::yield_now().await;
        TcpListener::bind(addr)
            .await
            .unwrap_or_else(|e| panic!("port still held (mid handshake: {mid_handshake}): {e}"));
    }
}

/// F113: asked to stop, the web server (plain and TLS) returns cleanly and
/// its address is free again.
#[tokio::test(flavor = "multi_thread")]
async fn the_web_server_stops_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    for use_tls in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let until = async move {
            let _ = rx.await;
        };
        let serving = if use_tls {
            tokio::spawn(web().serve_tls_until(listener, tls(dir.path()), until))
        } else {
            tokio::spawn(web().serve_until(listener, until))
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(()).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), serving).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "tls {use_tls}: {ended:?}");
        TcpListener::bind(addr).await.unwrap_or_else(|e| panic!("tls {use_tls}: still held: {e}"));
    }
}
