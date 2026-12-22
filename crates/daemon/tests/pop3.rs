//! POP3 security and locking: passwords only under TLS (STLS or port 995)
//! except from loopback, and one session per mailbox. Fake calls throughout.

use std::net::SocketAddr;
use std::sync::Arc;

use ferrite_store::{AreaKind, NewMessage, Store, StoreHandle, UserRecord};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

struct Fixture {
    server: Arc<ferrite_pop3::Server>,
    tls: Arc<ferrite_tls::Tls>,
    root: rustls_pki_types::CertificateDer<'static>,
    store: StoreHandle,
    /// The database file, for injecting faults from a second connection.
    db: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

/// The usual fixture: TLS offered, and passwords taken in the clear too
/// (most tests here are about something else).
fn fixture() -> Fixture {
    fixture_with(true)
}

fn fixture_with(plaintext_auth: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    let tls = ferrite_tls::Tls::load(&cert, &key).unwrap();
    let db = dir.path().join("ferrite.db");
    let mut store = Store::open(&db).unwrap();
    store
        .transaction(|tx| {
            let id = tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
            tx.set_password_hash(id, &ferrite_store::auth::hash_password("pop-pass").unwrap())?;
            let area = tx.ensure_area("q3def", None, AreaKind::Private, false)?;
            let m = tx.insert_message(&NewMessage {
                kind: Some('P'),
                raw: b"Subject: hello\r\n\r\nHi.\r\n".to_vec(),
                origin: "test".into(),
                ..Default::default()
            })?;
            tx.add_to_area(m, area, None)?;
            Ok(())
        })
        .unwrap();
    let store = StoreHandle::spawn(store);
    let server = Arc::new(ferrite_pop3::Server {
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        tls: Some(tls.clone()),
        plaintext_auth,
        leases: Default::default(),
    });
    Fixture { server, tls, root: c.cert.der().clone(), store, db, _dir: dir }
}

const REMOTE: &str = "192.0.2.7:51000";
const LOCAL: &str = "127.0.0.1:51000";

/// A plain session from `peer`, over an in-memory stream.
fn plain(f: &Fixture, peer: &str) -> BufReader<tokio::io::DuplexStream> {
    let (client, server_side) = tokio::io::duplex(64 * 1024);
    let (server, peer): (_, SocketAddr) = (f.server.clone(), peer.parse().unwrap());
    tokio::spawn(async move { server.session(server_side, peer).await });
    BufReader::new(client)
}

fn connector(root: rustls_pki_types::CertificateDer<'static>) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(ferrite_tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// Sends a line (if any) and returns the first reply line, or every line of a
/// multi-line reply up to ".".
async fn say<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut BufReader<S>,
    line: &str,
    multi: bool,
) -> Vec<String> {
    if !line.is_empty() {
        io.get_mut().write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
        io.get_mut().flush().await.unwrap();
    }
    let mut out = Vec::new();
    loop {
        let mut l = String::new();
        io.read_line(&mut l).await.unwrap();
        let l = l.trim_end().to_string();
        let done = !multi || l == "." || l.starts_with("-ERR");
        out.push(l);
        if done {
            return out;
        }
    }
}

async fn first<S: AsyncRead + AsyncWrite + Unpin>(io: &mut BufReader<S>, line: &str) -> String {
    say(io, line, false).await.remove(0)
}

#[tokio::test(flavor = "multi_thread")]
async fn passwords_need_tls_when_it_is_offered() {
    let f = fixture_with(false);

    // From elsewhere, in the clear: refused before the password is sent.
    let mut io = plain(&f, REMOTE);
    assert!(first(&mut io, "").await.starts_with("+OK"));
    let capa = say(&mut io, "CAPA", true).await;
    assert!(capa.contains(&"STLS".to_string()), "{capa:?}");
    assert!(first(&mut io, "USER q3def").await.starts_with("-ERR [AUTH]"));
    assert!(first(&mut io, "PASS pop-pass").await.starts_with("-ERR [AUTH]"));

    // STLS, then the same login works.
    assert!(first(&mut io, "STLS").await.starts_with("+OK"));
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector(f.root.clone()).connect(name, io.into_inner()).await.unwrap();
    let mut io = BufReader::new(tls);
    let capa = say(&mut io, "CAPA", true).await;
    assert!(!capa.contains(&"STLS".to_string()), "no second STLS: {capa:?}");
    assert!(first(&mut io, "USER q3def").await.starts_with("+OK"));
    assert!(first(&mut io, "PASS pop-pass").await.starts_with("+OK 1 messages"));
    assert!(first(&mut io, "QUIT").await.starts_with("+OK"));

    // Implicit TLS (port 995).
    let (client, server_side) = tokio::io::duplex(64 * 1024);
    let (server, tls) = (f.server.clone(), f.tls.clone());
    tokio::spawn(async move {
        let s = tls.accept(server_side).await.unwrap();
        server.session_tls(s, REMOTE.parse().unwrap()).await
    });
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut io = BufReader::new(connector(f.root.clone()).connect(name, client).await.unwrap());
    assert!(first(&mut io, "").await.starts_with("+OK"));
    assert!(first(&mut io, "USER q3def").await.starts_with("+OK"));
    assert!(first(&mut io, "PASS pop-pass").await.starts_with("+OK"));
    first(&mut io, "QUIT").await;

    // Loopback is no exception: the same rule as every other service.
    let mut io = plain(&f, LOCAL);
    first(&mut io, "").await;
    assert!(first(&mut io, "USER q3def").await.starts_with("-ERR [AUTH]"));

    // With plaintext_auth, anyone may log in in the clear.
    let open = fixture_with(true);
    for peer in [REMOTE, LOCAL] {
        let mut io = plain(&open, peer);
        first(&mut io, "").await;
        assert!(first(&mut io, "USER q3def").await.starts_with("+OK"), "{peer}");
        assert!(first(&mut io, "PASS pop-pass").await.starts_with("+OK"), "{peer}");
        first(&mut io, "QUIT").await;
    }

    // With no TLS to offer, passwords are taken as they come.
    let none = Arc::new(ferrite_pop3::Server {
        store: f.store.clone(),
        hostname: "q1abc.example.org".into(),
        tls: None,
        plaintext_auth: false,
        leases: Default::default(),
    });
    let (client, server_side) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move { none.session(server_side, REMOTE.parse().unwrap()).await });
    let mut io = BufReader::new(client);
    first(&mut io, "").await;
    assert!(first(&mut io, "USER q3def").await.starts_with("+OK"));
    assert!(first(&mut io, "PASS pop-pass").await.starts_with("+OK"));
}

#[tokio::test(flavor = "multi_thread")]
async fn one_session_per_mailbox() {
    let f = fixture();
    let login = |peer| {
        let mut io = plain(&f, peer);
        async move {
            first(&mut io, "").await;
            first(&mut io, "USER q3def").await;
            let reply = first(&mut io, "PASS pop-pass").await;
            (io, reply)
        }
    };
    let (mut a, reply) = login(LOCAL).await;
    assert!(reply.starts_with("+OK"), "{reply}");
    let (_b, reply) = login(LOCAL).await;
    assert!(reply.starts_with("-ERR [IN-USE]"), "{reply}");

    // Released at QUIT.
    first(&mut a, "QUIT").await;
    let (mut c, reply) = login(LOCAL).await;
    assert!(reply.starts_with("+OK"), "{reply}");

    // Released when the connection just drops; DELE without QUIT does nothing.
    assert!(first(&mut c, "DELE 1").await.starts_with("+OK"));
    drop(c);
    let mut tries = 0;
    let (mut d, reply) = loop {
        let (io, reply) = login(LOCAL).await;
        if !reply.contains("IN-USE") || tries == 50 {
            break (io, reply);
        }
        tries += 1;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert!(reply.starts_with("+OK 1 messages"), "lease released, message kept: {reply}");
    first(&mut d, "QUIT").await;
    let left = f
        .store
        .call(|s| {
            let a = s.area_id("q3def")?.unwrap();
            s.list_area(a, 0)
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(left.len(), 1);
}

/// F13: retrieving works even if the read mark can't be saved. The message
/// arrives, the session goes on, and the message stays unread rather than
/// being claimed read.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_mark_that_fails_doesnt_break_retrieval() {
    let f = fixture();
    ferrite_store::rusqlite::Connection::open(&f.db)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER no_mark BEFORE INSERT ON read_marks BEGIN SELECT RAISE(FAIL, 'injected'); END;
             CREATE TRIGGER no_mark2 BEFORE UPDATE ON read_marks BEGIN SELECT RAISE(FAIL, 'injected'); END;
             CREATE TRIGGER no_exc BEFORE INSERT ON read_exceptions BEGIN SELECT RAISE(FAIL, 'injected'); END;",
        )
        .unwrap();
    let mut io = plain(&f, LOCAL);
    first(&mut io, "").await;
    first(&mut io, "USER q3def").await;
    assert!(first(&mut io, "PASS pop-pass").await.starts_with("+OK"));
    let retr = say(&mut io, "RETR 1", true).await;
    assert!(retr[0].starts_with("+OK") && retr.iter().any(|l| l == "Hi."), "{retr:?}");
    assert!(first(&mut io, "STAT").await.starts_with("+OK 1"), "the session goes on");
    first(&mut io, "QUIT").await;
    let unread = f
        .store
        .call(|s| {
            let user = s.user_by_login("Q3DEF")?.unwrap().id;
            let a = s.area_id("q3def")?.unwrap();
            Ok::<_, ferrite_store::StoreError>(s.list_area(a, user)?.iter().all(|e| !e.read))
        })
        .await
        .unwrap()
        .unwrap();
    assert!(unread, "not claimed read");
}

/// A tagged IMAP command over `io`: the untagged lines, and the tagged reply.
async fn imap(
    io: &mut BufReader<tokio::io::DuplexStream>,
    tag: &str,
    c: &str,
) -> (Vec<String>, String) {
    io.get_mut().write_all(format!("{tag} {c}\r\n").as_bytes()).await.unwrap();
    let mut untagged = Vec::new();
    loop {
        let mut l = String::new();
        io.read_line(&mut l).await.unwrap();
        assert!(!l.is_empty(), "IMAP closed after {untagged:?}");
        let l = l.trim_end().to_string();
        if let Some(rest) = l.strip_prefix(&format!("{tag} ")) {
            return (untagged, rest.to_string());
        }
        untagged.push(l);
    }
}

/// IMAP and POP3 on one mailbox at once. POP3 works on its login snapshot: a
/// message IMAP expunges meanwhile is "gone" to RETR, and deleting it again is
/// harmless. POP3's deletions reach the IMAP session at QUIT, and so does what
/// it read.
#[tokio::test(flavor = "multi_thread")]
async fn imap_and_pop3_on_one_mailbox() {
    let f = fixture();
    f.store
        .call(|s| {
            s.transaction(|tx| {
                let area = tx.ensure_area("q3def", None, AreaKind::Private, false)?;
                for body in ["Two.", "Three."] {
                    let m = tx.insert_message(&NewMessage {
                        kind: Some('P'),
                        raw: format!("Subject: {body}\r\n\r\n{body}\r\n").into_bytes(),
                        origin: "test".into(),
                        ..Default::default()
                    })?;
                    tx.add_to_area(m, area, None)?;
                }
                Ok(())
            })
        })
        .await
        .unwrap()
        .unwrap();

    let mut pop = plain(&f, LOCAL);
    first(&mut pop, "").await;
    first(&mut pop, "USER q3def").await;
    assert!(first(&mut pop, "PASS pop-pass").await.starts_with("+OK 3 messages"));

    let imap_server = Arc::new(ferrite_imap::Server {
        plaintext_auth: false,
        store: f.store.clone(),
        hostname: "q1abc.example.org".into(),
        tls: None,
        poll: std::time::Duration::from_millis(100),
    });
    let (client, server_side) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move { imap_server.session(server_side, LOCAL.parse().unwrap()).await });
    let mut im = BufReader::new(client);
    let mut greeting = String::new();
    im.read_line(&mut greeting).await.unwrap();
    assert!(greeting.starts_with("* OK"), "{greeting}");
    assert!(imap(&mut im, "a1", "LOGIN q3def pop-pass").await.1.starts_with("OK"));
    let (u, done) = imap(&mut im, "a2", "SELECT INBOX").await;
    assert!(done.starts_with("OK") && u.contains(&"* 3 EXISTS".to_string()), "{u:?}");

    // IMAP removes the first message while POP3 is logged in.
    assert!(imap(&mut im, "a3", "STORE 1 +FLAGS (\\Deleted)").await.1.starts_with("OK"));
    let (u, done) = imap(&mut im, "a4", "EXPUNGE").await;
    assert!(done.starts_with("OK") && u.contains(&"* 1 EXPUNGE".to_string()), "{u:?}");

    // POP3 still numbers it, but can't retrieve it; the others are fine.
    assert_eq!(first(&mut pop, "STAT").await.split(' ').nth(1), Some("3"), "the login snapshot");
    assert_eq!(first(&mut pop, "RETR 1").await, "-ERR message is gone");
    let retr = say(&mut pop, "RETR 2", true).await;
    assert!(retr[0].starts_with("+OK") && retr.contains(&"Two.".to_string()), "{retr:?}");
    // Deleting the one IMAP already removed is harmless.
    assert!(first(&mut pop, "DELE 1").await.starts_with("+OK"));
    assert!(first(&mut pop, "DELE 3").await.starts_with("+OK"));
    assert!(first(&mut pop, "QUIT").await.starts_with("+OK"));

    // The IMAP session sees POP3's deletion, and the message POP3 read.
    let mut seen = Vec::new();
    for _ in 0..20 {
        let (u, done) = imap(&mut im, "n", "NOOP").await;
        assert!(done.starts_with("OK"));
        seen.extend(u);
        if seen.iter().any(|l| l.ends_with(" EXPUNGE")) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(seen.contains(&"* 2 EXPUNGE".to_string()), "{seen:?}");
    let (u, done) = imap(&mut im, "a5", "FETCH 1:* (UID FLAGS)").await;
    assert!(done.starts_with("OK") && u.len() == 1, "{u:?}");
    assert!(u[0].contains("UID 2") && u[0].contains("\\Seen"), "{u:?}");
    assert!(imap(&mut im, "a6", "LOGOUT").await.1.starts_with("OK"));

    // What's left in the BBS: only the message POP3 read, and the next POP3
    // login says so.
    let live = f
        .store
        .call(|s| {
            let user = s.user_by_login("Q3DEF")?.unwrap().id;
            let a = s.area_id("q3def")?.unwrap();
            Ok::<_, ferrite_store::StoreError>(
                s.list_area(a, user)?.iter().map(|e| (e.uid, e.read)).collect::<Vec<_>>(),
            )
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(live, vec![(2, true)]);
    let mut pop = plain(&f, LOCAL);
    first(&mut pop, "").await;
    first(&mut pop, "USER q3def").await;
    assert!(first(&mut pop, "PASS pop-pass").await.starts_with("+OK 1 messages"));
}
