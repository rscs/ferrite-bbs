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

fn fixture() -> Fixture {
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
        plaintext_auth: false,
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
async fn passwords_need_tls_except_from_loopback() {
    let f = fixture();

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

    // Loopback may log in without TLS.
    let mut io = plain(&f, LOCAL);
    first(&mut io, "").await;
    assert!(first(&mut io, "USER q3def").await.starts_with("+OK"));
    assert!(first(&mut io, "PASS pop-pass").await.starts_with("+OK"));
    first(&mut io, "QUIT").await;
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
