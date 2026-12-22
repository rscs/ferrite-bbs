//! SMTP with TLS: STARTTLS, AUTH, authenticated relay, and implicit TLS, over
//! real TCP with a generated certificate. Fake calls throughout.

use std::net::SocketAddr;
use std::sync::Arc;

use ferrite_mailbox::Context;
use ferrite_routing::{Routes, Station};
use ferrite_store::{Store, StoreHandle, UserRecord};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

struct Fixture {
    addr: SocketAddr,
    tls_addr: SocketAddr,
    root: rustls_pki_types::CertificateDer<'static>,
    store: StoreHandle,
    _dir: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    let tls = ferrite_tls::Tls::load(&cert, &key).unwrap();

    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            let id = tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
            tx.set_password_hash(id, &ferrite_store::auth::hash_password("mail-pass").unwrap())
        })
        .unwrap();
    let handle = StoreHandle::spawn(store);
    let routes = Routes::parse(
        "t",
        "[local]\nhosts = [\"q1abc.example.org\"]\n[[internet]]\ndeliver = [\"!smtp\"]\n",
    )
    .unwrap();
    let cx = Arc::new(Context::new(
        handle.clone(),
        Arc::new(routes),
        Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec!["q1abc.example.org".into()] },
        None,
        Default::default(),
    ));
    let server = Arc::new(ferrite_smtp::Server {
        plaintext_auth: false,
        mailbox: cx,
        hostname: "q1abc.example.org".into(),
        relay: vec![], // nobody may relay without logging in
        max_size: 100_000,
        tls: Some(tls.clone()),
    });

    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = plain.local_addr().unwrap();
    let s = server.clone();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = plain.accept().await.unwrap();
            let s = s.clone();
            tokio::spawn(async move { s.session(sock, peer).await });
        }
    });
    let implicit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = implicit.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = implicit.accept().await.unwrap();
            let (s, tls) = (server.clone(), tls.clone());
            tokio::spawn(async move {
                if let Ok(t) = tls.accept(sock).await {
                    let _ = s.session_tls(t, peer).await;
                }
            });
        }
    });
    Fixture { addr, tls_addr, root: c.cert.der().clone(), store: handle, _dir: dir }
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

/// Sends a command and returns the reply's lines.
async fn cmd<S: AsyncRead + AsyncWrite + Unpin>(io: &mut BufReader<S>, line: &str) -> Vec<String> {
    if !line.is_empty() {
        io.get_mut().write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
        io.get_mut().flush().await.unwrap();
    }
    let mut out = Vec::new();
    loop {
        let mut l = String::new();
        io.read_line(&mut l).await.unwrap();
        let l = l.trim_end().to_string();
        let more = l.as_bytes().get(3) == Some(&b'-');
        out.push(l);
        if !more {
            return out;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn starttls_auth_and_relay() {
    let f = fixture().await;
    let mut io = BufReader::new(TcpStream::connect(f.addr).await.unwrap());
    assert!(cmd(&mut io, "").await[0].starts_with("220"));
    let ehlo = cmd(&mut io, "EHLO client.example.org").await;
    assert!(ehlo.iter().any(|l| l.contains("STARTTLS")), "{ehlo:?}");
    assert!(!ehlo.iter().any(|l| l.contains("AUTH")), "no AUTH before TLS: {ehlo:?}");
    assert!(cmd(&mut io, "AUTH PLAIN AHEzZGVmAG1haWwtcGFzcw==").await[0].starts_with("538"));
    // Without logging in, relaying is refused.
    cmd(&mut io, "MAIL FROM:<q3def@q1abc.example.org>").await;
    assert!(cmd(&mut io, "RCPT TO:<pat@elsewhere.example.org>").await[0].starts_with("550 5.7.1"));

    assert!(cmd(&mut io, "STARTTLS").await[0].starts_with("220"));
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector(f.root.clone()).connect(name, io.into_inner()).await.unwrap();
    let mut io = BufReader::new(tls);
    let ehlo = cmd(&mut io, "EHLO client.example.org").await;
    assert!(ehlo.iter().any(|l| l.contains("AUTH PLAIN LOGIN")), "{ehlo:?}");
    assert!(!ehlo.iter().any(|l| l.contains("STARTTLS")), "no second STARTTLS: {ehlo:?}");

    // Wrong password, then the right one ("\0q3def\0mail-pass").
    let wrong = ferrite_core::base64::encode(b"\0q3def\0nope");
    assert!(cmd(&mut io, &format!("AUTH PLAIN {wrong}")).await[0].starts_with("535"));
    let right = ferrite_core::base64::encode(b"\0q3def\0mail-pass");
    assert!(cmd(&mut io, &format!("AUTH PLAIN {right}")).await[0].starts_with("235"));

    // Authenticated: may send to another domain.
    assert!(cmd(&mut io, "MAIL FROM:<q3def@q1abc.example.org>").await[0].starts_with("250"));
    assert!(cmd(&mut io, "RCPT TO:<pat@elsewhere.example.org>").await[0].starts_with("250"));
    assert!(cmd(&mut io, "DATA").await[0].starts_with("354"));
    let r = cmd(&mut io, "Subject: from my phone\r\n\r\nHello.\r\n.").await;
    assert!(r[0].starts_with("250"), "{r:?}");
    cmd(&mut io, "QUIT").await;

    let queued = f.store.call(|s| s.forward_queue("SMTP", 10)).await.unwrap().unwrap();
    assert_eq!(queued.len(), 1);
    assert!(
        String::from_utf8_lossy(&queued[0].raw).contains("with ESMTPSA"),
        "trace notes TLS and AUTH"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn implicit_tls_and_auth_login() {
    let f = fixture().await;
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector(f.root)
        .connect(name, TcpStream::connect(f.tls_addr).await.unwrap())
        .await
        .unwrap();
    let mut io = BufReader::new(tls);
    assert!(cmd(&mut io, "").await[0].starts_with("220"));
    let ehlo = cmd(&mut io, "EHLO client.example.org").await;
    assert!(
        ehlo.iter().any(|l| l.contains("AUTH")) && !ehlo.iter().any(|l| l.contains("STARTTLS")),
        "{ehlo:?}"
    );
    assert_eq!(
        cmd(&mut io, "AUTH LOGIN").await[0],
        format!("334 {}", ferrite_core::base64::encode(b"Username:"))
    );
    assert!(cmd(&mut io, &ferrite_core::base64::encode(b"q3def")).await[0].starts_with("334"));
    assert!(cmd(&mut io, &ferrite_core::base64::encode(b"mail-pass")).await[0].starts_with("235"));
}

/// The one rule for passwords without TLS: with no [tls], AUTH is offered and
/// taken in the clear; with [tls], only after STARTTLS (538 before), unless
/// `plaintext_auth` is set.
#[tokio::test(flavor = "multi_thread")]
async fn auth_in_the_clear_follows_the_one_rule() {
    let dir = tempfile::tempdir().unwrap();
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    let tls = ferrite_tls::Tls::load(&cert, &key).unwrap();
    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            let id = tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
            tx.set_password_hash(id, &ferrite_store::auth::hash_password("mail-pass").unwrap())
        })
        .unwrap();
    let cx = Arc::new(Context::new(
        StoreHandle::spawn(store),
        Arc::new(Routes::default()),
        Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec!["q1abc.example.org".into()] },
        None,
        Default::default(),
    ));
    let plain_auth = ferrite_core::base64::encode(b"\0q3def\0mail-pass");
    for (tls, plaintext_auth, taken) in
        [(None, false, true), (Some(tls.clone()), false, false), (Some(tls), true, true)]
    {
        let case = format!("tls {}, plaintext_auth {plaintext_auth}", tls.is_some());
        let server = Arc::new(ferrite_smtp::Server {
            plaintext_auth,
            mailbox: cx.clone(),
            hostname: "q1abc.example.org".into(),
            relay: vec![],
            max_size: 100_000,
            tls,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, peer) = listener.accept().await.unwrap();
            let _ = server.session(sock, peer).await;
        });
        let mut io = BufReader::new(TcpStream::connect(addr).await.unwrap());
        cmd(&mut io, "").await;
        let ehlo = cmd(&mut io, "EHLO client.example.org").await;
        assert_eq!(ehlo.iter().any(|l| l.contains("AUTH PLAIN")), taken, "{case}: {ehlo:?}");
        let reply = cmd(&mut io, &format!("AUTH PLAIN {plain_auth}")).await;
        let want = if taken { "235" } else { "538" };
        assert!(reply[0].starts_with(want), "{case}: {reply:?}");
    }
}
