//! IMAP over real TCP: login, folders, fetch, read state shared with the BBS,
//! kills by EXPUNGE, search, IDLE, and STARTTLS. Fake calls throughout.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferrite_store::{AreaKind, Hold, NewMessage, Store, StoreHandle, UserRecord};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const PERSONAL: &[u8] = b"Date: Sat, 19 Dec 2026 12:00:00 +0000\r\nFrom: Q4GHI@Q2XYZ.#NJ.USA.NOAM\r\nTo: Q3DEF@Q1ABC\r\nSubject: Sked tonight\r\nMessage-Id: <1_Q2XYZ@q2xyz.bbs>\r\n\r\n80 m at 0100Z?\r\n";

fn message(from: &str, to: &str, subject: &str, kind: char) -> NewMessage {
    let raw = format!(
        "Date: Sat, 19 Dec 2026 12:00:00 +0000\r\nFrom: {from}\r\nTo: {to}\r\nSubject: {subject}\r\n\r\n{subject} body\r\n"
    );
    NewMessage {
        kind: Some(kind),
        to_addr: Some(to.into()),
        from_addr: Some(from.into()),
        subject: Some(subject.into()),
        received_at: Some(1_797_681_600),
        raw: raw.into_bytes(),
        origin: "test".into(),
        ..Default::default()
    }
}

/// Q3DEF with one personal message; tech with one bulletin from Q4GHI, one
/// from Q3DEF, and one held.
fn store() -> StoreHandle {
    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            let id = tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
            tx.set_password_hash(id, &ferrite_store::auth::hash_password("imap-pass").unwrap())?;
            let inbox = tx.ensure_area("q3def", None, AreaKind::Private, false)?;
            let m = tx.insert_message(&NewMessage {
                raw: PERSONAL.to_vec(),
                from_addr: Some("Q4GHI@Q2XYZ.#NJ.USA.NOAM".into()),
                subject: Some("Sked tonight".into()),
                kind: Some('P'),
                received_at: Some(1_797_681_600),
                origin: "test".into(),
                ..Default::default()
            })?;
            tx.add_to_area(m, inbox, None)?;
            let tech = tx.ensure_area("tech", Some("Technical"), AreaKind::Public, true)?;
            for (from, subject, hold) in [
                ("Q4GHI@Q2XYZ", "Antenna tuning", None),
                ("Q3DEF@Q1ABC", "Feedline loss", None),
                ("Q5JKL@Q2XYZ", "Held one", Some(Hold::Manual)),
            ] {
                let m = tx.insert_message(&message(from, "TECH@WW", subject, 'B'))?;
                tx.add_to_area(m, tech, hold.as_ref())?;
            }
            Ok(())
        })
        .unwrap();
    StoreHandle::spawn(store)
}

async fn server(store: StoreHandle, tls: Option<Arc<ferrite_tls::Tls>>) -> SocketAddr {
    let server = Arc::new(ferrite_imap::Server {
        store,
        hostname: "q1abc.example.org".into(),
        tls,
        poll: Duration::from_millis(100),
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

struct Client<S> {
    io: BufReader<S>,
    n: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// One response line, with any literal it announces read in full.
    async fn line(&mut self) -> String {
        let mut out = String::new();
        loop {
            let mut l = String::new();
            self.io.read_line(&mut l).await.unwrap();
            assert!(!l.is_empty(), "connection closed; so far: {out}");
            let bare = l.trim_end_matches(['\r', '\n']).to_string();
            out.push_str(&bare);
            let Some(n) = bare
                .strip_suffix('}')
                .and_then(|b| b.rsplit_once('{'))
                .and_then(|(_, n)| n.parse::<usize>().ok())
            else {
                return out;
            };
            let mut data = vec![0; n];
            self.io.read_exact(&mut data).await.unwrap();
            out.push_str("\r\n");
            out.push_str(&String::from_utf8(data).unwrap());
        }
    }

    async fn send(&mut self, s: &str) {
        self.io.get_mut().write_all(s.as_bytes()).await.unwrap();
        self.io.get_mut().flush().await.unwrap();
    }

    /// Sends a tagged command; returns the untagged lines and the tagged one.
    async fn cmd(&mut self, c: &str) -> (Vec<String>, String) {
        self.n += 1;
        let tag = format!("a{}", self.n);
        self.send(&format!("{tag} {c}\r\n")).await;
        let mut untagged = Vec::new();
        loop {
            let l = self.line().await;
            if let Some(rest) = l.strip_prefix(&format!("{tag} ")) {
                return (untagged, rest.to_string());
            }
            untagged.push(l);
        }
    }

    async fn ok(&mut self, c: &str) -> Vec<String> {
        let (u, done) = self.cmd(c).await;
        assert!(done.starts_with("OK"), "{c}: {done} after {u:?}");
        u
    }
}

async fn connect(addr: SocketAddr) -> Client<TcpStream> {
    let mut c = Client { io: BufReader::new(TcpStream::connect(addr).await.unwrap()), n: 0 };
    let greeting = c.line().await;
    assert!(greeting.starts_with("* OK [CAPABILITY IMAP4rev1"), "{greeting}");
    c
}

#[tokio::test(flavor = "multi_thread")]
async fn mailbox_and_areas() {
    let store = store();
    let addr = server(store.clone(), None).await;
    let mut c = connect(addr).await;

    let (_, done) = c.cmd("LOGIN q3def wrong").await;
    assert!(done.starts_with("NO [AUTHENTICATIONFAILED]"), "{done}");
    // The password as a synchronizing literal.
    c.send("a50 LOGIN q3def {9}\r\n").await;
    assert!(c.line().await.starts_with('+'));
    c.send("imap-pass\r\n").await;
    assert!(c.line().await.starts_with("a50 OK"));

    let list = c.ok("LIST \"\" \"*\"").await;
    assert_eq!(
        list,
        vec!["* LIST (\\HasNoChildren) \"/\" INBOX", "* LIST (\\HasNoChildren) \"/\" tech"]
    );
    let status = c.ok("STATUS tech (MESSAGES UNSEEN UIDNEXT)").await;
    assert_eq!(status, vec!["* STATUS tech (MESSAGES 2 UNSEEN 2 UIDNEXT 4)"], "held one hidden");

    // INBOX: fetch without and then with setting \Seen.
    let sel = c.ok("SELECT INBOX").await;
    assert!(sel.contains(&"* 1 EXISTS".to_string()), "{sel:?}");
    assert!(sel.iter().any(|l| l.starts_with("* OK [UIDVALIDITY ")), "{sel:?}");
    let f =
        c.ok("FETCH 1 (FLAGS UID RFC822.SIZE ENVELOPE BODY.PEEK[HEADER.FIELDS (SUBJECT)])").await;
    assert_eq!(f.len(), 1);
    assert!(
        f[0].starts_with(&format!(
            "* 1 FETCH (FLAGS () UID 1 RFC822.SIZE {} ENVELOPE (",
            PERSONAL.len()
        )),
        "{}",
        f[0]
    );
    assert!(
        f[0].contains("\"Sked tonight\" ((NIL NIL \"Q4GHI\" \"Q2XYZ.#NJ.USA.NOAM\"))"),
        "{}",
        f[0]
    );
    assert!(
        f[0].ends_with("BODY[HEADER.FIELDS (SUBJECT)] {25}\r\nSubject: Sked tonight\r\n\r\n)"),
        "{}",
        f[0]
    );
    let f = c.ok("UID FETCH 1 BODYSTRUCTURE").await;
    assert_eq!(
        f,
        vec![
            "* 1 FETCH (UID 1 BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" 16 1 NIL NIL NIL NIL))"
        ]
    );
    let f = c.ok("FETCH 1 BODY[]").await;
    let body = String::from_utf8(PERSONAL.to_vec()).unwrap();
    assert_eq!(
        f,
        vec![format!("* 1 FETCH (BODY[] {{{}}}\r\n{body} FLAGS (\\Seen))", PERSONAL.len())]
    );
    let read = |store: StoreHandle, area: &'static str| async move {
        store
            .call(move |s| {
                let u = s.user_by_login("Q3DEF")?.unwrap().id;
                let a = s.area_id(area)?.unwrap();
                Ok::<_, ferrite_store::StoreError>(
                    s.list_area(a, u)?.into_iter().map(|e| (e.uid, e.read)).collect::<Vec<_>>(),
                )
            })
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(read(store.clone(), "q3def").await, vec![(1, true)], "read in the BBS too");
    assert_eq!(c.ok("STORE 1 -FLAGS (\\Seen)").await, vec!["* 1 FETCH (FLAGS ())"]);
    assert_eq!(read(store.clone(), "q3def").await, vec![(1, false)]);
    assert_eq!(c.ok("SEARCH UNSEEN").await, vec!["* SEARCH 1"]);

    // tech: \Deleted sticks only on our own message; EXPUNGE kills it.
    c.ok("SELECT tech").await;
    assert_eq!(c.ok("UID SEARCH SUBJECT feedline").await, vec!["* SEARCH 2"]);
    let st = c.ok("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    assert_eq!(st, vec!["* 1 FETCH (FLAGS ())"], "refused for Q4GHI's bulletin");
    assert_eq!(c.ok("EXPUNGE").await, vec!["* 2 EXPUNGE"]);
    assert_eq!(
        read(store.clone(), "tech").await,
        vec![(1, false), (3, false)],
        "killed in the BBS"
    );
    assert!(c.cmd("COPY 1 INBOX").await.1.starts_with("NO [CANNOT]"));

    // IDLE: mail filed meanwhile shows up.
    c.ok("SELECT INBOX").await;
    c.send("a99 IDLE\r\n").await;
    assert!(c.line().await.starts_with('+'));
    store
        .call(|s| {
            s.transaction(|tx| {
                let m =
                    tx.insert_message(&message("Q5JKL@Q2XYZ", "Q3DEF@Q1ABC", "Late news", 'P'))?;
                tx.add_to_area(m, tx_area(tx, "q3def")?, None).map(|_| ())
            })
        })
        .await
        .unwrap()
        .unwrap();
    let pushed = tokio::time::timeout(Duration::from_secs(5), c.line()).await.expect("pushed");
    assert_eq!(pushed, "* 2 EXISTS");
    c.send("DONE\r\n").await;
    assert!(c.line().await.starts_with("a99 OK"));
    let f = c.ok("FETCH 2 (UID BODY.PEEK[TEXT])").await;
    assert_eq!(f, vec!["* 2 FETCH (UID 2 BODY[TEXT] {16}\r\nLate news body\r\n)"]);

    let (u, done) = c.cmd("LOGOUT").await;
    assert_eq!(u, vec!["* BYE logging out"]);
    assert!(done.starts_with("OK"));
}

fn tx_area(tx: &ferrite_store::Tx<'_>, name: &str) -> ferrite_store::Result<i64> {
    tx.ensure_area(name, None, AreaKind::Private, false)
}

#[tokio::test(flavor = "multi_thread")]
async fn starttls_before_login() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cp, kp) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::write(&cp, cert.cert.pem()).unwrap();
    std::fs::write(&kp, cert.signing_key.serialize_pem()).unwrap();
    let tls = ferrite_tls::Tls::load(&cp, &kp).unwrap();
    let addr = server(store(), Some(tls)).await;

    let mut c = connect(addr).await;
    let caps = c.ok("CAPABILITY").await;
    assert!(caps[0].contains("STARTTLS LOGINDISABLED") && !caps[0].contains("AUTH="), "{caps:?}");
    assert!(c.cmd("LOGIN q3def imap-pass").await.1.starts_with("NO [PRIVACYREQUIRED]"));
    c.ok("STARTTLS").await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(ferrite_tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, c.io.into_inner())
        .await
        .unwrap();
    let mut c = Client { io: BufReader::new(tls), n: 10 };
    let caps = c.ok("CAPABILITY").await;
    assert!(caps[0].contains("AUTH=PLAIN") && !caps[0].contains("STARTTLS"), "{caps:?}");
    // SASL PLAIN with an initial response: "\0q3def\0imap-pass".
    let plain = ferrite_core::base64::encode(b"\0q3def\0imap-pass");
    c.ok(&format!("AUTHENTICATE PLAIN {plain}")).await;
    assert_eq!(c.ok("LIST \"\" %").await.len(), 2);
}
