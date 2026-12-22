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
        plaintext_auth: false,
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
        vec![
            "* LIST (\\HasNoChildren) \"/\" INBOX",
            "* LIST (\\HasNoChildren \\Drafts) \"/\" Drafts",
            "* LIST (\\HasNoChildren \\Sent) \"/\" Sent",
            "* LIST (\\HasNoChildren \\Trash) \"/\" Trash",
            "* LIST (\\HasNoChildren) \"/\" tech",
        ]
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
    assert_eq!(c.ok("LIST \"\" %").await.len(), 5);
}

/// Sent, Drafts, Trash, and COPY/MOVE: the user's own folders, and refiling
/// between areas for a sysop.
#[tokio::test(flavor = "multi_thread")]
async fn own_folders_and_refiling() {
    let store = store();
    // Something Q3DEF sent from the BBS, to Q4GHI; and a sysop.
    store
        .call(|s| {
            s.transaction(|tx| {
                let theirs = tx.ensure_area("q4ghi", None, AreaKind::Private, false)?;
                let mut m = message("Q3DEF@Q1ABC", "Q4GHI@Q2XYZ", "Antenna party", 'P');
                m.origin = "mailbox:Q3DEF".into();
                m.raw =
                    [b"Message-ID: <party.1@q1abc.example.org>\r\n".as_slice(), &m.raw].concat();
                let id = tx.insert_message(&m)?;
                tx.add_to_area(id, theirs, None)?;
                let op =
                    tx.upsert_user(&UserRecord { login: "Q1ABC".into(), ..Default::default() })?;
                tx.set_roles(op, "user,sysop")?;
                tx.set_password_hash(op, &ferrite_store::auth::hash_password("op-pass").unwrap())
            })
        })
        .await
        .unwrap()
        .unwrap();
    let addr = server(store.clone(), None).await;
    let mut c = connect(addr).await;
    let caps = c.ok("CAPABILITY").await;
    assert!(caps[0].contains(" MOVE") && caps[0].contains("SPECIAL-USE"), "{caps:?}");
    c.ok("LOGIN q3def imap-pass").await;
    let (_, done) = c.cmd("CREATE Sent").await;
    assert!(done.starts_with("NO [ALREADYEXISTS]"), "{done}");

    // Sent: what was sent here, read. The client's APPEND of its copy (same
    // Message-ID) is recognized; anything else uploaded is kept.
    let sel = c.ok("SELECT Sent").await;
    assert!(sel.contains(&"* 1 EXISTS".to_string()), "{sel:?}");
    let f = c.ok("FETCH 1 (FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])").await;
    assert!(f[0].contains("FLAGS (\\Seen)") && f[0].contains("Subject: Antenna party"), "{f:?}");
    let copy =
        "Message-ID: <party.1@q1abc.example.org>\r\nSubject: Antenna party\r\n\r\nclient copy\r\n";
    c.ok(&format!("APPEND Sent (\\Seen) {{{}+}}\r\n{copy}", copy.len())).await;
    let st = c.ok("STATUS Sent (MESSAGES)").await;
    assert_eq!(st, ["* STATUS Sent (MESSAGES 1)"], "the copy isn't shown twice");
    let old = "Message-ID: <old.7@example.org>\r\nSubject: From my old mailbox\r\n\r\nmigrated\r\n";
    c.ok(&format!("APPEND Sent (\\Seen) {{{}+}}\r\n{old}", old.len())).await;
    let mut again = connect(addr).await;
    again.ok("LOGIN q3def imap-pass").await;
    assert_eq!(again.ok("STATUS Sent (MESSAGES)").await, ["* STATUS Sent (MESSAGES 2)"], "kept");
    again.ok("SELECT Sent").await;
    let f = again.ok("FETCH 2 BODY.PEEK[TEXT]").await;
    assert!(f[0].contains("migrated"), "{f:?}");
    let (_, done) = c.cmd(&format!("APPEND Trash {{{}+}}\r\n{old}", old.len())).await;
    assert!(done.starts_with("NO [CANNOT]"), "Trash takes no uploads: {done}");

    // Drafts: kept, flagged \Draft, deleted for good.
    let draft = "Subject: Not yet\r\n\r\nhalf written\r\n";
    c.ok(&format!("APPEND Drafts (\\Seen \\Draft) {{{}+}}\r\n{draft}", draft.len())).await;
    let sel = c.ok("SELECT Drafts").await;
    assert!(
        sel.iter().any(|l| l.contains("\\Draft")) && sel.contains(&"* 1 EXISTS".into()),
        "{sel:?}"
    );
    let f = c.ok("FETCH 1 (FLAGS BODY[TEXT])").await;
    assert!(f[0].contains("FLAGS (\\Draft \\Seen)") && f[0].contains("half written"), "{f:?}");
    c.ok("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    assert_eq!(c.ok("EXPUNGE").await, ["* 1 EXPUNGE"]);
    assert_eq!(c.ok("STATUS Drafts (MESSAGES)").await, ["* STATUS Drafts (MESSAGES 0)"]);

    // Deleting from Sent hides it there; Q4GHI still has it.
    c.ok("SELECT Sent").await;
    c.ok("STORE 1:2 +FLAGS.SILENT (\\Deleted)").await;
    assert_eq!(c.ok("EXPUNGE").await, ["* 2 EXPUNGE", "* 1 EXPUNGE"]);
    assert_eq!(c.ok("STATUS Sent (MESSAGES)").await, ["* STATUS Sent (MESSAGES 0)"]);
    let q4ghi = store
        .call(|s| {
            let a = s.area_id("q4ghi")?.unwrap();
            s.list_area(a, 0)
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(q4ghi.len(), 1);

    // Move to Trash kills in the BBS; Trash stays empty.
    c.ok("SELECT INBOX").await;
    assert_eq!(c.ok("MOVE 1 Trash").await, ["* 1 EXPUNGE"]);
    let inbox = store
        .call(|s| {
            let a = s.area_id("q3def")?.unwrap();
            s.list_area(a, 0)
        })
        .await
        .unwrap()
        .unwrap();
    assert!(inbox.is_empty(), "killed");
    assert!(c.ok("SELECT Trash").await.contains(&"* 0 EXISTS".into()));

    // In an area: only what the user may kill goes to Trash. COPY to Trash
    // is refused and leaves the source alone. No refiling for users.
    c.ok("SELECT tech").await;
    let (_, done) = c.cmd("MOVE 1 Trash").await;
    assert!(done.starts_with("NO [CANNOT]"), "someone else's: {done}");
    let (_, done) = c.cmd("COPY 2 Trash").await;
    assert!(done.starts_with("NO [CANNOT] use MOVE"), "{done}");
    c.ok("CLOSE").await;
    c.ok("SELECT tech").await;
    let f = c.ok("FETCH 2 FLAGS").await;
    assert!(!f[0].contains("\\Deleted"), "the original is untouched: {f:?}");
    let (_, done) = c.cmd("COPY 1 INBOX").await;
    assert!(done.starts_with("NO [CANNOT] only sysops"), "{done}");
    let (_, done) = c.cmd("COPY 1 Sent").await;
    assert!(done.starts_with("NO [CANNOT]"), "{done}");
    let (_, done) = c.cmd("COPY 1 nowhere").await;
    assert!(done.starts_with("NO [TRYCREATE]"), "{done}");
    let (_, done) = c.cmd("APPEND INBOX {3+}\r\nx\r\n").await;
    assert!(done.starts_with("NO [CANNOT] send mail by SMTP"), "{done}");
    // Copying into Drafts works from anywhere.
    c.ok("COPY 1 Drafts").await;
    assert_eq!(c.ok("STATUS Drafts (MESSAGES)").await, ["* STATUS Drafts (MESSAGES 1)"]);

    // A sysop refiles between areas, as MM does.
    let mut op = connect(addr).await;
    op.ok("LOGIN q1abc op-pass").await;
    op.ok("SELECT tech").await;
    let before = op.ok("STATUS tech (MESSAGES)").await;
    assert_eq!(before, ["* STATUS tech (MESSAGES 3)"], "a sysop sees the held one");
    assert_eq!(op.ok("UID MOVE 1 Users/q3def").await, ["* 1 EXPUNGE"]);
    let inbox = store
        .call(|s| {
            let a = s.area_id("q3def")?.unwrap();
            s.list_area(a, 0)
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        inbox.iter().map(|e| e.subject.clone().unwrap()).collect::<Vec<_>>(),
        ["Antenna tuning"]
    );
    assert_eq!(op.ok("STATUS tech (MESSAGES)").await, ["* STATUS tech (MESSAGES 2)"]);

    // A move into an area where the message was once killed: it must end up
    // live there, not hidden in both.
    let (uid, subject) = store
        .call(|s| {
            let tech = s.area_id("tech")?.unwrap();
            let first = s.list_area(tech, 0)?.remove(0);
            s.transaction(|tx| {
                let archive = tx.ensure_area("archive", None, AreaKind::Public, false)?;
                if let ferrite_store::Refiled::Copied(u) =
                    tx.copy_or_move(tech, first.uid, archive, true)?
                {
                    tx.kill(archive, u)?;
                }
                Ok((first.uid, first.subject.clone().unwrap()))
            })
        })
        .await
        .unwrap()
        .unwrap();
    op.ok("SELECT tech").await;
    let moved = op.ok(&format!("UID MOVE {uid} archive")).await;
    assert_eq!(moved.len(), 1, "{moved:?}");
    let (archive, tech) = store
        .call(|s| {
            let a = s.list_area(s.area_id("archive")?.unwrap(), 0)?;
            let t = s.list_area(s.area_id("tech")?.unwrap(), 0)?;
            Ok::<_, ferrite_store::StoreError>((a, t))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(archive.iter().filter_map(|e| e.subject.clone()).collect::<Vec<_>>(), [subject]);
    assert!(tech.iter().all(|e| e.uid != uid), "gone from tech");

    // F121, F122: a move onto a copy held differently is refused whole, and
    // nothing changes; COPY still works.
    let (uid, before) = store
        .call(|s| {
            let archive = s.area_id("archive")?.unwrap();
            let first = s
                .list_area(archive, 0)?
                .into_iter()
                .find(|e| e.held.is_none())
                .expect("one visible");
            s.transaction(|tx| {
                let review = tx.ensure_area("review", None, AreaKind::Public, false)?;
                if let ferrite_store::Refiled::Copied(u) =
                    tx.copy_or_move(archive, first.uid, review, true)?
                {
                    tx.set_hold(review, u, Some(&ferrite_store::Hold::Manual))?;
                }
                Ok(())
            })?;
            Ok::<_, ferrite_store::StoreError>((first.uid, s.list_area(archive, 0)?.len()))
        })
        .await
        .unwrap()
        .unwrap();
    op.ok("SELECT archive").await;
    let (untagged, done) = op.cmd(&format!("UID MOVE {uid} review")).await;
    assert!(done.contains("NO [CANNOT]") && done.contains("different hold"), "{done}");
    assert!(untagged.iter().all(|l| !l.contains("EXPUNGE")), "{untagged:?}");
    let still = store
        .call(|s| s.list_area(s.area_id("archive")?.unwrap(), 0).map(|l| l.len()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still, before, "archive unchanged");
    op.ok(&format!("UID COPY {uid} review")).await;
}

/// Uploads `raw` to Sent.
async fn append_sent(c: &mut Client<TcpStream>, raw: &str) {
    c.ok(&format!("APPEND Sent {{{}+}}\r\n{raw}", raw.len())).await;
}

async fn sent_count(addr: SocketAddr) -> Vec<String> {
    let mut again = connect(addr).await;
    again.ok("LOGIN q3def imap-pass").await;
    again.ok("STATUS Sent (MESSAGES)").await
}

/// F40: a reply that names its parent (References, or a quoted header in the
/// body) doesn't make the parent look like a copy of something already
/// there. A client moving mail newest first keeps both.
#[tokio::test(flavor = "multi_thread")]
async fn a_reply_doesnt_hide_its_parent() {
    let addr = server(store(), None).await;
    let mut c = connect(addr).await;
    c.ok("LOGIN q3def imap-pass").await;
    let reply = "Message-ID: <reply@example.org>\r\nReferences: <parent@example.org>\r\nSubject: reply\r\n\r\nnewer\r\n";
    let quoting = "Message-ID: <quote@example.org>\r\nSubject: fwd\r\n\r\n> Message-ID: <parent@example.org>\r\n> older\r\n";
    let parent = "Message-ID: <parent@example.org>\r\nSubject: parent\r\n\r\nolder\r\n";
    for raw in [reply, quoting, parent] {
        append_sent(&mut c, raw).await;
    }
    assert_eq!(sent_count(addr).await, ["* STATUS Sent (MESSAGES 3)"]);
    // A real copy, with its Message-ID folded onto a second line, is still
    // recognized and not stored twice.
    append_sent(&mut c, "Message-ID:\r\n <parent@example.org>\r\nSubject: parent\r\n\r\nolder\r\n")
        .await;
    assert_eq!(sent_count(addr).await, ["* STATUS Sent (MESSAGES 3)"]);
}

/// F41: uploading a message again after expunging it from Sent restores it,
/// under a new UID; the expunged one stays gone.
#[tokio::test(flavor = "multi_thread")]
async fn an_expunged_upload_can_be_restored() {
    let addr = server(store(), None).await;
    let mut c = connect(addr).await;
    c.ok("LOGIN q3def imap-pass").await;
    let msg = "Message-ID: <restored@example.org>\r\nSubject: restore\r\n\r\nsaved\r\n";
    append_sent(&mut c, msg).await;
    let first = c.ok("SELECT Sent").await;
    let old_uid = c.ok("UID FETCH 1 (UID)").await;
    c.ok("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    c.ok("EXPUNGE").await;
    assert_eq!(c.ok("STATUS Sent (MESSAGES)").await, ["* STATUS Sent (MESSAGES 0)"], "{first:?}");
    append_sent(&mut c, msg).await;
    assert_eq!(sent_count(addr).await, ["* STATUS Sent (MESSAGES 1)"]);
    c.ok("SELECT Sent").await;
    let new_uid = c.ok("UID FETCH 1:* (UID)").await;
    assert_ne!(old_uid, new_uid, "a new UID: {old_uid:?} {new_uid:?}");
}

/// F94: one refresh reporting several removals (highest first, so each
/// number is right as the client applies it), a flag change, and new mail.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_reports_everything_in_order() {
    let store = store();
    let area = store.call(|s| s.area_id("tech")).await.unwrap().unwrap().unwrap();
    store
        .call(move |s| {
            s.transaction(|tx| {
                for i in 0..4 {
                    let m = tx.insert_message(&message(
                        "Q4GHI@Q2XYZ",
                        "TECH@WW",
                        &format!("More {i}"),
                        'B',
                    ))?;
                    tx.add_to_area(m, area, None)?;
                }
                Ok(())
            })
        })
        .await
        .unwrap()
        .unwrap();
    let addr = server(store.clone(), None).await;
    let mut c = connect(addr).await;
    c.ok("LOGIN q3def imap-pass").await;
    let selected = c.ok("SELECT tech").await;
    assert!(selected.contains(&"* 6 EXISTS".to_string()), "{selected:?}");
    // UIDs 1, 2, 4..7 (3 is held). Remove the 2nd, 4th, and 5th; read the 6th; add one.
    store
        .call(move |s| {
            let user = s.user_by_login("Q3DEF")?.unwrap().id;
            s.transaction(|tx| {
                tx.kill(area, 2)?;
                tx.kill(area, 5)?;
                tx.kill(area, 6)?;
                tx.mark_read(user, area, 7)?;
                let m = tx.insert_message(&message("Q4GHI@Q2XYZ", "TECH@WW", "Newest", 'B'))?;
                tx.add_to_area(m, area, None)
            })
        })
        .await
        .unwrap()
        .unwrap();
    let u = c.ok("NOOP").await;
    assert_eq!(
        u,
        ["* 5 EXPUNGE", "* 4 EXPUNGE", "* 2 EXPUNGE", "* 3 FETCH (FLAGS (\\Seen))", "* 4 EXISTS"],
        "{u:?}"
    );
}
