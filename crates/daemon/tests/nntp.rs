//! NNTP over real TCP: login, groups, overview, articles marked read in the
//! BBS, lookup by Message-ID, and posting a bulletin. Fake calls throughout.

use std::net::SocketAddr;
use std::sync::Arc;

use ferrite_mailbox::Context;
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Hold, NewMessage, Store, StoreHandle, UserRecord};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

fn bulletin(from: &str, subject: &str) -> NewMessage {
    let raw = format!(
        "Date: Sat, 19 Dec 2026 12:00:00 +0000\r\nFrom: {from}\r\nTo: TECH@WW\r\nSubject: {subject}\r\n\r\n{subject} body\r\n.starts with a dot\r\n"
    );
    NewMessage {
        kind: Some('B'),
        bid: Some(format!("{}_Q2XYZ", subject.len())),
        from_addr: Some(from.into()),
        subject: Some(subject.into()),
        received_at: Some(1_797_681_600),
        raw: raw.into_bytes(),
        origin: "test".into(),
        ..Default::default()
    }
}

async fn server() -> (SocketAddr, StoreHandle) {
    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            let id = tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
            tx.set_password_hash(id, &ferrite_store::auth::hash_password("news-pass").unwrap())?;
            let tech = tx.ensure_area("tech", Some("Technical talk"), AreaKind::Public, true)?;
            for (from, subject, hold) in [
                ("Q4GHI@Q2XYZ", "Antenna tuning", None),
                ("Q5JKL@Q2XYZ", "Feedline loss", None),
                ("Q5JKL@Q2XYZ", "Held one", Some(Hold::Manual)),
            ] {
                let m = tx.insert_message(&bulletin(from, subject))?;
                tx.add_to_area(m, tech, hold.as_ref())?;
            }
            tx.ensure_area("q3def", None, AreaKind::Private, false)?;
            Ok(())
        })
        .unwrap();
    let handle = StoreHandle::spawn(store);
    let routes = Routes::parse("t", "[local]\nhosts = [\"q1abc.example.org\"]\n").unwrap();
    let cx = Arc::new(Context::new(
        handle.clone(),
        Arc::new(routes),
        Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec!["q1abc.example.org".into()] },
        None,
        Default::default(),
    ));
    let server = Arc::new(ferrite_nntp::Server {
        plaintext_auth: false,
        mailbox: cx,
        hostname: "q1abc.example.org".into(),
        tls: None,
        max_size: 100_000,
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
    (addr, handle)
}

struct Client(BufReader<TcpStream>);

impl Client {
    async fn line(&mut self) -> String {
        let mut l = String::new();
        self.0.read_line(&mut l).await.unwrap();
        l.trim_end().to_string()
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.0.get_mut().write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
        self.line().await
    }
    /// The lines of a multi-line block, up to the dot.
    async fn block(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            let l = self.line().await;
            if l == "." {
                return out;
            }
            out.push(l);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn read_and_post() {
    let (addr, store) = server().await;
    let mut c = Client(BufReader::new(TcpStream::connect(addr).await.unwrap()));
    assert!(c.line().await.starts_with("200 "));
    assert!(c.cmd("GROUP tech").await.starts_with("480"), "login first");
    assert!(c.cmd("CAPABILITIES").await.starts_with("101"));
    assert!(c.block().await.contains(&"AUTHINFO USER".to_string()));
    assert!(c.cmd("AUTHINFO USER q3def").await.starts_with("381"));
    assert!(c.cmd("AUTHINFO PASS wrong").await.starts_with("481"));
    c.cmd("AUTHINFO USER q3def").await;
    assert!(c.cmd("AUTHINFO PASS news-pass").await.starts_with("281"));

    assert!(c.cmd("LIST").await.starts_with("215"));
    assert_eq!(c.block().await, vec!["tech 2 1 y"], "held article hidden; no mailboxes");
    assert!(c.cmd("LIST NEWSGROUPS t*").await.starts_with("215"));
    assert_eq!(c.block().await, vec!["tech\tTechnical talk"]);
    assert_eq!(c.cmd("GROUP tech").await, "211 2 1 2 tech");

    assert!(c.cmd("OVER 1-").await.starts_with("224"));
    let over = c.block().await;
    assert_eq!(over.len(), 2);
    let f: Vec<&str> = over[0].split('\t').collect();
    assert_eq!(&f[..4], ["1", "Antenna tuning", "Q4GHI@Q2XYZ", "Sat, 19 Dec 2026 12:00:00 +0000"]);
    let id = f[4].to_string();
    assert!(id.starts_with('<') && id.ends_with("@q1abc.example.org>"), "{id}");

    let a = c.cmd("ARTICLE 1").await;
    assert_eq!(a, format!("220 1 {id}"));
    let art = c.block().await;
    assert!(art.contains(&"Newsgroups: tech".to_string()), "{art:?}");
    assert!(art.contains(&"..starts with a dot".to_string()), "dot-stuffed: {art:?}");
    let read = store
        .call(|s| {
            let u = s.user_by_login("Q3DEF")?.unwrap().id;
            let a = s.area_id("tech")?.unwrap();
            Ok::<_, ferrite_store::StoreError>(
                s.list_area(a, u)?.into_iter().map(|e| e.read).collect::<Vec<_>>(),
            )
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, vec![true, false, false], "read in the BBS");

    assert_eq!(c.cmd(&format!("STAT {id}")).await, format!("223 0 {id}"));
    assert!(c.cmd("STAT <nobody@example.org>").await.starts_with("430"));
    assert!(c.cmd("HDR Subject 2").await.starts_with("225"));
    assert_eq!(c.block().await, vec!["2 Feedline loss"]);
    assert!(c.cmd("NEXT").await.starts_with("223 2 "));
    assert!(c.cmd("NEXT").await.starts_with("421"));
    assert!(c.cmd("ARTICLE 3").await.starts_with("423"), "held");

    // Post a bulletin: files in tech through routing.
    assert!(c.cmd("POST").await.starts_with("340"));
    let article = "From: whoever@example.org\r\nNewsgroups: tech\r\nDistribution: ww\r\nSubject: Coax question\r\n\r\nWhich coax?\r\n..and a dotted line\r\n.";
    assert!(c.cmd(article).await.starts_with("240"), "posted");
    assert_eq!(c.cmd("GROUP tech").await, "211 3 1 4 tech");
    assert!(c.cmd("BODY 4").await.starts_with("222 4 "));
    assert_eq!(c.block().await, vec!["Which coax?", "..and a dotted line"]);
    assert!(c.cmd("HEAD 4").await.starts_with("221"));
    let head = c.block().await;
    assert!(head.iter().any(|l| l == "From: q3def@q1abc"), "sender is the account: {head:?}");

    assert!(c.cmd("POST").await.starts_with("340"));
    assert!(c.cmd("Newsgroups: tech,other\r\nSubject: x\r\n\r\nx\r\n.").await.starts_with("441"));
    assert!(c.cmd("QUIT").await.starts_with("205"));
}

#[tokio::test(flavor = "multi_thread")]
async fn review_exact_message_id() {
    let (addr, _) = server().await;
    let mut c = Client(BufReader::new(TcpStream::connect(addr).await.unwrap()));
    assert!(c.line().await.starts_with("200 "));
    c.cmd("AUTHINFO USER q3def").await;
    assert!(c.cmd("AUTHINFO PASS news-pass").await.starts_with("281"));
    let response = c.cmd("STAT <14_Q2XYZ@elsewhere.example>").await;
    assert!(response.starts_with("430 "), "{response}");
}

#[tokio::test(flavor = "multi_thread")]
async fn review_current_after_removal() {
    let (addr, store) = server().await;
    let mut c = Client(BufReader::new(TcpStream::connect(addr).await.unwrap()));
    assert!(c.line().await.starts_with("200 "));
    c.cmd("AUTHINFO USER q3def").await;
    assert!(c.cmd("AUTHINFO PASS news-pass").await.starts_with("281"));
    assert!(c.cmd("GROUP tech").await.starts_with("211 "));
    store
        .call(|s| {
            let area = s.area_id("tech")?.unwrap();
            s.transaction(|tx| tx.kill(area, 2))
        })
        .await
        .unwrap()
        .unwrap();
    let response = c.cmd("NEXT").await;
    assert!(response.starts_with("421 "), "{response}");
}

/// Files more bulletins in tech; `own_id` gives the first one its own
/// Message-ID header. Returns their UIDs.
async fn add_bulletins(
    store: &StoreHandle,
    subjects: &[&'static str],
    own_id: Option<&'static str>,
) -> Vec<i64> {
    let subjects = subjects.to_vec();
    store
        .call(move |s| {
            s.transaction(|tx| {
                let tech = tx.ensure_area("tech", None, AreaKind::Public, true)?;
                let mut uids = Vec::new();
                for (i, subject) in subjects.iter().enumerate() {
                    let mut m = bulletin("Q4GHI@Q2XYZ", subject);
                    if let (0, Some(id)) = (i, own_id) {
                        m.raw = [format!("Message-ID: {id}\r\n").into_bytes(), m.raw].concat();
                    }
                    let id = tx.insert_message(&m)?;
                    uids.push(tx.add_to_area(id, tech, None)?);
                }
                Ok(uids)
            })
        })
        .await
        .unwrap()
        .unwrap()
}

async fn logged_in(addr: SocketAddr) -> Client {
    let mut c = Client(BufReader::new(TcpStream::connect(addr).await.unwrap()));
    assert!(c.line().await.starts_with("200 "));
    c.cmd("AUTHINFO USER q3def").await;
    assert!(c.cmd("AUTHINFO PASS news-pass").await.starts_with("281"));
    c
}

/// F23 across every retrieval command: ARTICLE, HEAD, BODY, and STAT find an
/// article by the exact identifier it shows, and nothing else. A BID prefix
/// with another host, or the generated form of an article whose header has
/// its own Message-ID, is 430 everywhere.
#[tokio::test(flavor = "multi_thread")]
async fn message_id_lookup_is_the_same_for_every_command() {
    let (addr, store) = server().await;
    let uid = add_bulletins(&store, &["Own id"], Some("<own.1@example.org>")).await[0];
    let mut c = logged_in(addr).await;
    assert!(c.cmd("GROUP tech").await.starts_with("211 "));
    assert!(c.cmd("OVER 1").await.starts_with("224"));
    let generated = c.block().await[0].split('\t').nth(4).unwrap().to_string();
    assert!(c.cmd(&format!("OVER {uid}")).await.starts_with("224"));
    let shown = c.block().await[0].split('\t').nth(4).unwrap().to_string();
    assert_eq!(shown, "<own.1@example.org>");
    // The generated form this article would have had without its header: the
    // store's message id is the next after the fixture's three.
    let hidden = "<4@q1abc.example.org>";

    for (cmd, ok, multi) in [
        ("ARTICLE", "220", true),
        ("HEAD", "221", true),
        ("BODY", "222", true),
        ("STAT", "223", false),
    ] {
        for good in [&generated, &shown] {
            let r = c.cmd(&format!("{cmd} {good}")).await;
            assert_eq!(r, format!("{ok} 0 {good}"), "{cmd} {good}");
            if multi {
                c.block().await;
            }
        }
        for bad in [
            "<14_Q2XYZ@elsewhere.example>",
            "<14_Q2XYZ@q1abc.example.org>",
            hidden,
            "<nobody@example.org>",
        ] {
            let r = c.cmd(&format!("{cmd} {bad}")).await;
            assert!(r.starts_with("430 "), "{cmd} {bad}: {r}");
        }
    }
}

/// F24 with a gap: NEXT and LAST step over articles removed since GROUP to
/// the nearest live one, in both directions, and stop at the ends.
#[tokio::test(flavor = "multi_thread")]
async fn next_and_last_skip_removed_articles() {
    let (addr, store) = server().await;
    let more = add_bulletins(&store, &["Third", "Fourth"], None).await;
    let third = more[0];
    let mut c = logged_in(addr).await;
    // Articles 1, 2, and the two new ones (3 is held). Current is 1.
    assert!(c.cmd("GROUP tech").await.starts_with("211 4 1 "));
    store
        .call(move |s| {
            let area = s.area_id("tech")?.unwrap();
            s.transaction(|tx| {
                tx.kill(area, 2)?;
                tx.kill(area, third)
            })
        })
        .await
        .unwrap()
        .unwrap();
    let r = c.cmd("NEXT").await;
    assert!(r.starts_with(&format!("223 {} ", more[1])), "past two removed: {r}");
    let r = c.cmd("NEXT").await;
    assert!(r.starts_with("421 "), "{r}");
    let r = c.cmd("STAT").await;
    assert!(r.starts_with(&format!("223 {} ", more[1])), "a failed NEXT doesn't move: {r}");
    let r = c.cmd("LAST").await;
    assert!(r.starts_with("223 1 "), "back past both: {r}");
    let r = c.cmd("LAST").await;
    assert!(r.starts_with("422 "), "{r}");
    assert!(c.cmd("STAT").await.starts_with("223 1 "));
}
