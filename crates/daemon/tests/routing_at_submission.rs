//! A32.1: a post is routed by the rules in effect when it was submitted. A
//! post queued behind a busy store keeps the rules it was submitted under,
//! even if a reload lands before the store gets to it; one submitted after
//! the reload follows the new rules. Driven through NNTP POST with the store
//! worker held by blocking jobs, stepped by the store's queue counter rather
//! than by sleeps. Fake calls throughout.

use std::sync::Arc;
use std::time::Duration;

use ferrite_mailbox::Context;
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Store, StoreHandle, UserRecord};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

fn rules(area: &str) -> Arc<Routes> {
    Arc::new(
        Routes::parse("t", &format!("[[flood]]\ncategory = \"tech\"\ndeliver = [\"{area}\"]\n"))
            .unwrap(),
    )
}

/// Queues a job that holds the store worker, once it runs, until the
/// returned sender is used; the receiver says when it has started.
fn block(store: &StoreHandle) -> (std::sync::mpsc::Sender<()>, tokio::sync::oneshot::Receiver<()>) {
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let (started, running) = tokio::sync::oneshot::channel();
    let s = store.clone();
    tokio::spawn(async move {
        s.call(move |_| {
            let _ = started.send(());
            let _ = gate.recv_timeout(Duration::from_secs(20));
        })
        .await
    });
    (release, running)
}

/// Waits until `n` jobs are queued behind whatever is running.
async fn queued(store: &StoreHandle, n: usize) {
    for _ in 0..2000 {
        if store.stats().queued == n {
            return;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("never {n} queued: {:?}", store.stats());
}

struct Client(BufReader<TcpStream>);

impl Client {
    async fn line(&mut self) -> String {
        let mut l = String::new();
        self.0.read_line(&mut l).await.unwrap();
        l.trim_end().to_string()
    }
    async fn send(&mut self, c: &str) {
        self.0.get_mut().write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.send(c).await;
        self.line().await
    }
}

fn article(subject: &str) -> String {
    format!(
        "From: q3def@q1abc\r\nNewsgroups: tech\r\nDistribution: ww\r\nSubject: {subject}\r\n\r\nbody\r\n."
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_post_keeps_the_rules_it_was_submitted_under() {
    let mut s = Store::open_in_memory().unwrap();
    s.transaction(|tx| {
        let id = tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
        tx.set_password_hash(id, &ferrite_store::auth::hash_password("news-pass").unwrap())?;
        tx.ensure_area("tech", None, AreaKind::Public, true)?;
        tx.ensure_area("news", None, AreaKind::Public, true)?;
        Ok(())
    })
    .unwrap();
    let store = StoreHandle::spawn(s);
    let cx = Arc::new(Context::new(
        store.clone(),
        rules("tech"),
        Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] },
        None,
        Default::default(),
    ));
    let server = Arc::new(ferrite_nntp::Server {
        plaintext_auth: false,
        mailbox: cx.clone(),
        hostname: "q1abc.example.org".into(),
        tls: None,
        max_size: 100_000,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = listener.accept().await.unwrap();
            let server = server.clone();
            tokio::spawn(async move { server.session(sock, peer).await });
        }
    });
    let mut c = Client(BufReader::new(TcpStream::connect(addr).await.unwrap()));
    assert!(c.line().await.starts_with("200"));
    assert!(c.cmd("AUTHINFO USER q3def").await.starts_with("381"));
    assert!(c.cmd("AUTHINFO PASS news-pass").await.starts_with("281"));
    assert!(c.cmd("POST").await.starts_with("340"));

    // Hold the worker; the article's last line makes NNTP look up its group
    // (a read that waits behind the hold).
    let (first, running) = block(&store);
    running.await.unwrap();
    c.send(&article("Under A")).await;
    queued(&store, 1).await;
    // A second hold behind that read, then let the read through: NNTP takes
    // the rules (A, still) and submits its post, which waits behind the
    // second hold.
    let (second, _) = block(&store);
    queued(&store, 2).await;
    first.send(()).unwrap();
    queued(&store, 1).await;
    // Now the reload, while the post waits.
    cx.routes.set((*rules("news")).clone());
    second.send(()).unwrap();
    assert!(c.line().await.starts_with("240"), "posted");

    // Submitted after the reload: the new rules.
    assert!(c.cmd("POST").await.starts_with("340"));
    c.send(&article("Under B")).await;
    assert!(c.line().await.starts_with("240"));

    let filed = |area: &'static str| {
        let s = store.clone();
        async move {
            s.read(move |s| {
                let a = s.area_id(area)?.unwrap();
                Ok::<_, ferrite_store::StoreError>(
                    s.list_area(a, 0)?.into_iter().filter_map(|e| e.subject).collect::<Vec<_>>(),
                )
            })
            .await
            .unwrap()
            .unwrap()
        }
    };
    assert_eq!(filed("tech").await, ["Under A"], "the rules it was submitted under");
    assert_eq!(filed("news").await, ["Under B"], "the rules after the reload");
}
