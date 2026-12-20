//! Atom feeds from the web interface: HTTP Basic login for feed readers,
//! held messages hidden, and text escaped. Fake calls throughout.

use std::net::SocketAddr;
use std::sync::Arc;

use ferrite_mailbox::Context;
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Hold, NewMessage, Store, StoreHandle, UserRecord};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn server() -> SocketAddr {
    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            let id = tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
            tx.set_password_hash(id, &ferrite_store::auth::hash_password("feed-pass").unwrap())?;
            let tech = tx.ensure_area("tech", None, AreaKind::Public, true)?;
            for (subject, hold) in [("Ohms <law> & you", None), ("Held one", Some(Hold::Manual))] {
                let raw = format!("From: Q4GHI@Q2XYZ\r\nSubject: {subject}\r\n\r\nV = I * R\r\n");
                let m = tx.insert_message(&NewMessage {
                    kind: Some('B'),
                    from_addr: Some("Q4GHI@Q2XYZ".into()),
                    subject: Some(subject.into()),
                    received_at: Some(1_797_681_600),
                    raw: raw.into_bytes(),
                    origin: "test".into(),
                    ..Default::default()
                })?;
                tx.add_to_area(m, tech, hold.as_ref())?;
            }
            Ok(())
        })
        .unwrap();
    let cx = Arc::new(Context::new(
        StoreHandle::spawn(store),
        Arc::new(Routes::parse("t", "").unwrap()),
        Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec!["q1abc.example.org".into()] },
        None,
        Default::default(),
    ));
    let web = ferrite_web::Web::new(
        cx,
        vec!["127.0.0.0/8".parse().unwrap()],
        || serde_json::json!({ "status": "ok" }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(web.serve(listener));
    addr
}

async fn get(addr: SocketAddr, path: &str, auth: Option<&str>) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let auth = auth
        .map(|a| format!("Authorization: Basic {}\r\n", ferrite_core::base64::encode(a.as_bytes())))
        .unwrap_or_default();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn atom_feed() {
    let addr = server().await;
    let r = get(addr, "/feed/tech", None).await;
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    assert!(
        r.to_ascii_lowercase().contains("www-authenticate: basic realm=\"ferrite-bbs\""),
        "{r}"
    );
    let r = get(addr, "/feed/tech", Some("q3def:wrong")).await;
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");

    let r = get(addr, "/feed/tech.atom", Some("q3def:feed-pass")).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("application/atom+xml"), "{r}");
    assert!(r.contains("<title>Ohms &lt;law&gt; &amp; you</title>"), "{r}");
    assert!(r.contains("<id>tag:q1abc.example.org,2026:area/tech/1</id>"), "{r}");
    assert!(r.contains("<updated>2026-12-19T12:00:00Z</updated>"), "{r}");
    assert!(r.contains("<content type=\"text\">V = I * R\n</content>"), "{r}");
    assert!(!r.contains("Held one"), "held messages stay hidden");

    let r = get(addr, "/feed/nosuch", Some("q3def:feed-pass")).await;
    assert!(r.starts_with("HTTP/1.1 404"), "{r}");
}
