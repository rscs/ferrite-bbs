//! HTTPS for the web interface, with a generated certificate. A client that
//! connects and never finishes its handshake mustn't hold up anyone else.

use std::sync::Arc;
use std::time::Duration;

use ferrite_mailbox::Context;
use ferrite_routing::{Routes, Station};
use ferrite_store::{Store, StoreHandle};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test(flavor = "multi_thread")]
async fn https_health_despite_a_stalled_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    let tls = ferrite_tls::Tls::load(&cert, &key).unwrap();

    let store = StoreHandle::spawn(Store::open_in_memory().unwrap());
    let cx = Arc::new(Context::new(
        store,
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
    tokio::spawn(web.serve_tls(listener, tls));

    // Connects, sends nothing, and stays connected.
    let _stalled = TcpStream::connect(addr).await.unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(c.cert.der().clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(ferrite_tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut s =
            tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap();
        s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await; // the server may close without close_notify
        out
    })
    .await
    .expect("served while another handshake is stalled");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("\"status\":\"ok\""), "{response}");
}

/// One HTTP/1.1 request over its own connection, TLS or not: (status, the
/// whole response).
async fn request(
    addr: std::net::SocketAddr,
    tls: Option<&tokio_rustls::TlsConnector>,
    method: &str,
    path: &str,
    cookie: &str,
    form: &str,
) -> (u16, String) {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if !cookie.is_empty() {
        req.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    if method == "POST" {
        req.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            form.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(form);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut out = String::new();
    match tls {
        Some(c) => {
            let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let mut s = c.connect(name, tcp).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let _ = s.read_to_string(&mut out).await;
        }
        None => {
            let mut s = tcp;
            s.write_all(req.as_bytes()).await.unwrap();
            let _ = s.read_to_string(&mut out).await;
        }
    }
    (out.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0), out)
}

fn cookie(response: &str) -> String {
    response
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: ").or_else(|| l.strip_prefix("Set-Cookie: ")))
        .and_then(|c| c.split(';').next())
        .expect("session cookie")
        .to_string()
}

/// One-time codes on the web: offered to sysops, set up only over HTTPS
/// (the page shows the secret), confirmed by a code, removed with the
/// password. Plain HTTP says to use HTTPS and shows no secret.
#[tokio::test(flavor = "multi_thread")]
async fn one_time_codes_are_set_up_over_https() {
    let dir = tempfile::tempdir().unwrap();
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    let tls = ferrite_tls::Tls::load(&cert, &key).unwrap();

    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            for (login, roles) in [("Q1ABC", "user,sysop"), ("Q3DEF", "user")] {
                let id = tx.upsert_user(&ferrite_store::UserRecord {
                    login: login.into(),
                    ..Default::default()
                })?;
                tx.set_roles(id, roles)?;
                tx.set_password_hash(id, &ferrite_store::auth::hash_password("web-pass").unwrap())?;
            }
            Ok(())
        })
        .unwrap();
    let store = StoreHandle::spawn(store);
    let cx = Arc::new(Context::new(
        store.clone(),
        Arc::new(Routes::parse("t", "").unwrap()),
        Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec!["q1abc.example.org".into()] },
        None,
        Default::default(),
    ));
    let web = || {
        ferrite_web::Web::new(
            cx.clone(),
            vec!["127.0.0.0/8".parse().unwrap()],
            || serde_json::json!({ "status": "ok" }),
        )
    };
    let secure = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (https, http) = (secure.local_addr().unwrap(), plain.local_addr().unwrap());
    tokio::spawn(web().serve_tls(secure, tls));
    tokio::spawn(web().serve(plain));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(c.cert.der().clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(ferrite_tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tc = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let (s, h) = (Some(&tc), None);
    let login = |who: &'static str, addr, tls| async move {
        let (status, r) =
            request(addr, tls, "POST", "/login", "", &format!("login={who}&password=web-pass"))
                .await;
        assert_eq!(status, 303, "{r}");
        cookie(&r)
    };

    // Not for a user who isn't a sysop.
    let user = login("q3def", https, s).await;
    let (_, r) = request(https, s, "GET", "/settings", &user, "").await;
    assert!(!r.contains("One-time codes"), "{r}");
    assert_eq!(request(https, s, "POST", "/settings/totp/new", &user, "").await.0, 303);
    let id3 = store.call(|s| s.user_by_login("Q3DEF")).await.unwrap().unwrap().unwrap().id;
    assert_eq!(store.call(move |s| s.totp(id3)).await.unwrap().unwrap(), None);

    // Plain HTTP: no setup, and no secret on the page.
    let op_http = login("q1abc", http, h).await;
    let (_, r) = request(http, h, "GET", "/settings", &op_http, "").await;
    assert!(
        r.contains("One-time codes") && r.contains("only over HTTPS") && !r.contains("<svg"),
        "{r}"
    );
    let (_, r) = request(http, h, "POST", "/settings/totp/new", &op_http, "").await;
    assert!(r.contains("done=totp-https"), "{r}");

    // HTTPS: start, see the QR code and key, a wrong code, then the right one.
    let op = login("q1abc", https, s).await;
    let (_, r) = request(https, s, "POST", "/settings/totp/new", &op, "").await;
    assert!(r.contains("done=totp-started"), "{r}");
    let (_, r) = request(https, s, "GET", "/settings", &op, "").await;
    assert!(
        r.contains("<svg") && r.contains("Key: <code>") && r.contains("Finish setting up"),
        "{r}"
    );
    // The plain page never shows a pending secret either.
    let (_, r) = request(http, h, "GET", "/settings", &op_http, "").await;
    assert!(!r.contains("<svg") && !r.contains("Key: <code>"), "{r}");
    let id = store.call(|s| s.user_by_login("Q1ABC")).await.unwrap().unwrap().unwrap().id;
    let pending = store.call(move |s| s.totp(id)).await.unwrap().unwrap().unwrap().pending.unwrap();
    let now = jiff::Timestamp::now().as_second();
    let code = ferrite_mailbox::totp::hotp(&pending, ferrite_mailbox::totp::step_at(now) as u64);
    let wrong = format!("code={:06}", (code + 1) % 1_000_000);
    let (_, r) = request(https, s, "POST", "/settings/totp/confirm", &op, &wrong).await;
    assert!(r.contains("done=totp-wrong"), "{r}");
    let right = format!("code={code:06}");
    let (_, r) = request(https, s, "POST", "/settings/totp/confirm", &op, &right).await;
    assert!(r.contains("done=totp-done"), "{r}");
    assert_eq!(store.call(|s| s.totp_users()).await.unwrap().unwrap(), [id]);
    let (_, r) = request(https, s, "GET", "/settings", &op, "").await;
    assert!(
        r.contains("Set up 20") && r.contains("Replace with a new one") && !r.contains("<svg"),
        "{r}"
    );

    // Removing needs the password.
    let (_, r) = request(https, s, "POST", "/settings/totp/remove", &op, "password=nope").await;
    assert!(r.contains("done=wrong"), "{r}");
    let (_, r) = request(https, s, "POST", "/settings/totp/remove", &op, "password=web-pass").await;
    assert!(r.contains("done=totp-removed"), "{r}");
    assert!(store.call(|s| s.totp_users()).await.unwrap().unwrap().is_empty());
}
