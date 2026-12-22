//! The web interface as a user and as a sysop: filtering and paging, search,
//! reply and kill on the read page, mark all read, settings (registration,
//! password, SSH keys), and the users and queue pages. Fake calls throughout.

use std::net::SocketAddr;
use std::sync::Arc;

use ferrite_mailbox::Context;
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, NewMessage, Store, StoreHandle, UserRecord};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn server() -> (SocketAddr, StoreHandle) {
    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            for (login, roles) in [("Q3DEF", "user"), ("Q1ABC", "user,sysop")] {
                let id =
                    tx.upsert_user(&UserRecord { login: login.into(), ..Default::default() })?;
                tx.set_roles(id, roles)?;
                tx.set_password_hash(id, &ferrite_store::auth::hash_password("web-pass").unwrap())?;
            }
            let tech = tx.ensure_area("tech", Some("Technical"), AreaKind::Public, true)?;
            for (from, subject) in [
                ("Q4GHI@Q2XYZ", "Ohms law"),
                ("Q3DEF@Q1ABC", "Feedline loss"),
                ("Q5JKL@Q2XYZ", "Antenna height"),
            ] {
                let m = tx.insert_message(&NewMessage {
                    kind: Some('B'),
                    from_addr: Some(from.into()),
                    to_addr: Some("TECH@WW".into()),
                    subject: Some(subject.into()),
                    received_at: Some(1_797_681_600),
                    raw: format!("From: {from}\r\nSubject: {subject}\r\n\r\n{subject} text\r\n")
                        .into_bytes(),
                    origin: "test".into(),
                    ..Default::default()
                })?;
                tx.add_to_area(m, tech, None)?;
            }
            Ok(())
        })
        .unwrap();
    let handle = StoreHandle::spawn(store);
    let cx = Arc::new(Context::new(
        handle.clone(),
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
    (addr, handle)
}

struct Http {
    addr: SocketAddr,
    cookie: String,
}

/// (status, whole response).
async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: &str,
    form: &str,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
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
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0);
    (status, out)
}

impl Http {
    async fn login(addr: SocketAddr, login: &str) -> Self {
        let (status, r) =
            request(addr, "POST", "/login", "", &format!("login={login}&password=web-pass")).await;
        assert_eq!(status, 303, "{r}");
        let cookie = r
            .lines()
            .find_map(|l| l.strip_prefix("set-cookie: ").or_else(|| l.strip_prefix("Set-Cookie: ")))
            .and_then(|c| c.split(';').next())
            .expect("session cookie")
            .to_string();
        Self { addr, cookie }
    }
    async fn get(&self, path: &str) -> (u16, String) {
        request(self.addr, "GET", path, &self.cookie, "").await
    }
    async fn post(&self, path: &str, form: &str) -> (u16, String) {
        request(self.addr, "POST", path, &self.cookie, form).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn user_and_sysop_pages() {
    let (addr, store) = server().await;
    let me = Http::login(addr, "q3def").await;

    // Filter within an area, and search across areas.
    let (_, r) = me.get("/area/tech?q=ohms").await;
    assert!(r.contains("Ohms law") && !r.contains("Feedline loss"), "{r}");
    assert!(r.contains("Mark all read") && r.contains("/feed/tech"), "{r}");
    let (_, r) = me.get("/search?q=feedline").await;
    assert!(r.contains("1 found") && r.contains("/area/tech/2"), "{r}");

    // The read page: neighbors, reply, and kill only where allowed.
    let (_, r) = me.get("/area/tech/2").await;
    assert!(
        r.contains("/area/tech/1\">&larr; Previous") && r.contains("/area/tech/3\">Next"),
        "{r}"
    );
    assert!(r.contains("/post?kind=B&amp;to=TECH%40WW&amp;subject=Re%3A%20Feedline%20loss"), "{r}");
    assert!(r.contains("/area/tech/2/kill"), "own message: {r}");
    let (_, r) = me.get("/area/tech/1").await;
    assert!(!r.contains("/kill"), "someone else's: {r}");
    assert_eq!(me.post("/area/tech/1/kill", "").await.0, 403);
    assert_eq!(me.post("/area/tech/2/kill", "").await.0, 303);
    let (_, r) = me.get("/area/tech").await;
    assert!(!r.contains("Feedline loss"), "killed: {r}");
    let (_, r) = me.get("/post?kind=B&to=TECH%40WW&subject=Re%3A%20x").await;
    assert!(r.contains("value=\"TECH@WW\"") && r.contains("<option value=\"B\" selected>"), "{r}");

    // Mark all read.
    assert_eq!(me.post("/area/tech/read", "").await.0, 303);
    let (_, r) = me.get("/area/tech").await;
    assert!(!r.contains("<strong>new</strong>") && !r.contains("Mark all read"), "{r}");

    // Settings.
    assert_eq!(me.post("/settings/profile", "name=Pat&home_bbs=q2xyz.%23nj.usa.noam").await.0, 303);
    let (_, r) = me.get("/settings?done=profile").await;
    assert!(
        r.contains("value=\"Pat\"")
            && r.contains("Q2XYZ.#NJ.USA.NOAM")
            && r.contains("Registration saved"),
        "{r}"
    );
    let (_, r) =
        me.post("/settings/password", "current=nope&new=longer-pass&again=longer-pass").await;
    assert!(r.contains("done=wrong"), "{r}");
    let (_, r) = me.post("/settings/password", "current=web-pass&new=a&again=b").await;
    assert!(r.contains("done=mismatch"), "{r}");
    // A real Ed25519 public key, form-encoded.
    let public = russh::keys::PrivateKey::from(
        russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[5; 32]),
    )
    .public_key()
    .to_openssh()
    .unwrap();
    let (_, fingerprint) = ferrite_mailbox::auth::parse_ssh_key(&public).unwrap();
    let encoded: String = format!("{public} me@example.org")
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    let (_, r) = me.post("/settings/keys/add", &format!("key={encoded}")).await;
    assert!(r.contains("done=key-added"), "{r}");
    let (_, r) = me.post("/settings/keys/add", "key=ssh-rsa%20AAAAB3Nza").await;
    assert!(r.contains("done=key-bad"), "{r}");
    let (_, r) = me.get("/settings").await;
    assert!(r.contains(&fingerprint), "{r}");
    let stored = public
        .split(' ')
        .take(2)
        .collect::<Vec<_>>()
        .join("%20")
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let (_, r) = me.post("/settings/keys/remove", &format!("key={stored}")).await;
    assert!(r.contains("done=key-removed"), "{r}");
    let (_, r) = me.get("/settings").await;
    assert!(!r.contains(&fingerprint), "removed: {r}");
    let (_, r) =
        me.post("/settings/password", "current=web-pass&new=longer-pass&again=longer-pass").await;
    assert!(r.contains("done=password"), "{r}");

    // A user can't open the sysop pages.
    assert_eq!(me.get("/sysop/users").await.0, 303);

    // Sysop: roles, which reach the open session at once.
    let op = Http::login(addr, "q1abc").await;
    let (_, r) = op.get("/sysop/users").await;
    assert!(r.contains("Q3DEF") && r.contains("value=\"user,sysop\""), "{r}");
    assert_eq!(op.post("/sysop/users", "login=q3def&roles=user%2Cbogus").await.0, 400);
    assert_eq!(op.post("/sysop/users", "login=q1abc&roles=user").await.0, 400, "own sysop role");
    assert_eq!(op.post("/sysop/users", "login=q3def&roles=user%2Cno-send").await.0, 303);
    let (_, r) = me.get("/post").await;
    assert!(r.contains("can't send"), "{r}");
    let roles = store.call(|s| s.user_by_login("Q3DEF")).await.unwrap().unwrap().unwrap().roles;
    assert_eq!(roles, "user,no-send");
    let (_, r) = op.get("/sysop/queue").await;
    assert!(r.contains("Nothing is waiting"), "{r}");
    assert!(!r.contains("unconfirmed outcome"), "{r}");

    // F120: internet mail whose final reply never came is shown apart.
    store
        .call(|s| {
            let id = s.transaction(|tx| {
                let id = tx.insert_message(&ferrite_store::NewMessage {
                    origin: "test".into(),
                    raw: b"Message-ID: <lost@example.net>\r\n\r\nx\r\n".to_vec(),
                    to_addr: Some("pat@example.org".into()),
                    ..Default::default()
                })?;
                tx.queue_forward(id, "SMTP")?;
                Ok(id)
            })?;
            let key = ferrite_store::QueueKey::new(id, "SMTP", None);
            s.claim_delivery(&key, i64::MAX)?;
            s.transaction(|tx| {
                tx.finish_delivery(&key, "deferred", None)?;
                tx.note_unconfirmed(&key, "192.0.2.25:25: no reply after the end of data (closed)")
            })
        })
        .await
        .unwrap()
        .unwrap();
    let (_, r) = op.get("/sysop/queue").await;
    assert!(r.contains("Internet mail with an unconfirmed outcome"), "{r}");
    assert!(r.contains("&lt;lost@example.net&gt;") && r.contains("pat@example.org"), "{r}");
    assert!(r.contains("no reply after the end of data"), "{r}");
}

/// The forward queue page lists each waiting message, and each has a page:
/// its deliveries, where it's filed (if anywhere), and the message.
#[tokio::test(flavor = "multi_thread")]
async fn the_forward_queue_shows_its_messages() {
    let (addr, store) = server().await;
    let (bulletin, passing) = store
        .call(|s| {
            let tech = s.area_id("tech")?.unwrap();
            let b = s.list_area(tech, 0)?.into_iter().find(|e| e.uid == 1).unwrap().message_id;
            s.transaction(|tx| {
                tx.queue_forward(b, "Q2XYZ")?;
                let p = tx.insert_message(&NewMessage {
                    kind: Some('P'),
                    from_addr: Some("Q3DEF@Q1ABC".into()),
                    to_addr: Some("Q4GHI@Q2XYZ".into()),
                    subject: Some("Sked <Tuesday>".into()),
                    raw: b"Subject: Sked <Tuesday>\r\n\r\n2 m at 8 pm\r\n".to_vec(),
                    origin: "test".into(),
                    ..Default::default()
                })?;
                tx.queue_forward(p, "Q2XYZ")?;
                Ok((b, p))
            })
        })
        .await
        .unwrap()
        .unwrap();

    let op = Http::login(addr, "q1abc").await;
    let (_, r) = op.get("/sysop/queue").await;
    assert!(r.contains(&format!("/sysop/queue/{bulletin}\">Ohms law</a>")), "{r}");
    assert!(r.contains(&format!("/sysop/queue/{passing}\">Sked &lt;Tuesday&gt;</a>")), "{r}");
    assert!(r.contains("Q4GHI@Q2XYZ") && r.contains("next round"), "{r}");

    let (_, r) = op.get(&format!("/sysop/queue/{bulletin}")).await;
    assert!(r.contains("Filed in <a href=\"/area/tech/1\">tech #1</a>"), "{r}");
    assert!(r.contains("Ohms law text") && r.contains("pending"), "{r}");
    let (_, r) = op.get(&format!("/sysop/queue/{passing}")).await;
    assert!(r.contains("only passing through") && r.contains("2 m at 8 pm"), "{r}");
    assert_eq!(op.get("/sysop/queue/9999").await.0, 404);

    let me = Http::login(addr, "q3def").await;
    assert_eq!(me.get(&format!("/sysop/queue/{passing}")).await.0, 303, "sysops only");
}

/// Holds (or releases, with `None`) tech's message `uid`.
async fn hold(store: &StoreHandle, uid: i64, hold: Option<ferrite_store::Hold>) {
    let area = store.call(|s| s.area_id("tech")).await.unwrap().unwrap().unwrap();
    let done = store
        .call(move |s| s.transaction(|tx| tx.set_hold(area, uid, hold.as_ref())))
        .await
        .unwrap()
        .unwrap();
    assert!(done);
}

/// F35: Mark all read marks what the user can see. A message held at the
/// time stays unread, so it shows as new once released. A sysop sees held
/// messages, so theirs are marked too.
#[tokio::test(flavor = "multi_thread")]
async fn mark_all_read_spares_what_was_hidden() {
    let (addr, store) = server().await;
    let me = Http::login(addr, "q3def").await;
    hold(&store, 2, Some(ferrite_store::Hold::Manual)).await;
    let (_, list) = me.get("/area/tech").await;
    assert!(list.contains("Ohms law") && !list.contains("Feedline loss"));
    assert_eq!(me.post("/area/tech/read", "").await.0, 303);
    let (_, list) = me.get("/area/tech").await;
    assert!(!list.contains("<strong>new</strong>"), "what was shown is read: {list}");
    hold(&store, 2, None).await;
    let (_, list) = me.get("/area/tech").await;
    assert!(list.contains("Feedline loss"));
    assert_eq!(list.matches("<strong>new</strong>").count(), 1, "the released one is new: {list}");

    // Released, it was renumbered as new mail: it's message 4 now.
    let op = Http::login(addr, "q1abc").await;
    hold(&store, 4, Some(ferrite_store::Hold::Manual)).await;
    assert_eq!(op.post("/area/tech/read", "").await.0, 303);
    hold(&store, 4, None).await;
    let (_, list) = op.get("/area/tech").await;
    assert!(!list.contains("<strong>new</strong>"), "the sysop saw it held: {list}");
}

/// F36: a feed entry is the body only, decoded as the web reader decodes it,
/// for CRLF and bare-LF mail, in UTF-8 and in Latin-1.
#[tokio::test(flavor = "multi_thread")]
async fn atom_shows_the_body_in_any_line_ending_and_charset() {
    let cases: [(&str, &[u8]); 4] = [
        ("crlf-utf8", "Subject: crlf-utf8\r\n\r\nCafé\r\n".as_bytes()),
        ("crlf-latin1", b"Subject: crlf-latin1\r\n\r\nCaf\xe9\r\n"),
        ("lf-utf8", "Subject: lf-utf8\n\nCafé\n".as_bytes()),
        ("lf-latin1", b"Subject: lf-latin1\n\nCaf\xe9\n"),
    ];
    let (addr, store) = server().await;
    let me = Http::login(addr, "q3def").await;
    for (subject, raw) in cases {
        let raw = raw.to_vec();
        store
            .call(move |s| {
                let area = s.area_id("tech")?.unwrap();
                s.transaction(|tx| {
                    let m = tx.insert_message(&NewMessage {
                        kind: Some('B'),
                        subject: Some(subject.into()),
                        origin: "test".into(),
                        raw,
                        ..Default::default()
                    })?;
                    tx.add_to_area(m, area, None)
                })
            })
            .await
            .unwrap()
            .unwrap();
    }
    let (status, atom) = me.get("/feed/tech").await;
    assert_eq!(status, 200);
    for (subject, _) in cases {
        let entry = atom
            .split("<entry>")
            .find(|e| e.contains(&format!("<title>{subject}</title>")))
            .unwrap_or_else(|| panic!("{subject}: {atom}"));
        let content = entry
            .split("<content type=\"text\">")
            .nth(1)
            .unwrap()
            .split("</content>")
            .next()
            .unwrap();
        assert_eq!(content, "Café\n", "{subject}");
    }
}

/// F31 in the web's hold queue: Release sends what waited for it, Kill
/// turns it away.
#[tokio::test(flavor = "multi_thread")]
async fn the_hold_queue_releases_and_refuses() {
    let (addr, store) = server().await;
    let op = Http::login(addr, "q1abc").await;
    let area = store.call(|s| s.area_id("tech")).await.unwrap().unwrap().unwrap();
    for (uid, partner) in [(1i64, "Q2XYZ"), (2, "Q4GHI")] {
        store
            .call(move |s| {
                let id =
                    s.list_area(area, 0)?.into_iter().find(|e| e.uid == uid).unwrap().message_id;
                s.transaction(|tx| {
                    tx.set_hold(area, uid, Some(&ferrite_store::Hold::Age))?;
                    tx.queue_delivery(id, partner, None, true)
                })
            })
            .await
            .unwrap()
            .unwrap();
    }
    let waiting = |partner: &'static str| {
        let store = store.clone();
        async move { store.call(move |s| s.forward_queue(partner, 10)).await.unwrap().unwrap().len() }
    };
    assert_eq!((waiting("Q2XYZ").await, waiting("Q4GHI").await), (0, 0));
    let release = format!("action=release&pick={area}%3A1");
    assert_eq!(op.post("/sysop/held", &release).await.0, 303);
    let kill = format!("action=kill&pick={area}%3A2");
    assert_eq!(op.post("/sysop/held", &kill).await.0, 303);
    assert_eq!(waiting("Q2XYZ").await, 1, "released: it goes");
    assert_eq!(waiting("Q4GHI").await, 0, "killed: it doesn't");
}

/// Sets Q3DEF's roles in the database, as `ferrite-bbs user roles` does.
async fn set_roles(store: &StoreHandle, roles: &'static str) {
    store
        .call(move |s| {
            let id = s.user_by_login("Q3DEF")?.unwrap().id;
            s.transaction(|tx| tx.set_roles(id, roles))
        })
        .await
        .unwrap()
        .unwrap();
}

/// F84: an open session follows the account as the database has it: a role
/// given or taken outside this web server (the CLI, another listener)
/// applies on the next request, and a disabled account is logged out.
#[tokio::test(flavor = "multi_thread")]
async fn sessions_follow_the_account() {
    let (addr, store) = server().await;
    let me = Http::login(addr, "q3def").await;
    assert_eq!(me.get("/sysop/users").await.0, 303, "not a sysop");
    set_roles(&store, "user,sysop").await;
    assert_eq!(me.get("/sysop/users").await.0, 200, "made a sysop elsewhere");
    set_roles(&store, "user").await;
    assert_eq!(me.get("/sysop/users").await.0, 303, "and not any more");
    set_roles(&store, "user,disabled").await;
    let (_, home) = me.get("/").await;
    assert!(home.contains("name=\"password\""), "disabled: logged out: {home}");
    set_roles(&store, "user").await;
    let (_, home) = me.get("/").await;
    assert!(home.contains("name=\"password\""), "the session ended for good: {home}");
}

/// F110: the web takes roles as the CLI and SETROLE do. A bad set changes
/// nothing; a good one is stored in the canonical form.
#[tokio::test(flavor = "multi_thread")]
async fn the_web_parses_roles_like_everyone_else() {
    let (addr, store) = server().await;
    let op = Http::login(addr, "q1abc").await;
    let roles = || async {
        store.call(|s| s.user_by_login("Q3DEF")).await.unwrap().unwrap().unwrap().roles
    };
    for (form, status, after) in [
        ("login=q3def&roles=user+sysop+bogus", 400, "user"),
        ("login=q3def&roles=", 400, "user"),
        ("login=q3def&roles=User%2C+SYSOP+user", 303, "user,sysop"),
    ] {
        assert_eq!(op.post("/sysop/users", form).await.0, status, "{form}");
        assert_eq!(roles().await, after, "{form}");
    }
}
