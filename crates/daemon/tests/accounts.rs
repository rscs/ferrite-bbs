//! F125, F126: an account's roles as every interface applies them. Sessions
//! on the BBS prompt, IMAP, NNTP, POP3, and SMTP are open while the roles are
//! changed, and the account disabled, through a separate store connection
//! (as `ferrite-bbs user` would, from another process). The next command
//! follows the change, as a fresh session would. And `no-send` means the
//! same on every submission interface. One real daemon on loopback; fake
//! calls throughout.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ferrite_daemon::admin::{self, Request};
use ferrite_store::{AreaKind, NewMessage, Store, UserRecord};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(10);

struct Station {
    dir: tempfile::TempDir,
    root: rustls_pki_types::CertificateDer<'static>,
    telnet: SocketAddr,
    imaps: SocketAddr,
    nntps: SocketAddr,
    pop3: SocketAddr,
    smtps: SocketAddr,
    smtp: SocketAddr,
    daemon: tokio::task::JoinHandle<anyhow::Result<()>>,
}

fn free() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn pipe(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\ferrite-bbs-test-{}-{name}", std::process::id()))
    } else {
        dir.path().join(format!("{name}.sock"))
    }
}

async fn station(name: &str) -> Station {
    let dir = tempfile::tempdir().unwrap();
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(dir.path().join("c.pem"), c.cert.pem()).unwrap();
    std::fs::write(dir.path().join("k.pem"), c.signing_key.serialize_pem()).unwrap();
    {
        let mut s = Store::open(&dir.path().join("ferrite.db")).unwrap();
        s.transaction(|tx| {
            for (login, roles) in
                [("Q3DEF", "user"), ("Q4GHI", "user,no-send"), ("Q5JKL", "user,disabled")]
            {
                let id = tx.upsert_user(&UserRecord {
                    login: login.into(),
                    callsign: Some(login.into()),
                    name: Some("Pat".into()),
                    home_bbs: Some("Q1ABC".into()),
                    ..Default::default()
                })?;
                tx.set_roles(id, roles)?;
                tx.set_password_hash(
                    id,
                    &ferrite_store::auth::hash_password("acct-pass").unwrap(),
                )?;
                tx.update_profile(id, None, None, None, Some(true))?;
            }
            let tech = tx.ensure_area("tech", Some("Technical"), AreaKind::Public, true)?;
            let mine = tx.ensure_area("q3def", None, AreaKind::Private, false)?;
            for (area, subject) in [(tech, "Antenna notes"), (mine, "For you")] {
                let id = tx.insert_message(&NewMessage {
                    origin: "test".into(),
                    subject: Some(subject.into()),
                    from_addr: Some("q2xyz@q2xyz".into()),
                    raw: format!("Subject: {subject}\r\nFrom: q2xyz@q2xyz\r\n\r\nbody\r\n")
                        .into_bytes(),
                    ..Default::default()
                })?;
                tx.add_to_area(id, area, None)?;
            }
            Ok(())
        })
        .unwrap();
    }
    let (telnet, imaps, nntps, pop3, smtps, smtp) =
        (free(), free(), free(), free(), free(), free());
    let ep = pipe(&dir, name);
    let config = format!(
        "[station]\ncallsign = 'Q1ABC'\nisolated = true\n\
         [paths]\ndata_dir = '{d}'\n[admin]\nsocket = '{ep}'\n\
         [tls]\ncert = '{d}/c.pem'\nkey = '{d}/k.pem'\n\
         [telnet]\nlisten = ['{telnet}']\n\
         [imap]\nlisten_tls = ['{imaps}']\n\
         [nntp]\nlisten_tls = ['{nntps}']\n\
         [pop3]\nlisten = ['{pop3}']\nplaintext_auth = true\n\
         [smtp]\nlisten = ['{smtp}']\nlisten_tls = ['{smtps}']\n",
        d = dir.path().display().to_string().replace('\\', "/"),
        ep = ep.display(),
    );
    let path = dir.path().join("ferrite.toml");
    std::fs::write(&path, config).unwrap();
    let daemon = tokio::spawn(ferrite_daemon::run(ferrite_config::load(&path).unwrap()));
    for _ in 0..300 {
        if let Ok(ferrite_daemon::admin::Response::Status(r)) =
            admin::request(&ep, &Request::Status).await
            && r.ready
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Station { root: c.cert.der().clone(), dir, telnet, imaps, nntps, pop3, smtps, smtp, daemon }
}

/// Changes an account's roles through a store connection of its own.
fn set_roles(dir: &Path, login: &str, roles: &str) {
    let mut s = Store::open(&dir.join("ferrite.db")).unwrap();
    let id = s.user_by_login(login).unwrap().unwrap().id;
    s.transaction(|tx| tx.set_roles(id, roles)).unwrap();
}

type Io = Box<dyn ferrite_tls::Io>;

/// A line-based client over plain TCP or TLS.
struct Client {
    io: BufReader<Io>,
    seen: String,
}

impl Client {
    async fn plain(addr: SocketAddr) -> Self {
        let s: Io = Box::new(TcpStream::connect(addr).await.unwrap());
        Self { io: BufReader::new(s), seen: String::new() }
    }

    async fn tls(addr: SocketAddr, root: &rustls_pki_types::CertificateDer<'static>) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(ferrite_tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap();
        let s: Io = Box::new(s);
        Self { io: BufReader::new(s), seen: String::new() }
    }

    async fn send(&mut self, line: &str) {
        self.io.get_mut().write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
        self.io.get_mut().flush().await.unwrap();
    }

    /// Reads until the text since the last call contains `needle` (or the
    /// connection closes, if `needle` is empty); returns that text.
    async fn until(&mut self, needle: &str) -> String {
        let start = self.seen.len();
        let read = async {
            loop {
                if !needle.is_empty() && self.seen[start..].contains(needle) {
                    return true;
                }
                let mut buf = vec![0u8; 4096];
                let n = tokio::io::AsyncReadExt::read(&mut self.io, &mut buf).await.unwrap_or(0);
                if n == 0 {
                    return needle.is_empty();
                }
                self.seen.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        };
        let found = tokio::time::timeout(WAIT, read).await.unwrap_or(false);
        let got = self.seen[start..].to_string();
        assert!(found, "waiting for {needle:?}, got:\n{got}");
        got
    }

    async fn says(&mut self, line: &str, needle: &str) -> String {
        self.send(line).await;
        self.until(needle).await
    }
}

async fn bbs(s: &Station, login: &str) -> Client {
    let mut c = Client::plain(s.telnet).await;
    c.until("login:").await;
    c.says(login, "Password").await;
    c.says("acct-pass", "> ").await;
    c
}

async fn imap(s: &Station, login: &str) -> Client {
    let mut c = Client::tls(s.imaps, &s.root).await;
    c.until("* OK").await;
    c.says(&format!("a LOGIN {login} acct-pass"), "a OK").await;
    c
}

async fn nntp(s: &Station, login: &str) -> Client {
    let mut c = Client::tls(s.nntps, &s.root).await;
    c.until("\r\n").await;
    c.says(&format!("AUTHINFO USER {login}"), "381").await;
    c.says("AUTHINFO PASS acct-pass", "281").await;
    c
}

async fn smtp_authed(s: &Station, login: &str) -> Client {
    let mut c = Client::tls(s.smtps, &s.root).await;
    c.until("220").await;
    c.says("EHLO client.example.org", "250 ").await;
    let plain = ferrite_core::base64::encode(format!("\0{login}\0acct-pass").as_bytes());
    c.says(&format!("AUTH PLAIN {plain}"), "235").await;
    c
}

/// F125: open sessions follow a role change at their next command, as a
/// fresh session would, and end once the account is disabled.
#[tokio::test(flavor = "multi_thread")]
async fn open_sessions_follow_role_changes() {
    let s = station("accounts-roles").await;
    let d = s.dir.path();

    // Open everywhere, with tech selected where that means something.
    let mut prompt = bbs(&s, "q3def").await;
    prompt.says("A tech", "tech> ").await;
    let mut im = imap(&s, "q3def").await;
    im.says("b SELECT tech", "b OK").await;
    let mut news = nntp(&s, "q3def").await;
    news.says("GROUP tech", "211").await;
    let mut pop = Client::plain(s.pop3).await;
    pop.until("+OK").await;
    pop.says("USER q3def", "+OK").await;
    pop.says("PASS acct-pass", "+OK").await;
    let mut mail = smtp_authed(&s, "q3def").await;
    mail.says("MAIL FROM:<q3def@q1abc>", "250").await;
    mail.says("RSET", "250").await;

    // Public areas are withdrawn.
    set_roles(d, "Q3DEF", "user,no-read");
    let out = prompt.says("L", "q3def> ").await;
    assert!(out.contains("Your access has changed: you're in q3def now"), "{out}");
    let out = im.says("c NOOP", "BYE").await;
    assert!(out.contains("access to this mailbox has been withdrawn"), "{out}");
    let out = news.says("ARTICLE 1", "412").await;
    assert!(out.contains("412"), "the group was let go: {out}");
    // A fresh session agrees.
    let mut fresh = imap(&s, "q3def").await;
    assert!(fresh.says("d SELECT tech", "d NO").await.contains("NONEXISTENT"));
    let mut fresh_news = nntp(&s, "q3def").await;
    assert!(fresh_news.says("GROUP tech", "411").await.contains("411"));
    fresh.says("e SELECT INBOX", "e OK").await;

    // Disabled: each session ends at its next command.
    set_roles(d, "Q3DEF", "user,disabled");
    assert!(prompt.says("L", "no longer active").await.contains("no longer active"));
    prompt.until("").await;
    assert!(fresh.says("f NOOP", "BYE").await.contains("no longer active"), "INBOX open");
    assert!(fresh_news.says("LIST", "400").await.contains("no longer active"));
    assert!(pop.says("STAT", "-ERR").await.contains("no longer active"));
    assert!(mail.says("MAIL FROM:<q3def@q1abc>", "530").await.contains("no longer active"));
    s.daemon.abort();
}

/// F126: `no-send` means the same on every submission interface; a
/// disabled account can't log in to submit at all; inbound mail for local
/// users doesn't depend on the sender's account.
#[tokio::test(flavor = "multi_thread")]
async fn no_send_holds_on_every_submission_interface() {
    let s = station("accounts-send").await;
    for (login, may) in [("q3def", true), ("q4ghi", false)] {
        let mut prompt = bbs(&s, login).await;
        let out = prompt.says("SP q3def", if may { "ubject" } else { "can't send" }).await;
        assert_eq!(!out.contains("can't send"), may, "{login} BBS: {out}");

        let mut news = nntp(&s, login).await;
        let out = news.says("POST", if may { "340" } else { "440" }).await;
        assert_eq!(out.contains("340"), may, "{login} NNTP: {out}");

        let mut mail = smtp_authed(&s, login).await;
        let out = mail.says("MAIL FROM:<sender@q1abc>", if may { "250" } else { "550" }).await;
        assert_eq!(out.contains("250"), may, "{login} SMTP: {out}");
    }

    // Disabled: no login anywhere.
    let mut prompt = Client::plain(s.telnet).await;
    prompt.until("login:").await;
    prompt.says("q5jkl", "Password").await;
    let out = prompt.says("acct-pass", "login:").await;
    assert!(!out.contains("Area:"), "{out}");
    let mut news = Client::tls(s.nntps, &s.root).await;
    news.until("\r\n").await;
    news.says("AUTHINFO USER q5jkl", "381").await;
    assert!(news.says("AUTHINFO PASS acct-pass", "481").await.contains("481"));
    let mut mail = Client::tls(s.smtps, &s.root).await;
    mail.until("220").await;
    mail.says("EHLO client.example.org", "250 ").await;
    let plain = ferrite_core::base64::encode(b"\0q5jkl\0acct-pass");
    assert!(mail.says(&format!("AUTH PLAIN {plain}"), "535").await.contains("535"));

    // Inbound mail for a local user, from a restricted account's address,
    // without AUTH: it's station mail, and it's delivered.
    let mut inbound = Client::plain(s.smtp).await;
    inbound.until("220").await;
    inbound.says("EHLO elsewhere.example.org", "250 ").await;
    inbound.says("MAIL FROM:<q4ghi@elsewhere.example.org>", "250").await;
    inbound.says("RCPT TO:<q3def@q1abc>", "250").await;
    inbound.says("DATA", "354").await;
    let out = inbound.says("Subject: hello\r\n\r\nInbound.\r\n.", "250").await;
    assert!(out.contains("250"), "{out}");
    s.daemon.abort();
}
