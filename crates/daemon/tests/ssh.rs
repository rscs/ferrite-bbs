//! The BBS over SSH, with russh's client: password and key logins, the
//! mailbox with server-side echo on a pty, and refused commands. Fake calls.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferrite_mailbox::Context;
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Store, StoreHandle, UserRecord};
use russh::ChannelMsg;
use russh::client::{self, Handle};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg};
use tokio::net::{TcpListener, TcpStream};

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Q3DEF with a password and the public half of `user_key`.
async fn server(user_key: &PrivateKey) -> SocketAddr {
    let mut store = Store::open_in_memory().unwrap();
    let (stored, _) =
        ferrite_mailbox::auth::parse_ssh_key(&user_key.public_key().to_openssh().unwrap()).unwrap();
    store
        .transaction(|tx| {
            let id = tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
            tx.set_password_hash(id, &ferrite_store::auth::hash_password("ssh-pass").unwrap())?;
            tx.add_ssh_key(id, &stored)?;
            tx.ensure_area("tech", None, AreaKind::Public, true).map(|_| ())
        })
        .unwrap();
    let cx = Arc::new(Context::new(
        StoreHandle::spawn(store),
        Arc::new(Routes::parse("t", "").unwrap()),
        Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec!["q1abc.example.org".into()] },
        None,
        Default::default(),
    ));
    let host = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
    let server = Arc::new(ferrite_ssh::Server::new(cx, host));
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

async fn connect(addr: SocketAddr) -> Handle<Client> {
    let config = Arc::new(client::Config::default());
    client::connect_stream(config, TcpStream::connect(addr).await.unwrap(), Client).await.unwrap()
}

/// Output until `want` appears (or the channel closes); returns all of it.
async fn until(ch: &mut russh::Channel<client::Msg>, want: &str) -> String {
    let mut out = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !out.contains(want) {
        match tokio::time::timeout_at(deadline, ch.wait()).await.expect("timed out waiting") {
            Some(ChannelMsg::Data { data }) => out.push_str(&String::from_utf8_lossy(&data)),
            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
            Some(_) => {}
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn shell_by_password_and_key() {
    let user_key = PrivateKey::from(Ed25519Keypair::from_seed(&[9; 32]));
    let addr = server(&user_key).await;

    // Password.
    let mut h = connect(addr).await;
    assert!(!h.authenticate_password("q3def", "wrong").await.unwrap().success());
    assert!(h.authenticate_password("q3def", "ssh-pass").await.unwrap().success());
    let mut ch = h.channel_open_session().await.unwrap();
    ch.request_pty(true, "xterm", 80, 24, 0, 0, &[]).await.unwrap();
    ch.request_shell(true).await.unwrap();
    let hello = until(&mut ch, " >\r\n").await;
    assert!(hello.contains("Q1ABC mailbox"), "{hello}");
    assert!(!hello.contains("login:"), "SSH already logged us in: {hello}");
    // Typed with a mistake and a backspace; the server echoes and edits.
    ch.data(&b"x\x7fbye\r"[..]).await.unwrap();
    let bye = until(&mut ch, "73!").await;
    assert!(bye.starts_with("x\x08 \x08bye\r\n"), "{bye:?}");
    assert!(bye.contains("73! Thank you for using Q1ABC.\r\n"), "{bye:?}");

    // Key; then a command, which is refused.
    let mut h = connect(addr).await;
    let other = PrivateKey::from(Ed25519Keypair::from_seed(&[3; 32]));
    let unknown = PrivateKeyWithHashAlg::new(Arc::new(other), None);
    assert!(!h.authenticate_publickey("q3def", unknown).await.unwrap().success());
    let known = PrivateKeyWithHashAlg::new(Arc::new(user_key), None);
    assert!(h.authenticate_publickey("q3def", known).await.unwrap().success());
    let mut ch = h.channel_open_session().await.unwrap();
    ch.exec(true, "rm -rf /").await.unwrap();
    let out = until(&mut ch, "supported").await;
    assert!(out.contains("Commands aren't supported"), "{out}");

    // Without a pty, no echo, and plain line endings.
    let mut ch = h.channel_open_session().await.unwrap();
    ch.request_shell(true).await.unwrap();
    until(&mut ch, " >\n").await;
    ch.data(&b"b\n"[..]).await.unwrap();
    let bye = until(&mut ch, "73!").await;
    assert!(bye.starts_with("73!"), "no echo: {bye:?}");
}
