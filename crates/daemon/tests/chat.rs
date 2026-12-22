//! Convers chat end to end: a fake convers hub on the host link, an IRC
//! client (SASL), a non-callsign IRC account (read only), and a BBS user in
//! CONV, all in channel 9090. Fake calls throughout.

use std::sync::Arc;
use std::time::Duration;

use ferrite_convers::{Hub, Options, link, proto};
use ferrite_mailbox::{Context, Identity};
use ferrite_routing::{Routes, Station};
use ferrite_store::{Store, StoreHandle, UserRecord};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(10);

/// Reads lines until one contains `needle`; returns it.
async fn expect<R: AsyncRead + Unpin>(r: &mut BufReader<R>, needle: &str) -> String {
    let read = async {
        loop {
            let mut buf = Vec::new();
            let n = r.read_until(b'\n', &mut buf).await.unwrap();
            assert!(n > 0, "closed while waiting for {needle:?}");
            let line = String::from_utf8_lossy(&buf).trim_end().to_string();
            if line.contains(needle) {
                return line;
            }
        }
    };
    tokio::time::timeout(WAIT, read)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {needle:?}"))
}

fn host_line(s: &str) -> Vec<u8> {
    let mut b = proto::PREFIX.to_vec();
    b.extend_from_slice(s.as_bytes());
    b.push(b'\n');
    b
}

fn store() -> StoreHandle {
    let mut store = Store::open_in_memory().unwrap();
    store
        .transaction(|tx| {
            for login in ["Q1ABC", "PAT"] {
                let id =
                    tx.upsert_user(&UserRecord { login: login.into(), ..Default::default() })?;
                tx.set_roles(id, "user")?;
                tx.set_password_hash(
                    id,
                    &ferrite_store::auth::hash_password("chat-pass").unwrap(),
                )?;
            }
            Ok(())
        })
        .unwrap();
    StoreHandle::spawn(store)
}

#[tokio::test(flavor = "multi_thread")]
async fn irc_bbs_and_the_host_link() {
    let store = store();
    // The fake convers hub.
    let hub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap();

    let chat = Hub::new(Options {
        host: "q1abc".into(),
        linked: true,
        default_channel: 9090,
        max_channels: 20,
    });
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    tokio::spawn(link::run(chat.clone(), link::Settings::new(hub_addr.to_string()), stop));

    let (conn, _) = tokio::time::timeout(WAIT, hub_listener.accept()).await.unwrap().unwrap();
    let (hr, mut hw) = conn.into_split();
    let mut hr = BufReader::new(hr);
    let first = expect(&mut hr, "HOST").await;
    assert!(
        first.starts_with("/\u{fffd}\u{fffd}HOST q1abc ferrite-") && first.ends_with(" up"),
        "{first}"
    );
    hw.write_all(b"*\n* Welcome\n*\n").await.unwrap();
    for l in [
        "HOST hub_x saupp1.62a Aadmpunfi",
        "DEST node_b 2 jnos2.0q 1 hub_x",
        "USER q3def node_b 1797059493 -1 9090 Sam",
        "TOPI q3def node_b 1797817511 9090 Net tonight",
    ] {
        hw.write_all(&host_line(l)).await.unwrap();
    }
    // Wait for the dump to land.
    for _ in 0..100 {
        if chat.members(9090).len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The IRC server.
    let irc = Arc::new(ferrite_irc::Server {
        hub: chat.clone(),
        store: store.clone(),
        hostname: "q1abc.example.org".into(),
        tls_offered: false,
        plaintext_auth: false,
    });
    let irc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let irc_addr = irc_listener.local_addr().unwrap();
    tokio::spawn({
        let irc = irc.clone();
        async move {
            loop {
                let (s, peer) = irc_listener.accept().await.unwrap();
                let irc = irc.clone();
                tokio::spawn(async move { irc.session(s, peer).await });
            }
        }
    });

    // A callsign account, with SASL.
    let (ir, mut iw) = TcpStream::connect(irc_addr).await.unwrap().into_split();
    let mut ir = BufReader::new(ir);
    iw.write_all(b"CAP LS 302\r\nNICK q1abc\r\nUSER q1abc 0 * :Q1ABC\r\n").await.unwrap();
    let ls = expect(&mut ir, "CAP * LS").await;
    assert!(ls.contains("sasl=PLAIN") && ls.contains("server-time"), "{ls}");
    iw.write_all(b"CAP REQ :sasl echo-message\r\nAUTHENTICATE PLAIN\r\n").await.unwrap();
    expect(&mut ir, "ACK").await;
    expect(&mut ir, "AUTHENTICATE +").await;
    let creds = ferrite_core::base64::encode(b"\0q1abc\0chat-pass");
    iw.write_all(format!("AUTHENTICATE {creds}\r\nCAP END\r\n").as_bytes()).await.unwrap();
    expect(&mut ir, " 903 ").await;
    expect(&mut ir, " 001 q1abc ").await;
    expect(&mut ir, "through hub_x").await;
    iw.write_all(b"JOIN #9090,#ham\r\n").await.unwrap();
    expect(&mut ir, ":q1abc!q1abc@q1abc JOIN #9090").await;
    let topic = expect(&mut ir, " 332 ").await;
    assert!(topic.ends_with(":Net tonight"), "{topic}");
    let names = expect(&mut ir, " 353 ").await;
    assert!(names.contains("q1abc") && names.contains("q3def"), "{names}");
    expect(&mut ir, " 403 q1abc #ham ").await;
    // The hub hears the join and the message.
    let user = expect(&mut hr, "USER").await;
    assert!(user.contains("USER q1abc q1abc ") && user.ends_with(" -1 9090"), "{user}");
    iw.write_all(b"PRIVMSG #9090 :hello from irc\r\n").await.unwrap();
    expect(&mut ir, "PRIVMSG #9090 :hello from irc").await; // echo-message
    assert!(expect(&mut hr, "CMSG").await.ends_with("CMSG q1abc 9090 hello from irc"));
    // And from the network.
    hw.write_all(&host_line("CMSG q3def 9090 evening all")).await.unwrap();
    expect(&mut ir, ":q3def!q3def@node_b PRIVMSG #9090 :evening all").await;
    hw.write_all(&host_line("UMSG q3def q1abc psst")).await.unwrap();
    expect(&mut ir, "PRIVMSG q1abc :psst").await;
    iw.write_all(b"PRIVMSG q3def :hi sam\r\n").await.unwrap();
    assert!(expect(&mut hr, "UMSG").await.ends_with("UMSG q1abc q3def hi sam"));
    hw.write_all(&host_line("PING")).await.unwrap();
    assert!(expect(&mut hr, "PONG").await.ends_with("PONG -1"));

    // A non-callsign account, by PASS: reads, can't send to the network.
    let (pr, mut pw) = TcpStream::connect(irc_addr).await.unwrap().into_split();
    let mut pr = BufReader::new(pr);
    pw.write_all(b"PASS pat:chat-pass\r\nNICK pat\r\nUSER pat 0 * :Pat\r\n").await.unwrap();
    expect(&mut pr, "only callsign accounts").await;
    pw.write_all(b"JOIN #9090\r\nPRIVMSG #9090 :can I?\r\n").await.unwrap();
    expect(&mut pr, " 404 pat #9090 ").await;
    hw.write_all(&host_line("CMSG q3def 9090 still here")).await.unwrap();
    expect(&mut pr, "PRIVMSG #9090 :still here").await;
    // A wrong password is refused.
    let (xr, mut xw) = TcpStream::connect(irc_addr).await.unwrap().into_split();
    let mut xr = BufReader::new(xr);
    xw.write_all(b"PASS q1abc:wrong\r\nNICK q1abc\r\nUSER q1abc 0 * :x\r\n").await.unwrap();
    expect(&mut xr, " 464 ").await;

    // A BBS user in CONV, over telnet.
    let cx = Arc::new(
        Context::new(
            store.clone(),
            Arc::new(Routes::parse("t", "").unwrap()),
            Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec!["q1abc.example.org".into()] },
            None,
            Default::default(),
        )
        .with_chat(chat.clone()),
    );
    let (client, server) = tokio::io::duplex(1 << 16);
    let user = store.call(|s| s.user_by_login("Q1ABC")).await.unwrap().unwrap().unwrap();
    tokio::spawn(async move {
        let mut t = ferrite_telnet::TelnetTerminal::new(server, "test");
        ferrite_mailbox::run(&mut t, &cx, Identity::Account(user)).await
    });
    let (br, mut bw) = tokio::io::split(client);
    let mut br = BufReader::new(br);
    bw.write_all(b"CONV\r\n").await.unwrap();
    expect(&mut br, "Convers chat as q1abc_").await;
    let here = expect(&mut br, "*** Here:").await;
    assert!(here.contains("q3def") && here.contains("q1abc") && here.contains("pat"), "{here}");
    expect(&mut ir, "JOIN #9090").await; // q1abc_ joins
    // A partial line survives chat traffic arriving mid-typing.
    bw.write_all(b"from ").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    iw.write_all(b"PRIVMSG #9090 :to the bbs\r\n").await.unwrap();
    expect(&mut br, "<q1abc> to the bbs").await;
    bw.write_all(b"the bbs\r\n").await.unwrap();
    expect(&mut ir, ":q1abc_!q1abc@q1abc PRIVMSG #9090 :from the bbs").await;
    // Same name already in the channel: no second USER, and the text goes out.
    let next = expect(&mut hr, "MSG").await;
    assert!(
        next.ends_with("CMSG q1abc 9090 hello from irc")
            || next.ends_with("CMSG q1abc 9090 to the bbs"),
        "{next}"
    );
    assert!(expect(&mut hr, "from the bbs").await.ends_with("CMSG q1abc 9090 from the bbs"));
    hw.write_all(&host_line("CMSG q3def 9090 hello bbs")).await.unwrap();
    expect(&mut br, "<q3def> hello bbs").await;
    bw.write_all(b"/w\r\n").await.unwrap();
    expect(&mut br, "node_b").await;
    bw.write_all(b"/q\r\n").await.unwrap();
    expect(&mut br, "Back to the BBS").await;
    expect(&mut ir, "PART #9090").await;

    // The link drops: remote users leave.
    drop(hw);
    drop(hr);
    expect(&mut ir, ":q3def!q3def@node_b PART #9090").await;
}
