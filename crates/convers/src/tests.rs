use super::*;

fn hub(linked: bool) -> Arc<Hub> {
    Hub::new(Options { host: "q1abc".into(), linked, default_channel: 0, max_channels: 3 })
}

fn account(login: &str) -> Account {
    Account {
        login: login.into(),
        callsign: login.parse::<ferrite_core::Callsign>().is_ok(),
        no_send: false,
        text: String::new(),
    }
}

fn drain(rx: &mut mpsc::Receiver<Event>) -> Vec<Event> {
    let mut out = Vec::new();
    while let Ok(e) = rx.try_recv() {
        out.push(e);
    }
    out
}

fn sent(rx: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(b) = rx.try_recv() {
        let b = b.strip_prefix(proto::PREFIX).expect("prefix");
        out.push(String::from_utf8(b.to_vec()).unwrap().trim_end().to_string());
    }
    out
}

fn line(s: &str) -> Line {
    let mut raw = proto::PREFIX.to_vec();
    raw.extend_from_slice(s.as_bytes());
    match proto::parse(&raw) {
        proto::Received::Line(l) => l,
        proto::Received::Text(t) => panic!("{t}"),
    }
}

#[test]
fn local_chat() {
    let hub = hub(false);
    let (a, mut ra) = hub.connect(&account("Q1ABC"), "q1abc", true).unwrap();
    let (b, mut rb) = hub.connect(&account("pat"), "pat", true).unwrap();
    a.join(9090).unwrap();
    let joined = b.join(9090).unwrap();
    assert_eq!(
        joined.members.iter().map(|m| m.who.nick.as_str()).collect::<Vec<_>>(),
        ["pat", "q1abc"]
    );
    assert!(
        matches!(&drain(&mut ra)[..], [Event::Join { channel: 9090, who }] if who.nick == "pat")
    );
    // Without a link, an account that isn't a callsign can talk.
    b.say(9090, "hello").unwrap();
    assert_eq!(
        drain(&mut ra),
        [Event::Message {
            channel: Some(9090),
            from: Who { nick: "pat".into(), name: "pat".into(), host: "q1abc".into() },
            text: "hello".into(),
            notice: false
        }]
    );
    assert!(drain(&mut rb).is_empty(), "no echo to the sender");
    a.set_topic(9090, "Net at 8").unwrap();
    assert_eq!(hub.topic(9090).unwrap().text, "Net at 8");
    assert!(matches!(&drain(&mut rb)[..], [Event::Topic { text, .. }] if text == "Net at 8"));
    // Private by nick.
    let to = a.private("PAT", "psst").unwrap();
    assert_eq!(to.nick, "pat");
    assert!(
        matches!(&drain(&mut rb)[..], [Event::Message { channel: None, text, .. }] if text == "psst")
    );
    assert_eq!(a.private("nobody", "x"), Err(Refused::NoSuchUser));
    assert_eq!(a.say(1, "x"), Err(Refused::NotInChannel));
    assert_eq!(
        hub.channels(),
        [ChannelInfo { channel: 9090, users: 2, topic: Some("Net at 8".into()) }]
    );
    drop(b);
    assert!(matches!(&drain(&mut ra)[..], [Event::Part { who, .. }] if who.nick == "pat"));
    assert_eq!(a.join(40000).map(|_| ()), Err(Refused::NoSuchChannel));
    a.join(1).unwrap();
    a.join(2).unwrap();
    assert_eq!(a.join(3).map(|_| ()), Err(Refused::TooManyChannels));
}

#[test]
fn nicks() {
    let hub = hub(false);
    let (a, _ra) = hub.connect(&account("Q1ABC"), "q1abc", true).unwrap();
    assert_eq!(
        hub.connect(&account("pat"), "Q1ABC", true).map(|_| ()).unwrap_err(),
        Refused::BadNick
    );
    assert_eq!(
        hub.connect(&account("Q3DEF"), "q1abc", true).map(|_| ()).unwrap_err(),
        Refused::BadNick
    );
    // The same account twice: the second (from the BBS) gets a variant.
    let (b, _rb) = hub.connect(&account("Q1ABC"), "q1abc", false).unwrap();
    assert_eq!(b.who().nick, "q1abc_");
    assert_eq!(b.set_nick("q1abc"), Err(Refused::NickInUse));
    assert_eq!(b.set_nick("bad nick"), Err(Refused::BadNick));
    assert_eq!(b.set_nick("q4ghi"), Err(Refused::BadNick), "someone else's callsign");
    b.set_nick("radio").unwrap();
    a.set_nick("Q1ABC").unwrap(); // case only
    assert_eq!(a.who().nick, "Q1ABC");
}

#[test]
fn linked_network() {
    let hub = hub(true);
    let (tx, mut wire) = mpsc::unbounded_channel();
    let (a, mut ra) = hub.connect(&account("Q1ABC"), "q1abc", true).unwrap();
    let (b, mut rb) = hub.connect(&account("pat"), "pat", true).unwrap();
    a.join(9090).unwrap();
    b.join(9090).unwrap();
    hub.link_up(tx);
    // Only the callsign account is announced.
    let s = sent(&mut wire);
    assert_eq!(s.len(), 1);
    assert!(s[0].starts_with("USER q1abc q1abc ") && s[0].ends_with(" -1 9090"), "{s:?}");

    // The hub's state dump.
    assert_eq!(hub.received(line("HOST hub_x saupp1.62a Aadmpunfi")), None);
    hub.received(line("DEST node_b 2 jnos2.0q 1 hub_x"));
    hub.received(line("USER q3def node_b 1797059493 -1 9090 Sam, Somewhere"));
    hub.received(line("USER q1abc hub_x 1797059493 -1 9090"));
    hub.received(line("OPER conversd 9090 q3def"));
    hub.received(line("MODE 9090 +t"));
    hub.received(line("TOPI q3def node_b 1797817511 9090 * Net tonight *"));
    let st = hub.link_status().unwrap();
    assert_eq!((st.peer.as_deref(), st.nodes, st.remote_users), (Some("hub_x"), 1, 2));
    let nicks: Vec<(String, bool)> =
        hub.members(9090).into_iter().map(|m| (m.who.nick, m.op)).collect();
    assert_eq!(
        nicks,
        [
            ("pat".into(), false),
            ("q1abc".into(), false),
            ("q1abc|hub_x".into(), false),
            ("q3def".into(), true)
        ],
        "a remote name that's also local gets name|host"
    );
    let events = drain(&mut ra);
    assert!(events.iter().any(|e| matches!(e, Event::Join { who, .. } if who.nick == "q3def")));
    assert!(
        events.iter().any(|e| matches!(e, Event::Topic { text, .. } if text == "* Net tonight *"))
    );
    assert!(events.iter().any(|e| matches!(e, Event::Op { nick, .. } if nick == "q3def")));
    drain(&mut rb);

    // Only callsign accounts send to the network.
    assert_eq!(b.say(9090, "hi"), Err(Refused::CallsignOnly));
    assert_eq!(b.private("q3def", "hi").map(|_| ()), Err(Refused::CallsignOnly));
    b.private("q1abc", "local is fine").unwrap();
    a.say(9090, "hello all").unwrap();
    assert_eq!(sent(&mut wire), ["CMSG q1abc 9090 hello all"]);
    assert!(matches!(&drain(&mut rb)[..], [Event::Message { text, .. }] if text == "hello all"));
    drain(&mut ra);
    assert_eq!(a.set_topic(9090, "mine"), Err(Refused::TopicLocked));
    a.private("q3def", "hi sam").unwrap();
    a.private("q1abc|hub_x", "hi me").unwrap();
    assert_eq!(sent(&mut wire), ["UMSG q1abc q3def hi sam", "UMSG q1abc q1abc hi me"]);

    // Traffic from the hub.
    hub.received(line("CMSG q3def 9090 good evening"));
    hub.received(line("UMSG q3def:sam q1abc ping?"));
    hub.received(line("UMSG q3def pat for pat"));
    let ev = drain(&mut ra);
    assert!(
        matches!(&ev[0], Event::Message { channel: Some(9090), from, text, notice: false } if from.nick == "q3def" && from.host == "node_b" && text == "good evening"),
        "{ev:?}"
    );
    assert!(
        matches!(&ev[1], Event::Message { channel: None, text, .. } if text == "ping?"),
        "{ev:?}"
    );
    assert_eq!(ev.len(), 2);
    assert_eq!(drain(&mut rb).len(), 2, "pat sees the channel message and their own private one");
    // The hub sends a long line from IRC whole (400 characters, seen
    // 2026-12-22), and it arrives whole.
    let long: String = (1..=40).map(|i| format!("{:03}-------", i * 10)).collect();
    hub.received(line(&format!("CMSG q3def 9090 {long}")));
    assert!(matches!(&drain(&mut ra)[..], [Event::Message { text, .. }] if *text == long));
    drain(&mut rb);
    assert_eq!(hub.received(line("PING")), Some(Line::Pong));
    hub.received(line("USER q3def node_b 0 9090 -1"));
    assert!(matches!(&drain(&mut ra)[..], [Event::Part { who, .. }] if who.nick == "q3def"));
    // Our own users, if the hub sends them back, are ignored.
    hub.received(line("USER q1abc q1abc 0 -1 5"));
    assert_eq!(hub.members(5), []);

    // A second session of the same account doesn't announce twice, and
    // leaving announces only when the last one goes.
    let (a2, _r2) = hub.connect(&account("Q1ABC"), "q1abc", false).unwrap();
    a2.join(9090).unwrap();
    assert!(sent(&mut wire).is_empty());
    drop(a2);
    assert!(sent(&mut wire).is_empty());
    a.part(9090, "bye").unwrap();
    let s = sent(&mut wire);
    assert!(s.len() == 1 && s[0].ends_with(" 9090 -1"), "{s:?}");

    // Link down: remote users leave.
    a.join(9090).unwrap();
    drain(&mut rb);
    hub.link_down("link lost");
    assert!(hub.link_status().is_none());
    let ev = drain(&mut rb);
    assert!(
        ev.iter().all(|e| matches!(e, Event::Part { reason, .. } if reason == "link lost (hub_x)")),
        "{ev:?}"
    );
    assert_eq!(hub.members(9090).len(), 2);
    assert_eq!(hub.modes(9090), "");
}

#[test]
fn no_send_and_splitting() {
    let hub = hub(false);
    let mut acct = account("Q3DEF");
    acct.no_send = true;
    let (a, _ra) = hub.connect(&acct, "q3def", true).unwrap();
    a.join(1).unwrap();
    assert_eq!(a.say(1, "x"), Err(Refused::NoSend));
    let long = "word ".repeat(120);
    let parts = split_text(&long);
    assert!(
        parts.len() == 3 && parts.iter().all(|p| p.len() <= MAX_TEXT && !p.ends_with(' ')),
        "{parts:?}"
    );
    assert_eq!(split_text(" \u{1}\r\n "), Vec::<String>::new());
}
