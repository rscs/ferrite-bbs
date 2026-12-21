//! The convers host-to-host protocol, as observed on the wire between JNOS and
//! a convers hub (see `SOURCES.md`).
//!
//! A host-protocol line is the three bytes `/ 0xFF 0x80`, a command word, and
//! space-separated arguments, ending in LF (CR LF from some hosts). Lines
//! without the prefix are text meant for people, such as the hub's banner.

/// The bytes that start every host-protocol line.
pub const PREFIX: &[u8] = b"/\xff\x80";

/// The highest channel number.
pub const MAX_CHANNEL: u16 = 32767;

/// One host-protocol line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// `HOST <name> <software> <flags>`: the first line each side sends.
    Host {
        name: String,
        software: String,
        flags: String,
    },
    /// `USER <name> <host> <login time> <old channel> <new channel> [text]`.
    /// `old` is `None` for a join, `new` is `None` for a leave.
    User {
        name: String,
        host: String,
        since: i64,
        old: Option<u16>,
        new: Option<u16>,
        text: String,
    },
    /// `CMSG <name> <channel> <text>`: a channel message.
    Cmsg {
        name: String,
        channel: u16,
        text: String,
    },
    /// `UMSG <from>[:<nick>] <to> <text>`: a private message.
    Umsg {
        from: String,
        nick: Option<String>,
        to: String,
        text: String,
    },
    /// `TOPI <name> <host> <time> <channel> <text>`: a topic. An empty text
    /// clears it.
    Topi {
        name: String,
        host: String,
        time: i64,
        channel: u16,
        text: String,
    },
    /// `OPER conversd <channel> <name>`: a channel operator.
    Oper {
        channel: u16,
        name: String,
    },
    /// `MODE <channel> <flags>`, e.g. `+t`.
    Mode {
        channel: u16,
        flags: String,
    },
    /// `DEST <node> <n> <software> <hops> <via>`: one entry of the network's
    /// node table. What `n` measures isn't known (it varies over time).
    Dest {
        node: String,
        n: i64,
        software: String,
        hops: i64,
        via: String,
    },
    Ping,
    Pong,
    /// Anything else with the prefix: kept for the log.
    Other(String),
}

/// What a received line was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    Line(Line),
    /// Text without the prefix, for people.
    Text(String),
}

/// Bytes as text: UTF-8 if they are, Latin-1 otherwise.
pub fn decode(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

fn channel(s: &str) -> Option<Option<u16>> {
    if s == "-1" {
        return Some(None);
    }
    s.parse::<u16>().ok().filter(|&c| c <= MAX_CHANNEL).map(Some)
}

/// Splits off `n` space-separated words; the rest (possibly empty) is the
/// remaining text, with only the one separating space removed.
fn words(s: &str, n: usize) -> Option<(Vec<&str>, &str)> {
    let mut out = Vec::with_capacity(n);
    let mut rest = s;
    for _ in 0..n {
        let r = rest.trim_start_matches(' ');
        if r.is_empty() {
            return None;
        }
        let end = r.find(' ').unwrap_or(r.len());
        out.push(&r[..end]);
        rest = &r[end..];
    }
    Some((out, rest.strip_prefix(' ').unwrap_or(rest)))
}

/// Parses one line, without its line ending.
pub fn parse(raw: &[u8]) -> Received {
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    let Some(body) = raw.strip_prefix(PREFIX) else {
        return Received::Text(decode(raw));
    };
    let body = decode(body);
    let (cmd, args) = body.split_once(' ').unwrap_or((&body, ""));
    let other = || Line::Other(body.clone());
    let line = match cmd {
        "HOST" => match words(args, 2) {
            Some((w, flags)) => {
                Line::Host { name: w[0].into(), software: w[1].into(), flags: flags.trim().into() }
            }
            None => other(),
        },
        "USER" => match words(args, 5) {
            Some((w, text)) => match (w[2].parse(), channel(w[3]), channel(w[4])) {
                (Ok(since), Some(old), Some(new)) => Line::User {
                    name: w[0].into(),
                    host: w[1].into(),
                    since,
                    old,
                    new,
                    text: text.into(),
                },
                _ => other(),
            },
            None => other(),
        },
        "CMSG" => match words(args, 2) {
            Some((w, text)) => match channel(w[1]) {
                Some(Some(channel)) => Line::Cmsg { name: w[0].into(), channel, text: text.into() },
                _ => other(),
            },
            None => other(),
        },
        "UMSG" => match words(args, 2) {
            Some((w, text)) => {
                let (from, nick) = match w[0].split_once(':') {
                    Some((f, n)) => (f.to_string(), Some(n.to_string())),
                    None => (w[0].to_string(), None),
                };
                Line::Umsg { from, nick, to: w[1].into(), text: text.into() }
            }
            None => other(),
        },
        "TOPI" => match words(args, 4) {
            Some((w, text)) => match (w[2].parse(), channel(w[3])) {
                (Ok(time), Some(Some(channel))) => Line::Topi {
                    name: w[0].into(),
                    host: w[1].into(),
                    time,
                    channel,
                    text: text.into(),
                },
                _ => other(),
            },
            None => other(),
        },
        "OPER" => match words(args, 3) {
            Some((w, _)) => match channel(w[1]) {
                Some(Some(channel)) => Line::Oper { channel, name: w[2].into() },
                _ => other(),
            },
            None => other(),
        },
        "MODE" => match words(args, 1) {
            Some((w, flags)) => match channel(w[0]) {
                Some(Some(channel)) => Line::Mode { channel, flags: flags.trim().into() },
                _ => other(),
            },
            None => other(),
        },
        "DEST" => match words(args, 5) {
            Some((w, _)) => match (w[1].parse(), w[3].parse()) {
                (Ok(n), Ok(hops)) => Line::Dest {
                    node: w[0].into(),
                    n,
                    software: w[2].into(),
                    hops,
                    via: w[4].into(),
                },
                _ => other(),
            },
            None => other(),
        },
        "PING" => Line::Ping,
        "PONG" => Line::Pong,
        _ => other(),
    };
    Received::Line(line)
}

fn chan(c: Option<u16>) -> String {
    c.map_or_else(|| "-1".to_string(), |c| c.to_string())
}

/// Removes what mustn't travel in a line: control characters (including CR
/// and LF) and anything that isn't text. Leading and trailing spaces go too.
pub fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

/// One word for the line: no spaces, no control characters.
fn word(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() && *c != ' ' && *c != ':').collect()
}

impl Line {
    /// The line as sent, prefix and CR LF included.
    pub fn encode(&self) -> Vec<u8> {
        let body = match self {
            Line::Host { name, software, flags } => {
                format!("HOST {} {} {}", word(name), word(software), word(flags))
            }
            Line::User { name, host, since, old, new, text } => {
                let mut s = format!(
                    "USER {} {} {since} {} {}",
                    word(name),
                    word(host),
                    chan(*old),
                    chan(*new)
                );
                let text = clean(text);
                if !text.is_empty() {
                    s.push(' ');
                    s.push_str(&text);
                }
                s
            }
            Line::Cmsg { name, channel, text } => {
                format!("CMSG {} {channel} {}", word(name), clean(text))
            }
            Line::Umsg { from, nick, to, text } => {
                let from = match nick {
                    Some(n) => format!("{}:{}", word(from), word(n)),
                    None => word(from),
                };
                format!("UMSG {from} {} {}", word(to), clean(text))
            }
            Line::Topi { name, host, time, channel, text } => {
                format!("TOPI {} {} {time} {channel} {}", word(name), word(host), clean(text))
            }
            Line::Oper { channel, name } => format!("OPER conversd {channel} {}", word(name)),
            Line::Mode { channel, flags } => format!("MODE {channel} {}", word(flags)),
            Line::Dest { node, n, software, hops, via } => {
                format!("DEST {} {n} {} {hops} {}", word(node), word(software), word(via))
            }
            Line::Ping => "PING".into(),
            Line::Pong => "PONG -1".into(),
            Line::Other(s) => clean(s),
        };
        let mut out = PREFIX.to_vec();
        out.extend_from_slice(body.as_bytes());
        out.extend_from_slice(b"\r\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(s: &str) -> Line {
        let mut raw = PREFIX.to_vec();
        raw.extend_from_slice(s.as_bytes());
        match parse(&raw) {
            Received::Line(l) => l,
            Received::Text(t) => panic!("text {t}"),
        }
    }

    #[test]
    fn parses_what_the_hub_sends() {
        assert_eq!(
            line("HOST hub_x saupp1.62a Aadmpunfi"),
            Line::Host {
                name: "hub_x".into(),
                software: "saupp1.62a".into(),
                flags: "Aadmpunfi".into()
            }
        );
        assert_eq!(
            line("USER q3def node_b 1797059493 -1 11 Pat, Somewhere"),
            Line::User {
                name: "q3def".into(),
                host: "node_b".into(),
                since: 1_797_059_493,
                old: None,
                new: Some(11),
                text: "Pat, Somewhere".into(),
            }
        );
        assert_eq!(
            line("USER q3def node_b 0 9090 -1"),
            Line::User {
                name: "q3def".into(),
                host: "node_b".into(),
                since: 0,
                old: Some(9090),
                new: None,
                text: String::new(),
            }
        );
        assert_eq!(
            line("CMSG q3def 9090 hello  there"),
            Line::Cmsg { name: "q3def".into(), channel: 9090, text: "hello  there".into() }
        );
        assert_eq!(
            line("UMSG q3def:pat q1abc hi"),
            Line::Umsg {
                from: "q3def".into(),
                nick: Some("pat".into()),
                to: "q1abc".into(),
                text: "hi".into()
            }
        );
        assert_eq!(
            line("TOPI q3def hub_x 1797817511 9090 * Net tonight *"),
            Line::Topi {
                name: "q3def".into(),
                host: "hub_x".into(),
                time: 1_797_817_511,
                channel: 9090,
                text: "* Net tonight *".into(),
            }
        );
        assert_eq!(
            line("OPER conversd 275 q4ghi"),
            Line::Oper { channel: 275, name: "q4ghi".into() }
        );
        assert_eq!(line("MODE 165 +t"), Line::Mode { channel: 165, flags: "+t".into() });
        assert_eq!(
            line("DEST node_c 3 saupp1.62a 2 hub_y"),
            Line::Dest {
                node: "node_c".into(),
                n: 3,
                software: "saupp1.62a".into(),
                hops: 2,
                via: "hub_y".into()
            }
        );
        assert_eq!(line("PING"), Line::Ping);
        assert!(matches!(line("USER q3def"), Line::Other(_)));
        assert!(matches!(line("CMSG q3def 99999 x"), Line::Other(_)));
        assert_eq!(parse(b"* Log in with /name\r"), Received::Text("* Log in with /name".into()));
        // Latin-1 text survives.
        let mut raw = PREFIX.to_vec();
        raw.extend_from_slice(b"CMSG q3def 1 caf\xe9\r");
        assert_eq!(
            parse(&raw),
            Received::Line(Line::Cmsg {
                name: "q3def".into(),
                channel: 1,
                text: "caf\u{e9}".into()
            })
        );
    }

    #[test]
    fn encodes_like_the_capture() {
        let host = Line::Host {
            name: "q1abc".into(),
            software: "ferrite-0.1.0".into(),
            flags: "up".into(),
        };
        assert_eq!(host.encode(), b"/\xff\x80HOST q1abc ferrite-0.1.0 up\r\n");
        let user = Line::User {
            name: "q1abc".into(),
            host: "q1abc".into(),
            since: 5,
            old: None,
            new: Some(9090),
            text: String::new(),
        };
        assert_eq!(user.encode(), b"/\xff\x80USER q1abc q1abc 5 -1 9090\r\n");
        assert_eq!(Line::Pong.encode(), b"/\xff\x80PONG -1\r\n");
        // Control characters (a telnet NOP, a stray CR) never reach the wire.
        let msg =
            Line::Cmsg { name: "q1abc".into(), channel: 9090, text: "a\u{ff}\u{1}\rb ".into() };
        assert_eq!(msg.encode(), b"/\xff\x80CMSG q1abc 9090 a\xc3\xbfb\r\n");
        let msg = Line::Cmsg { name: "q1abc".into(), channel: 9090, text: "a\u{ff}b".into() };
        for l in [user, host, msg] {
            let enc = l.encode();
            assert_eq!(parse(&enc[..enc.len() - 1]), Received::Line(l));
        }
    }
}
