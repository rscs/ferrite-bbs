//! Convers chat: one hub in the daemon that every front end shares.
//!
//! - [`Hub`]: channels, who is in them, topics, and the convers network seen
//!   through the host link. Front ends (IRC, `CONV` at the BBS prompt) hold a
//!   [`Session`] and receive [`Event`]s.
//! - [`proto`]: the convers host-to-host protocol.
//! - [`link`]: the host link to a convers hub, with reconnects.
//!
//! Channels are numbers, 0 to 32767, everywhere: IRC's `#9090` is convers
//! channel 9090. A user's convers name is their account login in lower case.
//!
//! Who may send: when a host link is configured every channel is part of the
//! convers network, and only accounts whose login is a callsign may send to
//! it (channel messages, topics, private messages to remote users). Other
//! accounts can read, and talk to local users privately. Without a link, any
//! account may send. An account with the `no-send` role never sends.

pub mod link;
pub mod proto;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::mpsc;

use crate::proto::{Line, MAX_CHANNEL};

/// The longest text sent in one line, in bytes. Longer text is split. JNOS
/// cuts what it receives at about 242 characters (a 400-character line from
/// the hub showed only that much on a JNOS 2.0r-rc screen, 2026-12-22,
/// though all of it was on the wire), and the cut moves with the length of
/// the sender's name and channel: 200 leaves room for both.
pub const MAX_TEXT: usize = 200;

/// How many events wait for a slow front end before more are dropped.
const QUEUE: usize = 512;

/// Someone in a channel: their display nick, convers name, and host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Who {
    /// Unique among everyone this hub knows. Local users choose theirs;
    /// remote users get their name, or `name|host` when the name is taken.
    pub nick: String,
    pub name: String,
    pub host: String,
}

/// What a front end is told about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Join {
        channel: u16,
        who: Who,
    },
    Part {
        channel: u16,
        who: Who,
        reason: String,
    },
    /// A channel message, or (`channel` None) a private message to this
    /// session. A `notice` is IRC's kind that clients mustn't answer
    /// automatically; the convers link has no such kind, so one from there
    /// is never a notice (F64).
    Message {
        channel: Option<u16>,
        from: Who,
        text: String,
        notice: bool,
    },
    Topic {
        channel: u16,
        by: Who,
        text: String,
    },
    /// A local user changed nick.
    Nick {
        old: Who,
        nick: String,
    },
    /// Someone became a channel operator.
    Op {
        channel: u16,
        nick: String,
    },
    /// For the user, from the system.
    Notice(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topic {
    pub text: String,
    /// The name (not nick) of whoever set it, and their host.
    pub by: String,
    pub host: String,
    pub time: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub who: Who,
    pub op: bool,
    pub local: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInfo {
    pub channel: u16,
    pub users: usize,
    pub topic: Option<String>,
}

/// What `whois` knows about someone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInfo {
    pub who: Who,
    pub local: bool,
    pub text: String,
    pub since: i64,
    pub channels: Vec<u16>,
}

/// After a join: the topic and who's there (the joiner included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    pub topic: Option<Topic>,
    pub members: Vec<Member>,
}

/// Why the hub said no. The text is for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    NoSuchChannel,
    NotInChannel,
    /// Sending to the convers network needs a callsign account.
    CallsignOnly,
    /// The account has the `no-send` role.
    NoSend,
    NoSuchUser,
    NickInUse,
    BadNick,
    /// The channel is `+t` and the user isn't an operator.
    TopicLocked,
    TooManyChannels,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refused::NoSuchChannel => "channels are numbers from 0 to 32767",
            Refused::NotInChannel => "you're not in that channel",
            Refused::CallsignOnly => {
                "only callsign accounts can send to the convers network; you can read"
            }
            Refused::NoSend => "this account can't send",
            Refused::NoSuchUser => "no one by that name is here",
            Refused::NickInUse => "that nick is in use",
            Refused::BadNick => {
                "nicks are letters, digits, and - _ |, and a callsign nick must be your own"
            }
            Refused::TopicLocked => "only channel operators can set the topic here",
            Refused::TooManyChannels => "you're in too many channels",
        })
    }
}

impl std::error::Error for Refused {}

/// Who is connecting, as the front end knows them.
#[derive(Debug, Clone)]
pub struct Account {
    /// The account login.
    pub login: String,
    /// Whether the login is a callsign.
    pub callsign: bool,
    /// The `no-send` role.
    pub no_send: bool,
    /// Shown to others (the registered name, say).
    pub text: String,
}

/// Hub settings.
#[derive(Debug, Clone)]
pub struct Options {
    /// This station's name on the convers network.
    pub host: String,
    /// Whether a host link is configured, which makes every channel part of
    /// the convers network.
    pub linked: bool,
    /// The channel `CONV` joins when none is given.
    pub default_channel: u16,
    /// The most channels one session can be in.
    pub max_channels: usize,
}

#[derive(Debug)]
struct Local {
    who: Who,
    since: i64,
    text: String,
    channels: BTreeSet<u16>,
    /// Announced on the link (callsign accounts).
    announce: bool,
    no_send: bool,
    tx: mpsc::Sender<Event>,
}

#[derive(Debug)]
struct Remote {
    nick: String,
    since: i64,
    text: String,
    channels: BTreeSet<u16>,
}

#[derive(Debug, Default)]
struct Chan {
    topic: Option<Topic>,
    /// The (time, host) of the last topic change accepted, kept when the
    /// topic is cleared: an older change arriving later is ignored (F67).
    topic_at: Option<(i64, String)>,
    modes: BTreeSet<char>,
    /// Operators by name.
    ops: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct Dest {
    n: i64,
    software: String,
    hops: i64,
    via: String,
}

/// The host link, while it's up.
#[derive(Debug)]
struct LinkTx {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    peer: Option<String>,
    since: i64,
}

#[derive(Debug, Default)]
struct State {
    locals: HashMap<u64, Local>,
    /// By (name, host).
    remotes: HashMap<(String, String), Remote>,
    channels: BTreeMap<u16, Chan>,
    dests: BTreeMap<String, Dest>,
    link: Option<LinkTx>,
}

/// The link's state, for `status` and the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkStatus {
    /// The hub's name from its HOST line, once received.
    pub peer: Option<String>,
    pub since: i64,
    pub nodes: usize,
    pub remote_users: usize,
}

/// One node of the convers network, as the hub reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub n: i64,
    pub software: String,
    pub hops: i64,
    pub via: String,
}

#[derive(Debug)]
pub struct Hub {
    pub options: Options,
    state: Mutex<State>,
    next: AtomicU64,
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// A nick: 1 to 30 of letters, digits, `-`, `_`, `|`, and not starting with
/// `-`.
fn nick_chars_ok(nick: &str) -> bool {
    !nick.is_empty()
        && nick.len() <= 30
        && !nick.starts_with('-')
        && nick.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '|'))
}

/// Splits text into pieces of at most [`MAX_TEXT`] bytes, at spaces where it
/// can.
pub fn split_text(text: &str) -> Vec<String> {
    let text = proto::clean(text);
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while rest.len() > MAX_TEXT {
        let mut cut = MAX_TEXT;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if let Some(space) = rest[..cut].rfind(' ').filter(|&i| i > MAX_TEXT / 2) {
            cut = space;
        }
        out.push(rest[..cut].trim_end().to_string());
        rest = rest[cut..].trim_start();
    }
    if !rest.is_empty() {
        out.push(rest.to_string());
    }
    out
}

impl State {
    fn local_in(&self, channel: u16) -> impl Iterator<Item = (&u64, &Local)> {
        self.locals.iter().filter(move |(_, l)| l.channels.contains(&channel))
    }

    fn send_link(&self, line: &Line) {
        if let Some(link) = &self.link {
            let _ = link.tx.send(line.encode());
        }
    }

    fn deliver(&self, id: u64, event: Event) {
        if let Some(l) = self.locals.get(&id)
            && l.tx.try_send(event).is_err()
        {
            tracing::debug!(nick = %l.who.nick, "convers: event dropped for a slow session");
        }
    }

    /// To every local session in `channel` except `except`.
    fn to_channel(&self, channel: u16, except: Option<u64>, event: &Event) {
        let ids: Vec<u64> =
            self.local_in(channel).map(|(id, _)| *id).filter(|id| Some(*id) != except).collect();
        for id in ids {
            self.deliver(id, event.clone());
        }
    }

    /// Whether another announced local session with this name is in
    /// `channel`, so the network already knows the name is there.
    fn name_present(&self, name: &str, channel: u16, except: u64) -> bool {
        self.locals.iter().any(|(id, l)| {
            *id != except && l.announce && l.who.name == name && l.channels.contains(&channel)
        })
    }

    fn nick_taken(&self, nick: &str, except: Option<u64>) -> bool {
        self.locals
            .iter()
            .any(|(id, l)| Some(*id) != except && l.who.nick.eq_ignore_ascii_case(nick))
            || self.remotes.values().any(|r| r.nick.eq_ignore_ascii_case(nick))
    }

    fn remote_who(&self, name: &str, host: &str) -> Who {
        let nick = self
            .remotes
            .get(&(name.to_string(), host.to_string()))
            .map_or_else(|| name.to_string(), |r| r.nick.clone());
        Who { nick, name: name.into(), host: host.into() }
    }

    /// A remote user known only by name (CMSG, UMSG): the one in `channel`
    /// if there is one, else any.
    fn remote_by_name(&self, name: &str, channel: Option<u16>) -> Who {
        let found = self
            .remotes
            .iter()
            .filter(|((n, _), _)| n.eq_ignore_ascii_case(name))
            .max_by_key(|(_, r)| channel.is_some_and(|c| r.channels.contains(&c)));
        match found {
            Some(((n, h), r)) => Who { nick: r.nick.clone(), name: n.clone(), host: h.clone() },
            None => Who { nick: name.into(), name: name.into(), host: "?".into() },
        }
    }

    fn is_op(&self, channel: u16, name: &str) -> bool {
        self.channels.get(&channel).is_some_and(|c| c.ops.contains(name))
    }

    /// Drops channel records nobody is in and that carry nothing worth
    /// keeping.
    fn tidy(&mut self, channel: u16) {
        let empty = self.local_in(channel).next().is_none()
            && !self.remotes.values().any(|r| r.channels.contains(&channel));
        if empty {
            self.channels.remove(&channel);
        }
    }
}

impl Hub {
    pub fn new(options: Options) -> Arc<Self> {
        Arc::new(Self { options, state: Mutex::default(), next: AtomicU64::new(1) })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Joins the hub. `nick` is the nick wanted; with `exact` false a free
    /// variant is chosen when it's taken (the BBS), with `exact` true it's
    /// refused (IRC, which asks again).
    pub fn connect(
        self: &Arc<Self>,
        account: &Account,
        nick: &str,
        exact: bool,
    ) -> Result<(Session, mpsc::Receiver<Event>), Refused> {
        let name = account.login.to_ascii_lowercase();
        let mut st = self.lock();
        let nick = if exact {
            self.check_nick(&st, nick, &name, None)?;
            nick.to_string()
        } else {
            let base: String = nick
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '|'))
                .take(24)
                .collect::<String>()
                .trim_start_matches('-')
                .to_string();
            let base = if base.is_empty() { name.clone() } else { base };
            (0..100)
                .map(|i| if i == 0 { base.clone() } else { format!("{base}{}", "_".repeat(i)) })
                .find(|n| !st.nick_taken(n, None))
                .ok_or(Refused::NickInUse)?
        };
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(QUEUE);
        st.locals.insert(
            id,
            Local {
                who: Who { nick, name, host: self.options.host.clone() },
                since: now(),
                text: proto::clean(&account.text),
                channels: BTreeSet::new(),
                announce: account.callsign,
                no_send: account.no_send,
                tx,
            },
        );
        Ok((Session { hub: self.clone(), id }, rx))
    }

    fn check_nick(
        &self,
        st: &State,
        nick: &str,
        name: &str,
        me: Option<u64>,
    ) -> Result<(), Refused> {
        if !nick_chars_ok(nick) {
            return Err(Refused::BadNick);
        }
        // A nick that is a callsign is a claim to be that station.
        let lower = nick.to_ascii_lowercase();
        if lower != name && lower.parse::<ferrite_core::Callsign>().is_ok() {
            return Err(Refused::BadNick);
        }
        if st.nick_taken(nick, me) {
            return Err(Refused::NickInUse);
        }
        Ok(())
    }

    /// May this session send to `channel` (or, `None`, to the network
    /// privately)?
    fn may_send(&self, l: &Local) -> Result<(), Refused> {
        if l.no_send {
            Err(Refused::NoSend)
        } else if self.options.linked && !l.announce {
            Err(Refused::CallsignOnly)
        } else {
            Ok(())
        }
    }

    fn leave(&self, id: u64, reason: &str) {
        let mut st = self.lock();
        let channels: Vec<u16> =
            st.locals.get(&id).map(|l| l.channels.iter().copied().collect()).unwrap_or_default();
        for c in channels {
            Self::part_locked(&mut st, id, c, reason);
        }
        st.locals.remove(&id);
    }

    fn part_locked(st: &mut State, id: u64, channel: u16, reason: &str) -> bool {
        let Some(l) = st.locals.get_mut(&id) else { return false };
        if !l.channels.remove(&channel) {
            return false;
        }
        let (who, since, announce) = (l.who.clone(), l.since, l.announce);
        st.to_channel(
            channel,
            Some(id),
            &Event::Part { channel, who: who.clone(), reason: reason.into() },
        );
        if announce && !st.name_present(&who.name, channel, id) {
            st.send_link(&Line::User {
                name: who.name.clone(),
                host: who.host.clone(),
                since,
                old: Some(channel),
                new: None,
                text: String::new(),
            });
        }
        st.tidy(channel);
        true
    }

    fn members_locked(st: &State, channel: u16) -> Vec<Member> {
        let mut out: Vec<Member> = st
            .local_in(channel)
            .map(|(_, l)| Member {
                who: l.who.clone(),
                op: st.is_op(channel, &l.who.name),
                local: true,
            })
            .collect();
        out.extend(st.remotes.iter().filter(|(_, r)| r.channels.contains(&channel)).map(
            |((name, host), r)| Member {
                who: Who { nick: r.nick.clone(), name: name.clone(), host: host.clone() },
                op: st.is_op(channel, name),
                local: false,
            },
        ));
        out.sort_by_key(|a| a.who.nick.to_ascii_lowercase());
        out
    }

    /// Who is in `channel`.
    pub fn members(&self, channel: u16) -> Vec<Member> {
        Self::members_locked(&self.lock(), channel)
    }

    /// Channels with someone in them.
    pub fn channels(&self) -> Vec<ChannelInfo> {
        let st = self.lock();
        let mut counts: BTreeMap<u16, usize> = BTreeMap::new();
        for l in st.locals.values() {
            for c in &l.channels {
                *counts.entry(*c).or_default() += 1;
            }
        }
        for r in st.remotes.values() {
            for c in &r.channels {
                *counts.entry(*c).or_default() += 1;
            }
        }
        counts
            .into_iter()
            .map(|(channel, users)| ChannelInfo {
                channel,
                users,
                topic: st
                    .channels
                    .get(&channel)
                    .and_then(|c| c.topic.as_ref())
                    .map(|t| t.text.clone()),
            })
            .collect()
    }

    pub fn topic(&self, channel: u16) -> Option<Topic> {
        self.lock().channels.get(&channel).and_then(|c| c.topic.clone())
    }

    /// A channel's modes, e.g. `+t`, or empty.
    pub fn modes(&self, channel: u16) -> String {
        let st = self.lock();
        match st.channels.get(&channel) {
            Some(c) if !c.modes.is_empty() => format!("+{}", c.modes.iter().collect::<String>()),
            _ => String::new(),
        }
    }

    /// Looks someone up by nick.
    pub fn whois(&self, nick: &str) -> Option<UserInfo> {
        let st = self.lock();
        if let Some(l) = st.locals.values().find(|l| l.who.nick.eq_ignore_ascii_case(nick)) {
            return Some(UserInfo {
                who: l.who.clone(),
                local: true,
                text: l.text.clone(),
                since: l.since,
                channels: l.channels.iter().copied().collect(),
            });
        }
        st.remotes.iter().find(|(_, r)| r.nick.eq_ignore_ascii_case(nick)).map(|((n, h), r)| {
            UserInfo {
                who: Who { nick: r.nick.clone(), name: n.clone(), host: h.clone() },
                local: false,
                text: r.text.clone(),
                since: r.since,
                channels: r.channels.iter().copied().collect(),
            }
        })
    }

    /// Everyone, local and remote.
    pub fn users(&self) -> Vec<UserInfo> {
        let st = self.lock();
        let mut out: Vec<UserInfo> = st
            .locals
            .values()
            .map(|l| UserInfo {
                who: l.who.clone(),
                local: true,
                text: l.text.clone(),
                since: l.since,
                channels: l.channels.iter().copied().collect(),
            })
            .collect();
        out.extend(st.remotes.iter().map(|((n, h), r)| UserInfo {
            who: Who { nick: r.nick.clone(), name: n.clone(), host: h.clone() },
            local: false,
            text: r.text.clone(),
            since: r.since,
            channels: r.channels.iter().copied().collect(),
        }));
        out.sort_by_key(|a| a.who.nick.to_ascii_lowercase());
        out
    }

    /// The link, if it's up.
    pub fn link_status(&self) -> Option<LinkStatus> {
        let st = self.lock();
        st.link.as_ref().map(|l| LinkStatus {
            peer: l.peer.clone(),
            since: l.since,
            nodes: st.dests.len(),
            remote_users: st.remotes.len(),
        })
    }

    /// The convers network's nodes, as the hub last reported them.
    pub fn nodes(&self) -> Vec<Node> {
        self.lock()
            .dests
            .iter()
            .map(|(name, d)| Node {
                name: name.clone(),
                n: d.n,
                software: d.software.clone(),
                hops: d.hops,
                via: d.via.clone(),
            })
            .collect()
    }

    // ---- the host link ----

    /// The link is up: lines for the hub go to `tx`. Tells the hub who is
    /// here.
    pub fn link_up(&self, tx: mpsc::UnboundedSender<Vec<u8>>) {
        let mut st = self.lock();
        st.link = Some(LinkTx { tx, peer: None, since: now() });
        let mut seen: BTreeSet<(String, u16)> = BTreeSet::new();
        let lines: Vec<Line> = st
            .locals
            .values()
            .filter(|l| l.announce)
            .flat_map(|l| l.channels.iter().map(move |c| (l, *c)))
            .filter(|(l, c)| seen.insert((l.who.name.clone(), *c)))
            .map(|(l, c)| Line::User {
                name: l.who.name.clone(),
                host: l.who.host.clone(),
                since: l.since,
                old: None,
                new: Some(c),
                text: l.text.clone(),
            })
            .collect();
        for line in &lines {
            st.send_link(line);
        }
    }

    /// The link is down: everyone it told us about leaves.
    pub fn link_down(&self, reason: &str) {
        let mut st = self.lock();
        let peer = st.link.take().and_then(|l| l.peer).unwrap_or_else(|| "the hub".into());
        let reason = format!("{reason} ({peer})");
        let remotes: Vec<((String, String), Remote)> = st.remotes.drain().collect();
        for ((name, host), r) in remotes {
            let who = Who { nick: r.nick, name, host };
            for c in r.channels {
                st.to_channel(
                    c,
                    None,
                    &Event::Part { channel: c, who: who.clone(), reason: reason.clone() },
                );
            }
        }
        st.dests.clear();
        let ours = self.options.host.clone();
        st.channels.retain(|_, c| {
            c.ops.clear();
            c.modes.clear();
            if c.topic.as_ref().is_some_and(|t| t.host != ours) {
                c.topic = None;
            }
            c.topic.is_some()
        });
    }

    /// A line from the hub. Returns the answer to send, if any.
    pub fn received(&self, line: Line) -> Option<Line> {
        let mut st = self.lock();
        match line {
            Line::Ping => return Some(Line::Pong),
            Line::Host { name, software, .. } => {
                tracing::info!(hub = %name, %software, "convers: hub identified");
                if let Some(l) = st.link.as_mut() {
                    l.peer = Some(name);
                }
            }
            Line::User { name, host, since, old, new, text } => {
                if host.eq_ignore_ascii_case(&self.options.host) {
                    return None; // our own users, looped back
                }
                let key = (name.clone(), host.clone());
                if !st.remotes.contains_key(&key) {
                    new?;
                    // Unique nick: the name, or name|host when it's taken.
                    let nick = if st.nick_taken(&name, None)
                        || st.locals.values().any(|l| l.who.name.eq_ignore_ascii_case(&name))
                    {
                        format!("{name}|{host}")
                    } else {
                        name.clone()
                    };
                    st.remotes.insert(
                        key.clone(),
                        Remote { nick, since, text: String::new(), channels: BTreeSet::new() },
                    );
                }
                let r = st.remotes.get_mut(&key).expect("just inserted");
                if !text.is_empty() {
                    r.text = text;
                }
                let (mut left, mut joined) = (None, None);
                if old != new {
                    left = old.filter(|o| r.channels.remove(o));
                    joined = new.filter(|n| r.channels.insert(*n));
                }
                let gone = r.channels.is_empty();
                let who = st.remote_who(&name, &host);
                if let Some(c) = left {
                    st.to_channel(
                        c,
                        None,
                        &Event::Part { channel: c, who: who.clone(), reason: String::new() },
                    );
                }
                if let Some(c) = joined {
                    st.channels.entry(c).or_default();
                    st.to_channel(c, None, &Event::Join { channel: c, who });
                }
                if gone {
                    st.remotes.remove(&key);
                }
                if let Some(c) = left {
                    st.tidy(c);
                }
            }
            Line::Cmsg { name, channel, text } => {
                let text = proto::clean(&text);
                if !text.is_empty() {
                    let from = st.remote_by_name(&name, Some(channel));
                    st.to_channel(
                        channel,
                        None,
                        &Event::Message { channel: Some(channel), from, text, notice: false },
                    );
                }
            }
            Line::Umsg { from, to, text, .. } => {
                let text = proto::clean(&text);
                let from = st.remote_by_name(&from, None);
                let ids: Vec<u64> = st
                    .locals
                    .iter()
                    .filter(|(_, l)| l.who.name.eq_ignore_ascii_case(&to))
                    .map(|(id, _)| *id)
                    .collect();
                if ids.is_empty() {
                    tracing::debug!(%to, "convers: private message for no one here");
                }
                for id in ids {
                    st.deliver(
                        id,
                        Event::Message {
                            channel: None,
                            from: from.clone(),
                            text: text.clone(),
                            notice: false,
                        },
                    );
                }
            }
            Line::Topi { name, host, time, channel, text } => {
                let text = proto::clean(&text);
                let by = st.remote_who(&name, &host);
                let c = st.channels.entry(channel).or_default();
                // Only a newer change replaces the topic: by time, then host
                // name, so every host settles on the same one (F67).
                let at = (time, host.to_ascii_lowercase());
                if c.topic_at.as_ref().is_some_and(|last| at <= *last) {
                    tracing::debug!(channel, time, %host, "convers: older topic ignored");
                    return None;
                }
                c.topic_at = Some(at);
                c.topic =
                    (!text.is_empty()).then(|| Topic { text: text.clone(), by: name, host, time });
                st.to_channel(channel, None, &Event::Topic { channel, by, text });
            }
            Line::Oper { channel, name } => {
                let added = st.channels.entry(channel).or_default().ops.insert(name.clone());
                if added {
                    let nick = st.remote_by_name(&name, Some(channel)).nick;
                    let nick = st
                        .locals
                        .values()
                        .find(|l| l.who.name == name && l.channels.contains(&channel))
                        .map_or(nick, |l| l.who.nick.clone());
                    st.to_channel(channel, None, &Event::Op { channel, nick });
                }
            }
            Line::Mode { channel, flags } => {
                let c = st.channels.entry(channel).or_default();
                let mut on = true;
                for f in flags.chars() {
                    match f {
                        '+' => on = true,
                        '-' => on = false,
                        f if on => {
                            c.modes.insert(f);
                        }
                        f => {
                            c.modes.remove(&f);
                        }
                    }
                }
            }
            Line::Dest { node, n, software, hops, via } => {
                st.dests.insert(node, Dest { n, software, hops, via });
            }
            Line::Pong => {}
            Line::Other(s) => tracing::debug!(line = %s, "convers: line not understood"),
        }
        None
    }
}

/// One front end's place in the hub. Dropping it leaves every channel.
#[derive(Debug)]
pub struct Session {
    hub: Arc<Hub>,
    id: u64,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.hub.leave(self.id, "");
    }
}

impl Session {
    pub fn hub(&self) -> &Arc<Hub> {
        &self.hub
    }

    pub fn who(&self) -> Who {
        self.hub.lock().locals.get(&self.id).map(|l| l.who.clone()).expect("session is registered")
    }

    pub fn channels(&self) -> Vec<u16> {
        self.hub
            .lock()
            .locals
            .get(&self.id)
            .map(|l| l.channels.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Follows a change of the account's `no-send` role made while it's
    /// connected (F125).
    pub fn set_no_send(&self, no_send: bool) {
        if let Some(l) = self.hub.lock().locals.get_mut(&self.id) {
            l.no_send = no_send;
        }
    }

    /// Whether this session's messages reach channels: false for accounts
    /// that can only read.
    pub fn may_send(&self) -> Result<(), Refused> {
        let st = self.hub.lock();
        let l = st.locals.get(&self.id).expect("session is registered");
        self.hub.may_send(l)
    }

    /// Leaves with a reason that others see.
    pub fn quit(self, reason: &str) {
        self.hub.leave(self.id, reason);
    }

    pub fn join(&self, channel: u16) -> Result<Joined, Refused> {
        if channel > MAX_CHANNEL {
            return Err(Refused::NoSuchChannel);
        }
        let mut st = self.hub.lock();
        let l = st.locals.get_mut(&self.id).expect("session is registered");
        if !l.channels.contains(&channel) && l.channels.len() >= self.hub.options.max_channels {
            return Err(Refused::TooManyChannels);
        }
        if l.channels.insert(channel) {
            let (who, since, announce, text) = (l.who.clone(), l.since, l.announce, l.text.clone());
            st.channels.entry(channel).or_default();
            st.to_channel(channel, Some(self.id), &Event::Join { channel, who: who.clone() });
            if announce && !st.name_present(&who.name, channel, self.id) {
                st.send_link(&Line::User {
                    name: who.name,
                    host: who.host,
                    since,
                    old: None,
                    new: Some(channel),
                    text,
                });
            }
        }
        Ok(Joined {
            topic: st.channels.get(&channel).and_then(|c| c.topic.clone()),
            members: Hub::members_locked(&st, channel),
        })
    }

    pub fn part(&self, channel: u16, reason: &str) -> Result<(), Refused> {
        let mut st = self.hub.lock();
        if Hub::part_locked(&mut st, self.id, channel, reason) {
            Ok(())
        } else {
            Err(Refused::NotInChannel)
        }
    }

    /// Sends text to a channel the session is in. Long text is split.
    pub fn say(&self, channel: u16, text: &str) -> Result<(), Refused> {
        self.say_as(channel, text, false)
    }

    /// [`say`](Self::say), as a notice (IRC NOTICE).
    pub fn say_notice(&self, channel: u16, text: &str) -> Result<(), Refused> {
        self.say_as(channel, text, true)
    }

    fn say_as(&self, channel: u16, text: &str, notice: bool) -> Result<(), Refused> {
        let st = self.hub.lock();
        let l = st.locals.get(&self.id).expect("session is registered");
        if !l.channels.contains(&channel) {
            return Err(Refused::NotInChannel);
        }
        self.hub.may_send(l)?;
        let who = l.who.clone();
        let announce = l.announce;
        for piece in split_text(text) {
            st.to_channel(
                channel,
                Some(self.id),
                &Event::Message {
                    channel: Some(channel),
                    from: who.clone(),
                    text: piece.clone(),
                    notice,
                },
            );
            if announce {
                st.send_link(&Line::Cmsg { name: who.name.clone(), channel, text: piece });
            }
        }
        Ok(())
    }

    /// A private message, to a nick or a convers name, here or on the
    /// network. Returns who it went to.
    pub fn private(&self, to: &str, text: &str) -> Result<Who, Refused> {
        self.private_as(to, text, false)
    }

    /// [`private`](Self::private), as a notice (IRC NOTICE).
    pub fn private_notice(&self, to: &str, text: &str) -> Result<Who, Refused> {
        self.private_as(to, text, true)
    }

    fn private_as(&self, to: &str, text: &str, notice: bool) -> Result<Who, Refused> {
        let st = self.hub.lock();
        let l = st.locals.get(&self.id).expect("session is registered");
        if l.no_send {
            return Err(Refused::NoSend);
        }
        let from = l.who.clone();
        let pieces = split_text(text);
        // A local nick, then a remote nick, then a local name, then a remote
        // name.
        let local_nick: Vec<u64> = st
            .locals
            .iter()
            .filter(|(_, o)| o.who.nick.eq_ignore_ascii_case(to))
            .map(|(id, _)| *id)
            .collect();
        let remote = |by_nick: bool| {
            st.remotes
                .iter()
                .find(|((n, _), r)| {
                    if by_nick {
                        r.nick.eq_ignore_ascii_case(to)
                    } else {
                        n.eq_ignore_ascii_case(to)
                    }
                })
                .map(|((n, h), r)| Who { nick: r.nick.clone(), name: n.clone(), host: h.clone() })
        };
        let local_name: Vec<u64> = st
            .locals
            .iter()
            .filter(|(_, o)| o.who.name.eq_ignore_ascii_case(to))
            .map(|(id, _)| *id)
            .collect();
        let deliver_local = |ids: &[u64]| {
            for id in ids {
                for p in &pieces {
                    st.deliver(
                        *id,
                        Event::Message {
                            channel: None,
                            from: from.clone(),
                            text: p.clone(),
                            notice,
                        },
                    );
                }
            }
            st.locals.get(&ids[0]).map(|o| o.who.clone()).expect("present")
        };
        if !local_nick.is_empty() {
            return Ok(deliver_local(&local_nick));
        }
        let target = remote(true);
        if target.is_none() && !local_name.is_empty() {
            return Ok(deliver_local(&local_name));
        }
        let target = target.or_else(|| remote(false)).ok_or(Refused::NoSuchUser)?;
        self.hub.may_send(l)?;
        let nick = (from.nick != from.name).then(|| from.nick.clone());
        for p in pieces {
            st.send_link(&Line::Umsg {
                from: from.name.clone(),
                nick: nick.clone(),
                to: target.name.clone(),
                text: p,
            });
        }
        Ok(target)
    }

    /// Sets a channel's topic. Returns the text as stored (cleaned, and cut
    /// to the longest a topic may be), which is what everyone sees (F66).
    pub fn set_topic(&self, channel: u16, text: &str) -> Result<String, Refused> {
        let mut st = self.hub.lock();
        let l = st.locals.get(&self.id).expect("session is registered");
        if !l.channels.contains(&channel) {
            return Err(Refused::NotInChannel);
        }
        self.hub.may_send(l)?;
        let (who, announce) = (l.who.clone(), l.announce);
        let locked = st.channels.get(&channel).is_some_and(|c| c.modes.contains(&'t'));
        if locked && !st.is_op(channel, &who.name) {
            return Err(Refused::TopicLocked);
        }
        let text: String = proto::clean(text).chars().take(MAX_TEXT).collect();
        let c = st.channels.entry(channel).or_default();
        // A change made here is the newest, even if a peer's clock is ahead.
        let time = now().max(c.topic_at.as_ref().map_or(0, |(t, _)| t + 1));
        c.topic_at = Some((time, who.host.to_ascii_lowercase()));
        c.topic = (!text.is_empty()).then(|| Topic {
            text: text.clone(),
            by: who.name.clone(),
            host: who.host.clone(),
            time,
        });
        st.to_channel(
            channel,
            Some(self.id),
            &Event::Topic { channel, by: who.clone(), text: text.clone() },
        );
        if announce {
            st.send_link(&Line::Topi {
                name: who.name,
                host: who.host,
                time,
                channel,
                text: text.clone(),
            });
        }
        Ok(text)
    }

    /// Changes nick. Others in shared channels are told.
    pub fn set_nick(&self, nick: &str) -> Result<(), Refused> {
        let mut st = self.hub.lock();
        let l = st.locals.get(&self.id).expect("session is registered");
        let (old, channels) = (l.who.clone(), l.channels.clone());
        if old.nick == nick {
            return Ok(());
        }
        let case_only = old.nick.eq_ignore_ascii_case(nick);
        if !case_only {
            self.hub.check_nick(&st, nick, &old.name, Some(self.id))?;
        } else if !nick_chars_ok(nick) {
            return Err(Refused::BadNick);
        }
        st.locals.get_mut(&self.id).expect("present").who.nick = nick.to_string();
        let ids: BTreeSet<u64> = st
            .locals
            .iter()
            .filter(|(id, o)| **id != self.id && o.channels.iter().any(|c| channels.contains(c)))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            st.deliver(id, Event::Nick { old: old.clone(), nick: nick.to_string() });
        }
        Ok(())
    }

    /// Whether `nick` is free for this session, without taking it.
    pub fn nick_free(&self, nick: &str) -> Result<(), Refused> {
        let st = self.hub.lock();
        let name = st.locals.get(&self.id).map(|l| l.who.name.clone()).unwrap_or_default();
        self.hub.check_nick(&st, nick, &name, Some(self.id))
    }
}

#[cfg(test)]
mod tests;
