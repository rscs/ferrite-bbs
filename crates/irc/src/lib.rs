//! IRC server: convers chat for IRC clients.
//!
//! - Channels are convers channels: `#9090` is channel 9090. Nothing else
//!   exists, so no channel can be created by mistake.
//! - Every connection logs in with a BBS account, by SASL PLAIN (IRCv3) or by
//!   `PASS login:password` (or `PASS password`, with the nick as the login).
//! - Capabilities: `sasl`, `server-time`, `echo-message`, `multi-prefix`.
//! - Only callsign accounts send to the convers network (see
//!   `ferrite-convers`); others can read.

pub mod message;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferrite_convers::{Account, Event, Hub, Refused, Session, Who};
use ferrite_core::Callsign;
use ferrite_store::{StoreHandle, User};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, WriteHalf};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::message::{Message, channel, safe};

/// The longest line accepted from a client, tags included (IRCv3 allows
/// 8191 bytes of tags plus 512 of message).
const MAX_LINE: usize = 8704;
/// Send a PING after this long without hearing from the client...
const PING_AFTER: Duration = Duration::from_secs(120);
/// ...and give up this long after that.
const PING_TIMEOUT: Duration = Duration::from_secs(120);
/// Time allowed to log in.
const REGISTER_WITHIN: Duration = Duration::from_secs(60);

const CAPS: &[&str] = &["echo-message", "multi-prefix", "sasl", "server-time"];

#[derive(Debug)]
pub struct Server {
    pub hub: Arc<Hub>,
    pub store: StoreHandle,
    /// The server name shown to clients.
    pub hostname: String,
    /// Whether a TLS port is offered ([tls] is set). IRC has no STARTTLS,
    /// so with one, plain-port logins are refused unless `plaintext_auth`
    /// (the rule in `ferrite_mailbox::auth::password_allowed`).
    pub tls_offered: bool,
    pub plaintext_auth: bool,
}

#[derive(Debug, Default)]
struct Caps {
    echo: bool,
    multi_prefix: bool,
    server_time: bool,
}

enum Flow {
    Continue,
    Close,
}

struct Conn<'a, S> {
    server: &'a Server,
    out: WriteHalf<S>,
    peer: SocketAddr,
    /// Came in on a TLS port.
    secure: bool,
    caps: Caps,
    /// CAP LS or REQ seen and END not yet: registration waits.
    negotiating: bool,
    nick: Option<String>,
    got_user: bool,
    pass: Option<String>,
    account: Option<User>,
    /// SASL PLAIN in progress: the base64 so far.
    sasl: Option<String>,
    session: Option<Session>,
    away: Option<String>,
    /// Fake lag: sending to the hub costs a second each; more than ten
    /// seconds ahead and the connection waits.
    lag: Instant,
}

fn mask(who: &Who) -> String {
    format!("{}!{}@{}", who.nick, who.name, who.host)
}

fn chan(c: u16) -> String {
    format!("#{c}")
}

fn server_time() -> String {
    let now = jiff::Timestamp::now();
    format!("{}.{:03}Z", now.strftime("%Y-%m-%dT%H:%M:%S"), now.subsec_millisecond())
}

/// CTCP: `\x01ACTION waves\x01` is "waves" as an action; other CTCP isn't
/// carried.
enum Text<'t> {
    Plain(&'t str),
    Action(&'t str),
    Ctcp,
}

fn ctcp(text: &str) -> Text<'_> {
    match text.strip_prefix('\u{1}') {
        None => Text::Plain(text),
        Some(inner) => {
            let inner = inner.strip_suffix('\u{1}').unwrap_or(inner);
            match inner.strip_prefix("ACTION ") {
                Some(a) => Text::Action(a),
                None => Text::Ctcp,
            }
        }
    }
}

impl Server {
    /// Serves one connection (plain or already inside TLS).
    /// Serves one connection on a plain port.
    pub async fn session<S>(&self, stream: S, peer: SocketAddr) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.serve(stream, peer, false).await
    }

    /// Serves one connection that is already TLS (`listen_tls`).
    pub async fn session_tls<S>(&self, stream: S, peer: SocketAddr) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.serve(stream, peer, true).await
    }

    async fn serve<S>(&self, stream: S, peer: SocketAddr, secure: bool) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let (read, out) = tokio::io::split(stream);
        let mut read = BufReader::new(read);
        let mut conn = Conn {
            server: self,
            out,
            peer,
            secure,
            caps: Caps::default(),
            negotiating: false,
            nick: None,
            got_user: false,
            pass: None,
            account: None,
            sasl: None,
            session: None,
            away: None,
            lag: Instant::now(),
        };
        let mut rx: Option<mpsc::Receiver<Event>> = None;
        let mut buf = Vec::new();
        let mut heard = Instant::now();
        let mut pinged = false;
        let started = Instant::now();
        loop {
            let deadline = if conn.session.is_none() {
                started + REGISTER_WITHIN
            } else if pinged {
                heard + PING_AFTER + PING_TIMEOUT
            } else {
                heard + PING_AFTER
            };
            tokio::select! {
                // read_until keeps partial input in `buf` if another branch
                // wins.
                r = read.read_until(b'\n', &mut buf) => {
                    if r? == 0 {
                        break;
                    }
                    if buf.last() != Some(&b'\n') && buf.len() <= MAX_LINE {
                        continue;
                    }
                    let line = std::mem::take(&mut buf);
                    heard = Instant::now();
                    pinged = false;
                    if line.len() > MAX_LINE {
                        conn.numeric("417", &["Input line was too long"]).await?;
                        continue;
                    }
                    let line = ferrite_convers::proto::decode(&line);
                    let Some(msg) = Message::parse(&line) else { continue };
                    match conn.handle(msg, &mut rx).await? {
                        Flow::Continue => {}
                        Flow::Close => break,
                    }
                }
                Some(event) = async { match rx.as_mut() { Some(r) => r.recv().await, None => None } } => {
                    conn.event(event).await?;
                }
                () = tokio::time::sleep_until(deadline) => {
                    if conn.session.is_none() {
                        conn.send("ERROR :Closing link: no login in time").await?;
                        break;
                    }
                    if pinged {
                        if let Some(s) = conn.session.take() {
                            s.quit("ping timeout");
                        }
                        conn.send("ERROR :Closing link: ping timeout").await?;
                        break;
                    }
                    pinged = true;
                    let line = format!("PING :{}", self.hostname);
                    conn.send(&line).await?;
                }
            }
        }
        if let Some(s) = conn.session.take() {
            s.quit("connection closed");
        }
        let _ = conn.out.shutdown().await;
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Conn<'_, S> {
    async fn send(&mut self, line: &str) -> io::Result<()> {
        let mut bytes = safe(line).into_bytes();
        bytes.extend_from_slice(b"\r\n");
        self.out.write_all(&bytes).await?;
        self.out.flush().await
    }

    /// A line from someone else, with a server-time tag when asked for.
    async fn relay(&mut self, line: &str) -> io::Result<()> {
        if self.caps.server_time {
            let tagged = format!("@time={} {line}", server_time());
            self.send(&tagged).await
        } else {
            self.send(line).await
        }
    }

    fn me(&self) -> String {
        self.nick.clone().unwrap_or_else(|| "*".into())
    }

    fn my_mask(&self) -> String {
        match &self.session {
            Some(s) => mask(&s.who()),
            None => format!("{}!*@*", self.me()),
        }
    }

    /// `:server CODE me params...`; the last parameter is sent as trailing.
    async fn numeric(&mut self, code: &str, params: &[&str]) -> io::Result<()> {
        let mut line = format!(":{} {code} {}", self.server.hostname, self.me());
        for (i, p) in params.iter().enumerate() {
            line.push(' ');
            if i + 1 == params.len() {
                line.push(':');
            }
            line.push_str(p);
        }
        self.send(&line).await
    }

    async fn notice(&mut self, text: &str) -> io::Result<()> {
        let line = format!(":{} NOTICE {} :{text}", self.server.hostname, self.me());
        self.send(&line).await
    }

    async fn pace(&mut self) {
        let now = Instant::now();
        self.lag = self.lag.max(now) + Duration::from_secs(1);
        let ahead = self.lag.saturating_duration_since(now);
        if ahead > Duration::from_secs(10) {
            tokio::time::sleep(ahead - Duration::from_secs(10)).await;
        }
    }

    async fn handle(
        &mut self,
        msg: Message,
        rx: &mut Option<mpsc::Receiver<Event>>,
    ) -> io::Result<Flow> {
        let registered = self.session.is_some();
        // The account as it is now, before each command but keepalives and
        // QUIT (F125).
        if registered
            && !matches!(msg.command.as_str(), "PING" | "PONG" | "QUIT")
            && let Some(old) = self.account.clone()
        {
            match ferrite_mailbox::auth::current(&self.server.store, &old).await {
                Ok(Some(fresh)) => {
                    if let Some(s) = &self.session {
                        s.set_no_send(!ferrite_mailbox::access::may_send(&fresh));
                    }
                    self.account = Some(fresh);
                }
                Ok(None) => {
                    tracing::info!(user = %old.login, "irc: account disabled or removed; closing");
                    self.send("ERROR :Closing link: this account is no longer active").await?;
                    return Ok(Flow::Close);
                }
                Err(_) => {
                    let me = self.me();
                    self.send(&format!(
                        ":{} NOTICE {me} :Your account can't be checked just now; try again",
                        self.server.hostname
                    ))
                    .await?;
                    return Ok(Flow::Continue);
                }
            }
        }
        match msg.command.as_str() {
            "CAP" => {
                self.cap(&msg).await?;
                if msg.param(0).is_some_and(|c| c.eq_ignore_ascii_case("END")) {
                    return self.try_register(rx).await;
                }
            }
            "AUTHENTICATE" => self.authenticate(&msg).await?,
            "PASS" if registered => self.numeric("462", &["You may not reregister"]).await?,
            "PASS" => self.pass = msg.param(0).map(String::from),
            "NICK" => match msg.param(0).filter(|n| !n.is_empty()) {
                None => self.numeric("431", &["No nickname given"]).await?,
                Some(n) if registered => {
                    let n = n.to_string();
                    let old = self.my_mask();
                    let result = self.session.as_ref().expect("registered").set_nick(&n);
                    match result {
                        Ok(()) => {
                            self.nick = Some(n.clone());
                            self.send(&format!(":{old} NICK :{n}")).await?;
                        }
                        Err(e) => self.nick_refused(&n, e).await?,
                    }
                }
                Some(n) => {
                    self.nick = Some(n.to_string());
                    return self.try_register(rx).await;
                }
            },
            "USER" if registered => self.numeric("462", &["You may not reregister"]).await?,
            "USER" => {
                if msg.params.len() < 4 {
                    self.numeric("461", &["USER", "Not enough parameters"]).await?;
                } else {
                    self.got_user = true;
                    return self.try_register(rx).await;
                }
            }
            "PING" => {
                let token = msg.param(0).unwrap_or("").to_string();
                let line = format!(":{0} PONG {0} :{token}", self.server.hostname);
                self.send(&line).await?;
            }
            "PONG" => {}
            "QUIT" => {
                if let Some(s) = self.session.take() {
                    s.quit(&safe(msg.param(0).unwrap_or("")));
                }
                self.send("ERROR :Closing link").await?;
                return Ok(Flow::Close);
            }
            _ if !registered => self.numeric("451", &["You have not registered"]).await?,
            "JOIN" => self.join(&msg).await?,
            "PART" => self.part(&msg).await?,
            "PRIVMSG" | "NOTICE" => self.privmsg(&msg).await?,
            "TOPIC" => self.topic(&msg).await?,
            "NAMES" => match msg.param(0) {
                Some(list) => {
                    for name in list.split(',').map(String::from).collect::<Vec<_>>() {
                        match channel(&name) {
                            Some(c) => self.names(c).await?,
                            None => self.numeric("366", &[&name, "End of /NAMES list"]).await?,
                        }
                    }
                }
                None => self.numeric("366", &["*", "End of /NAMES list"]).await?,
            },
            "LIST" => {
                self.numeric("321", &["Channel", "Users  Name"]).await?;
                for c in self.server.hub.channels() {
                    let (n, users) = (chan(c.channel), c.users.to_string());
                    self.numeric("322", &[&n, &users, &c.topic.unwrap_or_default()]).await?;
                }
                self.numeric("323", &["End of /LIST"]).await?;
            }
            "WHO" => self.who(msg.param(0).unwrap_or("*")).await?,
            "WHOIS" => {
                // WHOIS [server] nick
                let target = msg.params.last().cloned().unwrap_or_default();
                self.whois(&target).await?;
            }
            "MODE" => self.mode(&msg).await?,
            "AWAY" => match msg.param(0).filter(|t| !t.is_empty()) {
                Some(t) => {
                    self.away = Some(t.to_string());
                    self.numeric("306", &["You have been marked as being away"]).await?;
                }
                None => {
                    self.away = None;
                    self.numeric("305", &["You are no longer marked as being away"]).await?;
                }
            },
            "ISON" => {
                let hub = self.server.hub.clone();
                let on: Vec<String> = msg
                    .params
                    .iter()
                    .flat_map(|p| p.split(' '))
                    .filter_map(|n| hub.whois(n).map(|u| u.who.nick))
                    .collect();
                self.numeric("303", &[&on.join(" ")]).await?;
            }
            "USERHOST" => {
                let hub = self.server.hub.clone();
                let found: Vec<String> = msg
                    .params
                    .iter()
                    .take(5)
                    .filter_map(|n| hub.whois(n))
                    .map(|u| format!("{}=+{}@{}", u.who.nick, u.who.name, u.who.host))
                    .collect();
                self.numeric("302", &[&found.join(" ")]).await?;
            }
            "MOTD" => self.motd().await?,
            "LUSERS" => {
                let users = self.server.hub.users();
                let local = users.iter().filter(|u| u.local).count();
                let text = format!(
                    "There are {} users: {local} here, {} on the convers network",
                    users.len(),
                    users.len() - local
                );
                self.numeric("251", &[&text]).await?;
            }
            "VERSION" => {
                let v = format!("ferrite-{}", env!("CARGO_PKG_VERSION"));
                let host = self.server.hostname.clone();
                self.numeric("351", &[&v, &host, "convers chat"]).await?;
            }
            "TIME" => {
                let host = self.server.hostname.clone();
                let now = jiff::Timestamp::now().strftime("%Y-%m-%d %H:%M:%S UTC").to_string();
                self.numeric("391", &[&host, &now]).await?;
            }
            "WHOWAS" => {
                let n = msg.param(0).unwrap_or("*").to_string();
                self.numeric("406", &[&n, "There was no such nickname"]).await?;
                self.numeric("369", &[&n, "End of WHOWAS"]).await?;
            }
            other => {
                let other = other.to_string();
                self.numeric("421", &[&other, "Unknown command"]).await?;
            }
        }
        Ok(Flow::Continue)
    }

    async fn cap(&mut self, msg: &Message) -> io::Result<()> {
        let sub = msg.param(0).unwrap_or("").to_ascii_uppercase();
        let me = self.me();
        let host = self.server.hostname.clone();
        match sub.as_str() {
            "LS" => {
                if self.session.is_none() {
                    self.negotiating = true;
                }
                let v302 =
                    msg.param(1).and_then(|v| v.parse::<u32>().ok()).is_some_and(|v| v >= 302);
                let list: Vec<String> = CAPS
                    .iter()
                    .map(|c| if *c == "sasl" && v302 { "sasl=PLAIN".into() } else { c.to_string() })
                    .collect();
                self.send(&format!(":{host} CAP {me} LS :{}", list.join(" "))).await?;
            }
            "LIST" => {
                let mut on = Vec::new();
                if self.caps.echo {
                    on.push("echo-message");
                }
                if self.caps.multi_prefix {
                    on.push("multi-prefix");
                }
                if self.caps.server_time {
                    on.push("server-time");
                }
                self.send(&format!(":{host} CAP {me} LIST :{}", on.join(" "))).await?;
            }
            "REQ" => {
                if self.session.is_none() {
                    self.negotiating = true;
                }
                let wanted = msg.param(1).unwrap_or("").to_string();
                let items: Vec<(bool, &str)> = wanted
                    .split(' ')
                    .filter(|c| !c.is_empty())
                    .map(|c| match c.strip_prefix('-') {
                        Some(c) => (false, c),
                        None => (true, c),
                    })
                    .collect();
                if items.is_empty() || items.iter().any(|(_, c)| !CAPS.contains(c)) {
                    self.send(&format!(":{host} CAP {me} NAK :{wanted}")).await?;
                } else {
                    for (on, c) in items {
                        match c {
                            "echo-message" => self.caps.echo = on,
                            "multi-prefix" => self.caps.multi_prefix = on,
                            "server-time" => self.caps.server_time = on,
                            _ => {} // sasl: nothing to switch
                        }
                    }
                    self.send(&format!(":{host} CAP {me} ACK :{wanted}")).await?;
                }
            }
            "END" => self.negotiating = false,
            _ => {
                let sub = msg.param(0).unwrap_or("").to_string();
                self.numeric("410", &[&sub, "Invalid CAP command"]).await?;
            }
        }
        Ok(())
    }

    /// Whether this connection may log in with a password (see
    /// `ferrite_mailbox::auth::password_allowed`).
    fn password_allowed(&self) -> bool {
        ferrite_mailbox::auth::password_allowed(
            self.secure,
            self.server.tls_offered,
            self.server.plaintext_auth,
        )
    }

    async fn notice_tls_needed(&mut self) -> io::Result<()> {
        let host = self.server.hostname.clone();
        self.send(&format!(
            ":{host} NOTICE * :Logins need TLS on this server: connect to its TLS port"
        ))
        .await
    }

    async fn authenticate(&mut self, msg: &Message) -> io::Result<()> {
        if self.session.is_some() || self.account.is_some() {
            return self.numeric("907", &["You have already authenticated"]).await;
        }
        let arg = msg.param(0).unwrap_or("").to_string();
        if arg == "*" {
            self.sasl = None;
            return self.numeric("906", &["SASL authentication aborted"]).await;
        }
        if !self.password_allowed() {
            self.sasl = None;
            self.notice_tls_needed().await?;
            return self.numeric("904", &["SASL authentication failed"]).await;
        }
        let Some(so_far) = self.sasl.as_mut() else {
            if arg.eq_ignore_ascii_case("PLAIN") {
                self.sasl = Some(String::new());
                return self.send("AUTHENTICATE +").await;
            }
            self.numeric("908", &["PLAIN", "are available SASL mechanisms"]).await?;
            return self.numeric("904", &["SASL authentication failed"]).await;
        };
        if arg != "+" {
            so_far.push_str(&arg);
        }
        if so_far.len() > 4096 {
            self.sasl = None;
            return self.numeric("905", &["SASL message too long"]).await;
        }
        if arg.len() == 400 {
            return Ok(()); // more to come
        }
        let data = self.sasl.take().unwrap_or_default();
        let user = match ferrite_mailbox::auth::sasl_plain(&data) {
            Some((login, password)) => {
                ferrite_mailbox::auth::verify(&self.server.store, &login, &password).await
            }
            None => None,
        };
        match user {
            Some(u) => {
                let acct = u.login.to_ascii_lowercase();
                let m = format!("{}!{acct}@{}", self.me(), self.server.hub.options.host);
                let text = format!("You are now logged in as {acct}");
                self.numeric("900", &[&m, &acct, &text]).await?;
                self.numeric("903", &["SASL authentication successful"]).await?;
                tracing::info!(user = %u.login, peer = %self.peer, "irc: logged in (SASL)");
                self.account = Some(u);
            }
            None => {
                tracing::info!(peer = %self.peer, "irc: SASL login failed");
                self.numeric("904", &["SASL authentication failed"]).await?;
            }
        }
        Ok(())
    }

    async fn nick_refused(&mut self, nick: &str, e: Refused) -> io::Result<()> {
        let text = e.to_string();
        match e {
            Refused::NickInUse => self.numeric("433", &[nick, &text]).await,
            _ => self.numeric("432", &[nick, &text]).await,
        }
    }

    async fn try_register(&mut self, rx: &mut Option<mpsc::Receiver<Event>>) -> io::Result<Flow> {
        if self.session.is_some() || self.negotiating || !self.got_user {
            return Ok(Flow::Continue);
        }
        let Some(nick) = self.nick.clone() else { return Ok(Flow::Continue) };
        if self.account.is_none() && !self.password_allowed() {
            self.notice_tls_needed().await?;
            self.numeric("464", &["Logins need TLS here: use the TLS port"]).await?;
            self.send("ERROR :Closing link: login needs TLS").await?;
            return Ok(Flow::Close);
        }
        if self.account.is_none() {
            let Some(pass) = self.pass.take() else {
                self.numeric(
                    "464",
                    &["Log in with your BBS account: SASL PLAIN, or PASS login:password"],
                )
                .await?;
                self.send("ERROR :Closing link: login required").await?;
                return Ok(Flow::Close);
            };
            let (login, password) = match pass.split_once(':') {
                Some((l, p)) => (l.to_string(), p.to_string()),
                None => (nick.clone(), pass),
            };
            match ferrite_mailbox::auth::verify(&self.server.store, &login, &password).await {
                Some(u) => {
                    tracing::info!(user = %u.login, peer = %self.peer, "irc: logged in (PASS)");
                    self.account = Some(u);
                }
                None => {
                    tracing::info!(peer = %self.peer, "irc: login failed");
                    self.numeric("464", &["Password incorrect"]).await?;
                    self.send("ERROR :Closing link: login failed").await?;
                    return Ok(Flow::Close);
                }
            }
        }
        let user = self.account.clone().expect("set above");
        let account = Account {
            login: user.login.clone(),
            callsign: user.login.parse::<Callsign>().is_ok(),
            no_send: user.has_role("no-send"),
            text: user.name.clone().unwrap_or_default(),
        };
        match self.server.hub.connect(&account, &nick, true) {
            Ok((session, events)) => {
                self.session = Some(session);
                *rx = Some(events);
            }
            Err(e) => {
                self.nick_refused(&nick, e).await?;
                return Ok(Flow::Continue);
            }
        }
        self.welcome().await?;
        Ok(Flow::Continue)
    }

    async fn welcome(&mut self) -> io::Result<()> {
        let host = self.server.hostname.clone();
        let version = format!("ferrite-{}", env!("CARGO_PKG_VERSION"));
        let me = self.me();
        self.numeric("001", &[&format!("Welcome to convers chat, {me}")]).await?;
        self.numeric("002", &[&format!("Your host is {host}, running {version}")]).await?;
        self.numeric("003", &["Channels here are convers channels"]).await?;
        self.numeric("004", &[&host, &version, "o", "ot"]).await?;
        let max = self.server.hub.options.max_channels;
        let isupport = format!(
            "CASEMAPPING=ascii CHANTYPES=# CHANLIMIT=#:{max} CHANNELLEN=6 CHANMODES=,,,t \
             NICKLEN=30 PREFIX=(o)@ TOPICLEN={} NETWORK=convers",
            ferrite_convers::MAX_TEXT
        );
        let mut params: Vec<&str> = isupport.split(' ').collect();
        params.push("are supported by this server");
        self.numeric("005", &params).await?;
        self.motd().await
    }

    async fn motd(&mut self) -> io::Result<()> {
        let host = self.server.hostname.clone();
        let mut lines =
            vec!["Channels are convers channels, #0 to #32767: /join #9090".to_string()];
        let hub = self.server.hub.clone();
        if hub.options.linked {
            match hub.link_status().and_then(|l| l.peer) {
                Some(p) => {
                    lines.push(format!("They're shared with the convers network through {p}."))
                }
                None => lines.push(
                    "They're shared with the convers network (the link is down just now).".into(),
                ),
            }
        } else {
            lines.push("Chat is local to this station.".into());
        }
        if let Some(s) = &self.session {
            lines.push(format!("Your convers name is {}.", s.who().name));
            if let Err(e) = s.may_send() {
                lines.push(format!("Note: {e}."));
            }
        }
        self.numeric("375", &[&format!("- {host} message of the day")]).await?;
        for l in lines {
            self.numeric("372", &[&format!("- {l}")]).await?;
        }
        self.numeric("376", &["End of /MOTD command"]).await
    }

    fn session(&self) -> &Session {
        self.session.as_ref().expect("registered")
    }

    async fn join(&mut self, msg: &Message) -> io::Result<()> {
        let Some(list) = msg.param(0).map(String::from) else {
            return self.numeric("461", &["JOIN", "Not enough parameters"]).await;
        };
        if list == "0" {
            for c in self.session().channels() {
                let _ = self.session().part(c, "");
                let line = format!(":{} PART {}", self.my_mask(), chan(c));
                self.send(&line).await?;
            }
            return Ok(());
        }
        for name in list.split(',') {
            let Some(c) = channel(name) else {
                self.numeric("403", &[name, "No such channel: channels are #0 to #32767"]).await?;
                continue;
            };
            if self.session().channels().contains(&c) {
                continue;
            }
            match self.session().join(c) {
                Ok(joined) => {
                    let line = format!(":{} JOIN {}", self.my_mask(), chan(c));
                    self.send(&line).await?;
                    if let Some(t) = &joined.topic {
                        self.numeric("332", &[&chan(c), &t.text]).await?;
                        let by = format!("{}@{}", t.by, t.host);
                        self.numeric("333", &[&chan(c), &by, &t.time.to_string()]).await?;
                    }
                    self.names(c).await?;
                }
                Err(Refused::TooManyChannels) => {
                    self.numeric("405", &[&chan(c), &Refused::TooManyChannels.to_string()]).await?;
                }
                Err(e) => self.numeric("403", &[&chan(c), &e.to_string()]).await?,
            }
        }
        Ok(())
    }

    async fn part(&mut self, msg: &Message) -> io::Result<()> {
        let Some(list) = msg.param(0).map(String::from) else {
            return self.numeric("461", &["PART", "Not enough parameters"]).await;
        };
        let reason = safe(msg.param(1).unwrap_or(""));
        for name in list.split(',') {
            let ok = channel(name).map(|c| self.session().part(c, &reason));
            match ok {
                Some(Ok(())) => {
                    let mut line = format!(":{} PART {name}", self.my_mask());
                    if !reason.is_empty() {
                        line.push_str(&format!(" :{reason}"));
                    }
                    self.send(&line).await?;
                }
                Some(Err(_)) => self.numeric("442", &[name, "You're not on that channel"]).await?,
                None => self.numeric("403", &[name, "No such channel"]).await?,
            }
        }
        Ok(())
    }

    async fn privmsg(&mut self, msg: &Message) -> io::Result<()> {
        let notice = msg.command == "NOTICE";
        let (Some(targets), Some(text)) = (msg.param(0).map(String::from), msg.param(1)) else {
            if !notice {
                self.numeric("411", &["No recipient given"]).await?;
            }
            return Ok(());
        };
        let raw = text.to_string();
        let text = match ctcp(&raw) {
            Text::Plain(t) => t.to_string(),
            Text::Action(a) => format!("* {} {a}", self.me()),
            Text::Ctcp => return Ok(()),
        };
        if text.trim().is_empty() {
            if !notice {
                self.numeric("412", &["No text to send"]).await?;
            }
            return Ok(());
        }
        for target in targets.split(',').take(4) {
            let result = if target.starts_with('#') {
                match channel(target) {
                    Some(c) => {
                        self.pace().await;
                        if notice {
                            self.session().say_notice(c, &text).map(|()| None)
                        } else {
                            self.session().say(c, &text).map(|()| None)
                        }
                    }
                    None => Err(Refused::NoSuchChannel),
                }
            } else {
                self.pace().await;
                if notice {
                    self.session().private_notice(target, &text).map(Some)
                } else {
                    self.session().private(target, &text).map(Some)
                }
            };
            match result {
                Ok(_) => {
                    if self.caps.echo {
                        let line = format!(":{} {} {target} :{raw}", self.my_mask(), msg.command);
                        self.relay(&line).await?;
                    }
                }
                Err(_) if notice => {}
                Err(Refused::NoSuchUser) => {
                    self.numeric("401", &[target, "No such nick/channel"]).await?
                }
                Err(Refused::NoSuchChannel) => {
                    self.numeric("403", &[target, "No such channel"]).await?
                }
                Err(e) => self.numeric("404", &[target, &format!("Cannot send: {e}")]).await?,
            }
        }
        Ok(())
    }

    async fn topic(&mut self, msg: &Message) -> io::Result<()> {
        let Some(name) = msg.param(0).map(String::from) else {
            return self.numeric("461", &["TOPIC", "Not enough parameters"]).await;
        };
        let Some(c) = channel(&name) else {
            return self.numeric("403", &[&name, "No such channel"]).await;
        };
        match msg.param(1) {
            None => match self.server.hub.topic(c) {
                Some(t) => {
                    self.numeric("332", &[&name, &t.text]).await?;
                    let by = format!("{}@{}", t.by, t.host);
                    self.numeric("333", &[&name, &by, &t.time.to_string()]).await
                }
                None => self.numeric("331", &[&name, "No topic is set"]).await,
            },
            Some(text) => {
                let text = text.to_string();
                self.pace().await;
                match self.session().set_topic(c, &text) {
                    // What the hub stored, as everyone else sees it (F66).
                    Ok(stored) => {
                        let line = format!(":{} TOPIC {name} :{stored}", self.my_mask());
                        self.send(&line).await
                    }
                    Err(Refused::NotInChannel) => {
                        self.numeric("442", &[&name, "You're not on that channel"]).await
                    }
                    Err(Refused::TopicLocked) => {
                        self.numeric("482", &[&name, "You're not a channel operator"]).await
                    }
                    Err(e) => {
                        self.numeric("404", &[&name, &format!("Cannot set the topic: {e}")]).await
                    }
                }
            }
        }
    }

    async fn names(&mut self, c: u16) -> io::Result<()> {
        let members = self.server.hub.members(c);
        let names: Vec<String> = members
            .iter()
            .map(|m| format!("{}{}", if m.op { "@" } else { "" }, m.who.nick))
            .collect();
        // Each reply within 512 bytes, CRLF included: as many whole names as
        // fit after the prefix (F65).
        let prefix = format!(":{} 353 {} = {} :", self.server.hostname, self.me(), chan(c));
        let room = 510usize.saturating_sub(prefix.len()).max(64);
        for line in pack(&names, room) {
            self.numeric("353", &["=", &chan(c), &line]).await?;
        }
        self.numeric("366", &[&chan(c), "End of /NAMES list"]).await
    }

    async fn who(&mut self, target: &str) -> io::Result<()> {
        let host = self.server.hostname.clone();
        let hub = self.server.hub.clone();
        let target = target.to_string();
        let rows: Vec<(String, Who, bool, String)> = match channel(&target) {
            Some(c) => hub
                .members(c)
                .into_iter()
                .map(|m| {
                    let text = hub.whois(&m.who.nick).map(|u| u.text).unwrap_or_default();
                    (chan(c), m.who, m.op, text)
                })
                .collect(),
            None => hub
                .whois(&target)
                .map(|u| ("*".to_string(), u.who, false, u.text))
                .into_iter()
                .collect(),
        };
        for (c, who, op, text) in rows {
            let flags = if op { "H@" } else { "H" };
            let real = format!("0 {}", if text.is_empty() { &who.name } else { &text });
            self.numeric("352", &[&c, &who.name, &who.host, &host, &who.nick, flags, &real])
                .await?;
        }
        self.numeric("315", &[&target, "End of /WHO list"]).await
    }

    async fn whois(&mut self, nick: &str) -> io::Result<()> {
        let nick = nick.to_string();
        match self.server.hub.whois(&nick) {
            Some(u) => {
                let real = if u.text.is_empty() { u.who.name.clone() } else { u.text.clone() };
                self.numeric("311", &[&u.who.nick, &u.who.name, &u.who.host, "*", &real]).await?;
                let chans: Vec<String> = u.channels.iter().map(|c| chan(*c)).collect();
                if !chans.is_empty() {
                    self.numeric("319", &[&u.who.nick, &chans.join(" ")]).await?;
                }
                let place = if u.local {
                    "on this station".to_string()
                } else {
                    format!("on the convers network, at {}", u.who.host)
                };
                let host = self.server.hostname.clone();
                self.numeric("312", &[&u.who.nick, &host, &place]).await?;
                if u.since > 0 {
                    let since = u.since.to_string();
                    self.numeric("317", &[&u.who.nick, "0", &since, "seconds idle, signon time"])
                        .await?;
                }
            }
            None => self.numeric("401", &[&nick, "No such nick/channel"]).await?,
        }
        self.numeric("318", &[&nick, "End of /WHOIS list"]).await
    }

    async fn mode(&mut self, msg: &Message) -> io::Result<()> {
        let Some(target) = msg.param(0).map(String::from) else {
            return self.numeric("461", &["MODE", "Not enough parameters"]).await;
        };
        if let Some(c) = channel(&target) {
            match msg.param(1) {
                None => {
                    let modes = self.server.hub.modes(c);
                    let modes = if modes.is_empty() { "+".to_string() } else { modes };
                    self.numeric("324", &[&target, &modes]).await
                }
                Some("b") | Some("+b") => {
                    self.numeric("368", &[&target, "End of channel ban list"]).await
                }
                Some(_) => {
                    self.numeric("482", &[&target, "Channel modes are set on the convers network"])
                        .await
                }
            }
        } else if target.starts_with('#') {
            self.numeric("403", &[&target, "No such channel"]).await
        } else if target.eq_ignore_ascii_case(&self.me()) {
            match msg.param(1) {
                None => self.numeric("221", &["+"]).await,
                Some(_) => self.numeric("501", &["Unknown MODE flag"]).await,
            }
        } else {
            self.numeric("502", &["Can't change mode for other users"]).await
        }
    }

    async fn event(&mut self, e: Event) -> io::Result<()> {
        let line = match e {
            Event::Join { channel, who } => format!(":{} JOIN {}", mask(&who), chan(channel)),
            Event::Part { channel, who, reason } if reason.is_empty() => {
                format!(":{} PART {}", mask(&who), chan(channel))
            }
            Event::Part { channel, who, reason } => {
                format!(":{} PART {} :{reason}", mask(&who), chan(channel))
            }
            Event::Message { channel: Some(c), from, text, notice } => {
                format!(":{} {} {} :{text}", mask(&from), kind(notice), chan(c))
            }
            Event::Message { channel: None, from, text, notice } => {
                format!(":{} {} {} :{text}", mask(&from), kind(notice), self.me())
            }
            Event::Topic { channel, by, text } => {
                format!(":{} TOPIC {} :{text}", mask(&by), chan(channel))
            }
            Event::Nick { old, nick } => format!(":{} NICK :{nick}", mask(&old)),
            Event::Op { channel, nick } => {
                format!(":{} MODE {} +o {nick}", self.server.hostname, chan(channel))
            }
            Event::Notice(text) => {
                return self.notice(&text).await;
            }
        };
        self.relay(&line).await
    }
}

/// The IRC command a hub message goes out as.
fn kind(notice: bool) -> &'static str {
    if notice { "NOTICE" } else { "PRIVMSG" }
}

/// Space-separated lines of whole `items`, each at most `room` bytes (an item
/// longer than that gets a line of its own).
fn pack(items: &[String], room: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for item in items {
        if !line.is_empty() && line.len() + 1 + item.len() > room {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(item);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::pack;

    #[test]
    fn names_pack_by_length() {
        let names: Vec<String> = (0..50).map(|i| format!("nick{i:026}")).collect();
        let lines = pack(&names, 100);
        assert!(lines.iter().all(|l| l.len() <= 100), "{lines:?}");
        let back: Vec<&str> = lines.iter().flat_map(|l| l.split(' ')).collect();
        assert_eq!(
            back,
            names.iter().map(String::as_str).collect::<Vec<_>>(),
            "each once, in order"
        );
        assert_eq!(pack(&["x".repeat(150)], 100).len(), 1, "too long for a line: alone");
        assert!(pack(&[], 100).is_empty());
    }
}
