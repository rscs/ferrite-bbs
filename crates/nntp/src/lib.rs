//! NNTP (RFC 3977) for newsreaders: the BBS's public areas as newsgroups.
//!
//! - A group is an area, by the area's name. Article numbers are the area's
//!   message numbers.
//! - Everything but CAPABILITIES, MODE READER, DATE, HELP, STARTTLS, and QUIT
//!   needs a login (AUTHINFO USER/PASS, RFC 4643) with a BBS account. With TLS
//!   available, the login waits for STARTTLS (RFC 4642).
//! - Reading an article (ARTICLE or BODY) marks it read in the BBS.
//! - POST files a bulletin through routing, as `SB` at the prompt would: to
//!   the group's area, at the article's `Distribution:` if it has one
//!   (`tech` with `Distribution: ww` is `TECH@WW`).
//! - Held articles are hidden except from sysops.
//!
//! Message-IDs are the message's own `Message-ID:` header where it has one,
//! and `<id@host>` from the store otherwise.

mod wildmat;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferrite_core::MessageType;
use ferrite_mailbox::{Context, Post, access};
use ferrite_store::{AreaKind, ListEntry, Store, User};
use ferrite_tls::BoxIo;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub use wildmat::wildmat;

const TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_LINE: u64 = 4096;

pub struct Server {
    pub mailbox: Arc<Context>,
    pub hostname: String,
    /// For STARTTLS. With TLS available, logins wait for it.
    pub tls: Option<Arc<ferrite_tls::Tls>>,
    /// Take passwords without TLS even when TLS is offered (see
    /// `ferrite_mailbox::auth::password_allowed`).
    pub plaintext_auth: bool,
    /// The largest article POST takes.
    pub max_size: usize,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").field("hostname", &self.hostname).finish_non_exhaustive()
    }
}

/// A group as this user sees it.
#[derive(Debug, Clone)]
struct Group {
    name: String,
    area_id: i64,
    description: Option<String>,
    /// When the area was made: its UIDVALIDITY, which is a creation time.
    created: i64,
    next_uid: i64,
}

/// One article's overview data.
#[derive(Debug, Clone)]
struct Overview {
    number: i64,
    subject: String,
    from: String,
    date: String,
    message_id: String,
    references: String,
    bytes: usize,
    lines: usize,
}

struct Selected {
    group: Group,
    articles: Vec<ListEntry>,
    /// Index of the current article.
    current: Option<usize>,
}

struct Session {
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    pending_login: Option<String>,
    user: Option<User>,
    selected: Option<Selected>,
}

type Io = BufReader<BoxIo>;

impl Server {
    /// Serves one connection on a plain stream (STARTTLS may upgrade it).
    pub async fn session<S: ferrite_tls::Io + 'static>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
    ) -> io::Result<()> {
        self.serve(Box::new(stream), peer, false).await
    }

    /// Serves one connection that is already TLS (port 563).
    pub async fn session_tls(self: Arc<Self>, stream: BoxIo, peer: SocketAddr) -> io::Result<()> {
        self.serve(stream, peer, true).await
    }

    async fn serve(
        self: Arc<Self>,
        stream: BoxIo,
        peer: SocketAddr,
        secure: bool,
    ) -> io::Result<()> {
        let mut io = BufReader::new(stream);
        let greeting = format!("200 {} ferrite-bbs NNTP ready, log in to read\r\n", self.hostname);
        let mut s =
            Session { server: self, peer, secure, pending_login: None, user: None, selected: None };
        send(&mut io, greeting.as_bytes()).await?;
        loop {
            let mut line = String::new();
            let n =
                match tokio::time::timeout(TIMEOUT, (&mut io).take(MAX_LINE).read_line(&mut line))
                    .await
                {
                    Ok(n) => n?,
                    Err(_) => return send(&mut io, b"400 idle too long\r\n").await,
                };
            if n == 0 {
                return Ok(());
            }
            if !line.ends_with('\n') {
                return send(&mut io, b"501 line too long\r\n").await;
            }
            if !s.command(&mut io, line.trim_end_matches(['\r', '\n'])).await? {
                return Ok(());
            }
        }
    }
}

/// A one-line response.
async fn reply(io: &mut Io, line: String) -> io::Result<()> {
    send(io, format!("{line}\r\n").as_bytes()).await
}

async fn send(io: &mut Io, data: &[u8]) -> io::Result<()> {
    io.get_mut().write_all(data).await?;
    io.get_mut().flush().await
}

/// A multi-line block: dot-stuffed lines, then the terminating dot.
/// A multi-line response: `first`, then `body` with every line ending in
/// CRLF (stored mail may use bare LF) and dot-stuffed, then the dot
/// (RFC 3977 section 3.1.1).
fn block(first: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("{first}\r\n").into_bytes();
    for line in body.split_inclusive(|&b| b == b'\n') {
        let bare = line.strip_suffix(b"\n").unwrap_or(line);
        let bare = bare.strip_suffix(b"\r").unwrap_or(bare);
        if bare.starts_with(b".") {
            out.push(b'.');
        }
        out.extend_from_slice(bare);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

fn lines_block(first: &str, lines: &[String]) -> Vec<u8> {
    let mut body = String::new();
    for l in lines {
        body.push_str(l);
        body.push_str("\r\n");
    }
    block(first, body.as_bytes())
}

/// Splits a stored message at the blank line ([`ferrite_core::message::split`]);
/// the header keeps its line endings but not the blank line.
fn split(raw: &[u8]) -> (&[u8], &[u8]) {
    let s = ferrite_core::message::split(raw);
    (&raw[..s.header_end], &raw[s.body_start..])
}

/// The value of a header field, unfolded.
fn field(header: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(header);
    let mut found: Option<String> = None;
    // Lines end in CRLF, or bare LF in some stored mail.
    for line in text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)) {
        if line.starts_with([' ', '\t']) {
            if let Some(v) = found.as_mut() {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        if found.is_some() {
            break;
        }
        if let Some((n, v)) = line.split_once(':')
            && n.trim().eq_ignore_ascii_case(name)
        {
            found = Some(v.trim().to_string());
        }
    }
    found
}

/// An overview field: no tabs or line breaks.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c == '\t' || c == '\r' || c == '\n' { ' ' } else { c }).collect()
}

impl Session {
    /// A password must wait for STARTTLS here (the one rule in
    /// `ferrite_mailbox::auth::password_allowed`).
    fn tls_pending(&self) -> bool {
        !ferrite_mailbox::auth::password_allowed(
            self.secure,
            self.server.tls.is_some(),
            self.server.plaintext_auth,
        )
    }

    async fn store<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Store) -> ferrite_store::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        self.server.mailbox.store.call(f).await.map_err(io::Error::other)?.map_err(io::Error::other)
    }

    /// [`store`](Self::store) for a read, skipped if the session goes away
    /// before it starts (F123).
    async fn read_store<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Store) -> ferrite_store::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        self.server.mailbox.store.read(f).await.map_err(io::Error::other)?.map_err(io::Error::other)
    }

    /// Runs one command. False ends the session.
    async fn command(&mut self, io: &mut Io, line: &str) -> io::Result<bool> {
        let mut words = line.split_whitespace();
        let cmd = words.next().unwrap_or_default().to_ascii_uppercase();
        let args: Vec<&str> = words.collect();
        // The account as it is now, before each command but QUIT (F125).
        if cmd != "QUIT"
            && let Some(old) = self.user.clone()
        {
            match ferrite_mailbox::auth::current(&self.server.mailbox.store, &old).await {
                Ok(Some(fresh)) => {
                    if fresh.roles != old.roles {
                        tracing::info!(user = %fresh.login, roles = %fresh.roles, "nntp: roles changed during the session");
                        // A selected group the account may no longer read is
                        // let go: the next article command needs a GROUP.
                        if let Some(name) = self.selected.as_ref().map(|s| s.group.name.clone())
                            && !self.groups(&fresh).await?.iter().any(|g| g.name == name)
                        {
                            self.selected = None;
                        }
                    }
                    self.user = Some(fresh);
                }
                Ok(None) => {
                    tracing::info!(user = %old.login, "nntp: account disabled or removed; session ended");
                    reply(io, "400 this account is no longer active".into()).await?;
                    return Ok(false);
                }
                Err(_) => {
                    return reply(io, "403 the account can't be checked just now".into())
                        .await
                        .map(|_| true);
                }
            }
        }
        match cmd.as_str() {
            "" => return reply(io, "500 empty command".into()).await.map(|_| true),
            "QUIT" => {
                reply(io, "205 bye".into()).await?;
                return Ok(false);
            }
            "CAPABILITIES" => {
                let mut caps = vec!["VERSION 2".to_string(), "IMPLEMENTATION ferrite-bbs".into()];
                if self.user.is_some() {
                    caps.extend([
                        "READER".into(),
                        "POST".into(),
                        "HDR".into(),
                        "OVER".into(),
                        "NEWNEWS".into(),
                    ]);
                    caps.push("LIST ACTIVE NEWSGROUPS OVERVIEW.FMT HEADERS".into());
                } else {
                    caps.push("READER".into());
                    if self.server.tls.is_some() && !self.secure {
                        caps.push("STARTTLS".into());
                    }
                    if !self.tls_pending() {
                        caps.push("AUTHINFO USER".into());
                    }
                }
                send(io, &lines_block("101 capabilities", &caps)).await?;
            }
            "MODE" if args.first().is_some_and(|a| a.eq_ignore_ascii_case("READER")) => {
                let posting = self.user.as_ref().is_none_or(access::may_send);
                let code = if posting { "200 posting allowed" } else { "201 no posting" };
                reply(io, code.into()).await?;
            }
            "DATE" => {
                let now = jiff::Timestamp::now();
                reply(io, format!("111 {}", now.strftime("%Y%m%d%H%M%S"))).await?;
            }
            "HELP" => {
                let help = [
                    "ARTICLE BODY HEAD STAT [n|<message-id>]",
                    "GROUP name, LISTGROUP [name [range]], NEXT, LAST",
                    "LIST [ACTIVE|NEWSGROUPS|OVERVIEW.FMT|HEADERS] [wildmat]",
                    "OVER [range], HDR field [range], NEWGROUPS, NEWNEWS",
                    "POST, AUTHINFO USER/PASS, STARTTLS, DATE, QUIT",
                ];
                send(io, &lines_block("100 help", &help.map(String::from))).await?;
            }
            "STARTTLS" => {
                let Some(tls) =
                    self.server.tls.clone().filter(|_| !self.secure && self.user.is_none())
                else {
                    return reply(io, "502 STARTTLS not available".into()).await.map(|_| true);
                };
                if !io.buffer().is_empty() {
                    reply(io, "501 data after STARTTLS".into()).await?;
                    return Ok(false);
                }
                reply(io, "382 begin TLS".into()).await?;
                let placeholder: BoxIo = Box::new(tokio::io::duplex(1).0);
                let plain = std::mem::replace(io, BufReader::new(placeholder)).into_inner();
                *io = BufReader::new(tls.accept(plain).await?);
                self.secure = true;
            }
            "AUTHINFO" => {
                if self.user.is_some() {
                    return reply(io, "502 already logged in".into()).await.map(|_| true);
                }
                if self.tls_pending() {
                    return reply(io, "483 STARTTLS first".into()).await.map(|_| true);
                }
                let (Some(kind), Some(value)) = (args.first(), args.get(1)) else {
                    return reply(io, "501 AUTHINFO USER name, then AUTHINFO PASS password".into())
                        .await
                        .map(|_| true);
                };
                match kind.to_ascii_uppercase().as_str() {
                    "USER" => {
                        self.pending_login = Some(value.to_string());
                        reply(io, "381 password, please".into()).await?;
                    }
                    "PASS" => {
                        let Some(login) = self.pending_login.take() else {
                            return reply(io, "482 AUTHINFO USER first".into()).await.map(|_| true);
                        };
                        // The password is everything after "PASS ", spaces and all.
                        let pw = line.splitn(3, ' ').nth(2).unwrap_or(value);
                        match ferrite_mailbox::auth::verify(&self.server.mailbox.store, &login, pw)
                            .await
                        {
                            Some(u) => {
                                tracing::info!(peer = %self.peer, login = %u.login, "nntp: logged in");
                                self.user = Some(u);
                                reply(io, "281 logged in".into()).await?;
                            }
                            None => {
                                tracing::info!(peer = %self.peer, login, "nntp: login failed");
                                reply(io, "481 wrong login or password".into()).await?;
                            }
                        }
                    }
                    _ => reply(io, "501 only AUTHINFO USER and PASS".into()).await?,
                }
            }
            _ => {
                let Some(user) = self.user.clone() else {
                    return reply(io, "480 log in first (AUTHINFO)".into()).await.map(|_| true);
                };
                self.reader_command(io, &cmd, &args, &user).await?;
            }
        }
        Ok(true)
    }

    async fn reader_command(
        &mut self,
        io: &mut Io,
        cmd: &str,
        args: &[&str],
        user: &User,
    ) -> io::Result<()> {
        match cmd {
            "LIST" => {
                let what =
                    args.first().map(|a| a.to_ascii_uppercase()).unwrap_or_else(|| "ACTIVE".into());
                let pattern = args.get(1).copied().unwrap_or("*");
                match what.as_str() {
                    "ACTIVE" | "NEWSGROUPS" => {
                        let groups = self.groups(user).await?;
                        let mut lines = Vec::new();
                        for g in groups.iter().filter(|g| wildmat(pattern, &g.name)) {
                            if what == "ACTIVE" {
                                let (_, low, high) = self.marks(user, g).await?;
                                let post = if user.has_role("no-send") { 'n' } else { 'y' };
                                lines.push(format!("{} {high} {low} {post}", g.name));
                            } else {
                                lines.push(format!(
                                    "{}\t{}",
                                    g.name,
                                    g.description.as_deref().unwrap_or("")
                                ));
                            }
                        }
                        send(io, &lines_block("215 list follows", &lines)).await?;
                    }
                    "OVERVIEW.FMT" => {
                        let fmt = [
                            "Subject:",
                            "From:",
                            "Date:",
                            "Message-ID:",
                            "References:",
                            ":bytes",
                            ":lines",
                        ];
                        send(io, &lines_block("215 overview format", &fmt.map(String::from)))
                            .await?;
                    }
                    "HEADERS" => send(io, &lines_block("215 any header", &[":".into()])).await?,
                    _ => reply(io, "501 unknown LIST keyword".into()).await?,
                }
            }
            "GROUP" | "LISTGROUP" => {
                let name = match args.first() {
                    Some(n) => n.to_string(),
                    None => match &self.selected {
                        Some(s) if cmd == "LISTGROUP" => s.group.name.clone(),
                        _ => return reply(io, "412 no newsgroup selected".into()).await,
                    },
                };
                let Some(group) = self
                    .groups(user)
                    .await?
                    .into_iter()
                    .find(|g| g.name.eq_ignore_ascii_case(&name))
                else {
                    return reply(io, "411 no such newsgroup".into()).await;
                };
                let articles = self.articles(user, group.area_id).await?;
                let (count, low, high) = range_of(&articles, group.next_uid);
                let first = format!("211 {count} {low} {high} {}", group.name);
                let current = (!articles.is_empty()).then_some(0);
                if cmd == "GROUP" {
                    reply(io, first).await?;
                } else {
                    let range = args.get(1).and_then(|r| parse_range(r, high));
                    let nums: Vec<String> = articles
                        .iter()
                        .filter(|a| range.is_none_or(|(lo, hi)| a.uid >= lo && a.uid <= hi))
                        .map(|a| a.uid.to_string())
                        .collect();
                    send(io, &lines_block(&format!("{first} list follows"), &nums)).await?;
                }
                self.selected = Some(Selected { group, articles, current });
            }
            "NEXT" | "LAST" => {
                let Some(sel) = self.selected.as_mut() else {
                    return reply(io, "412 no newsgroup selected".into()).await;
                };
                let Some(cur) = sel.current else {
                    return reply(io, "420 no current article".into()).await;
                };
                // The next (or previous) article that still exists: one may
                // have gone since GROUP. The current one moves only on
                // success (F24).
                let (area, forward) = (sel.group.area_id, cmd == "NEXT");
                let order: Vec<(usize, i64)> = if forward {
                    sel.articles.iter().enumerate().skip(cur + 1).map(|(i, a)| (i, a.uid)).collect()
                } else {
                    sel.articles
                        .iter()
                        .enumerate()
                        .take(cur)
                        .rev()
                        .map(|(i, a)| (i, a.uid))
                        .collect()
                };
                let mut found = None;
                for (n, uid) in order {
                    if let Some(id) = self.live_message_id(area, uid).await? {
                        found = Some((n, uid, id));
                        break;
                    }
                }
                let Some((n, uid, id)) = found else {
                    let code =
                        if forward { "421 no next article" } else { "422 no previous article" };
                    return reply(io, code.into()).await;
                };
                if let Some(sel) = self.selected.as_mut() {
                    sel.current = Some(n);
                }
                reply(io, format!("223 {uid} {id}")).await?;
            }
            "ARTICLE" | "HEAD" | "BODY" | "STAT" => {
                let Some((area, uid, number)) =
                    self.target(io, args.first().copied(), user).await?
                else {
                    return Ok(());
                };
                let (user_id, sees_held) = (user.id, access::sees_held(user));
                let got = self
                    .read_store(move |s| {
                        Ok(s.read_message(area, uid, user_id)?
                            .filter(|(e, _)| e.held.is_none() || sees_held))
                    })
                    .await?;
                let Some((entry, raw)) = got else {
                    return reply(io, "423 no such article".into()).await;
                };
                let group = self.group_name(area, user).await?;
                let (header, body) = article(&raw.raw, &group, &self.server.hostname, &entry);
                let id = field(&header, "Message-ID").unwrap_or_default();
                let n = number.unwrap_or(0);
                match cmd {
                    "STAT" => reply(io, format!("223 {n} {id}")).await?,
                    "HEAD" => send(io, &block(&format!("221 {n} {id}"), &header)).await?,
                    _ => {
                        let mut whole = header.clone();
                        if cmd == "ARTICLE" {
                            whole.extend_from_slice(b"\r\n");
                            whole.extend_from_slice(body);
                        } else {
                            whole = body.to_vec();
                        }
                        let code = if cmd == "ARTICLE" { 220 } else { 222 };
                        send(io, &block(&format!("{code} {n} {id}"), &whole)).await?;
                        if !entry.read {
                            self.store(move |s| {
                                s.transaction(|tx| tx.mark_read(user_id, area, uid))
                            })
                            .await?;
                        }
                    }
                }
            }
            "OVER" | "XOVER" | "HDR" | "XHDR" => {
                let (field_name, spec) = if cmd.ends_with("HDR") {
                    let Some(f) = args.first() else {
                        return reply(io, "501 which header?".into()).await;
                    };
                    (Some(f.to_string()), args.get(1).copied())
                } else {
                    (None, args.first().copied())
                };
                let overview = match self.overview_for(io, spec, user).await? {
                    Some(o) => o,
                    None => return Ok(()),
                };
                let mut lines = Vec::new();
                match &field_name {
                    None => {
                        for o in &overview {
                            lines.push(format!(
                                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                                o.0.number,
                                clean(&o.0.subject),
                                clean(&o.0.from),
                                clean(&o.0.date),
                                o.0.message_id,
                                clean(&o.0.references),
                                o.0.bytes,
                                o.0.lines
                            ));
                        }
                        send(io, &lines_block("224 overview follows", &lines)).await?;
                    }
                    Some(f) => {
                        for (o, header) in &overview {
                            let value = match f.to_ascii_lowercase().as_str() {
                                ":bytes" => Some(o.bytes.to_string()),
                                ":lines" => Some(o.lines.to_string()),
                                name => field(header, name),
                            };
                            lines.push(format!(
                                "{} {}",
                                o.number,
                                clean(&value.unwrap_or_default())
                            ));
                        }
                        let code =
                            if cmd == "XHDR" { "221 headers follow" } else { "225 headers follow" };
                        send(io, &lines_block(code, &lines)).await?;
                    }
                }
            }
            "NEWGROUPS" => {
                let Some(since) = args.first().zip(args.get(1)).and_then(|(d, t)| since(d, t))
                else {
                    return reply(io, "501 NEWGROUPS yyyymmdd hhmmss [GMT]".into()).await;
                };
                let mut lines = Vec::new();
                for g in self.groups(user).await?.iter().filter(|g| g.created >= since) {
                    let (_, low, high) = self.marks(user, g).await?;
                    let post = if user.has_role("no-send") { 'n' } else { 'y' };
                    lines.push(format!("{} {high} {low} {post}", g.name));
                }
                send(io, &lines_block("231 new newsgroups follow", &lines)).await?;
            }
            "NEWNEWS" => {
                let (Some(pattern), Some(since)) =
                    (args.first(), args.get(1).zip(args.get(2)).and_then(|(d, t)| since(d, t)))
                else {
                    return reply(io, "501 NEWNEWS wildmat yyyymmdd hhmmss [GMT]".into()).await;
                };
                let mut ids = Vec::new();
                for g in self.groups(user).await?.into_iter().filter(|g| wildmat(pattern, &g.name))
                {
                    let fresh: Vec<i64> = self
                        .articles(user, g.area_id)
                        .await?
                        .into_iter()
                        .filter(|a| a.received_at.or(a.date_sent).is_some_and(|t| t >= since))
                        .map(|a| a.uid)
                        .collect();
                    for uid in fresh {
                        let id = self.message_id(g.area_id, uid).await?;
                        if !ids.contains(&id) {
                            ids.push(id);
                        }
                    }
                }
                send(io, &lines_block("230 new articles follow", &ids)).await?;
            }
            "POST" => self.post(io, user).await?,
            "IHAVE" => reply(io, "502 no transit service here".into()).await?,
            _ => reply(io, "500 unknown command".into()).await?,
        }
        Ok(())
    }

    /// Every group the user may read.
    async fn groups(&self, user: &User) -> io::Result<Vec<Group>> {
        let uid = user.id;
        let areas = self.read_store(move |s| s.areas(uid)).await?;
        let sysop = user.is_sysop();
        Ok(areas
            .into_iter()
            .filter(|a| a.kind == AreaKind::Public && access::may_read(user, &a.name, a.kind))
            .filter(|a| a.listed || a.messages > 0 || sysop)
            .map(|a| Group {
                name: a.name,
                area_id: a.id,
                description: a.description,
                created: a.uid_validity,
                next_uid: a.next_uid,
            })
            .collect())
    }

    async fn group_name(&self, area: i64, user: &User) -> io::Result<String> {
        Ok(self
            .groups(user)
            .await?
            .into_iter()
            .find(|g| g.area_id == area)
            .map(|g| g.name)
            .unwrap_or_default())
    }

    async fn articles(&self, user: &User, area_id: i64) -> io::Result<Vec<ListEntry>> {
        let uid = user.id;
        let mut list = self.read_store(move |s| s.list_area(area_id, uid)).await?;
        if !access::sees_held(user) {
            list.retain(|e| e.held.is_none());
        }
        Ok(list)
    }

    /// (count, low, high) for a group.
    async fn marks(&self, user: &User, g: &Group) -> io::Result<(usize, i64, i64)> {
        Ok(range_of(&self.articles(user, g.area_id).await?, g.next_uid))
    }

    async fn message_id(&self, area: i64, uid: i64) -> io::Result<String> {
        Ok(self.live_message_id(area, uid).await?.unwrap_or_default())
    }

    /// An article's Message-ID, or `None` if it no longer exists.
    async fn live_message_id(&self, area: i64, uid: i64) -> io::Result<Option<String>> {
        let host = self.server.hostname.clone();
        let got = self.read_store(move |s| s.read_message(area, uid, 0)).await?;
        Ok(got.map(|(e, r)| message_id(&r.raw, e.message_id, &host)))
    }

    /// The article an ARTICLE/HEAD/BODY/STAT names: (area, uid, number in
    /// the current group if it's from there). Writes the error itself.
    async fn target(
        &mut self,
        io: &mut Io,
        arg: Option<&str>,
        user: &User,
    ) -> io::Result<Option<(i64, i64, Option<i64>)>> {
        match arg {
            Some(id) if id.starts_with('<') => {
                let found = self.find_by_id(id, user).await?;
                if found.is_none() {
                    send(io, b"430 no article with that message-id\r\n").await?;
                }
                // RFC 3977 6.2.1.2: the number is 0 when found by message-id.
                Ok(found.map(|(a, u)| (a, u, None)))
            }
            Some(n) => {
                let Some(sel) = self.selected.as_mut() else {
                    send(io, b"412 no newsgroup selected\r\n").await?;
                    return Ok(None);
                };
                let Some(i) = n
                    .parse::<i64>()
                    .ok()
                    .and_then(|n| sel.articles.iter().position(|a| a.uid == n))
                else {
                    send(io, b"423 no article with that number\r\n").await?;
                    return Ok(None);
                };
                sel.current = Some(i);
                let uid = sel.articles[i].uid;
                Ok(Some((sel.group.area_id, uid, Some(uid))))
            }
            None => {
                let Some(sel) = self.selected.as_ref() else {
                    send(io, b"412 no newsgroup selected\r\n").await?;
                    return Ok(None);
                };
                let Some(i) = sel.current else {
                    send(io, b"420 no current article\r\n").await?;
                    return Ok(None);
                };
                let uid = sel.articles[i].uid;
                Ok(Some((sel.group.area_id, uid, Some(uid))))
            }
        }
    }

    /// Finds an article by Message-ID in the groups the user may read.
    async fn find_by_id(&self, id: &str, user: &User) -> io::Result<Option<(i64, i64)>> {
        let groups = self.groups(user).await?;
        let areas: Vec<i64> = groups.iter().map(|g| g.area_id).collect();
        let (id, host, sees_held) =
            (id.to_string(), self.server.hostname.clone(), access::sees_held(user));
        self.read_store(move |s| {
            for area in areas {
                for e in s.list_area(area, 0)? {
                    if e.held.is_some() && !sees_held {
                        continue;
                    }
                    // The whole identifier the article shows, nothing less: a
                    // BID prefix or our generated form doesn't match an
                    // article whose header says otherwise (F23).
                    if let Some((_, r)) = s.read_message(area, e.uid, 0)?
                        && message_id(&r.raw, e.message_id, &host) == id
                    {
                        return Ok(Some((area, e.uid)));
                    }
                }
            }
            Ok(None)
        })
        .await
    }

    /// Overview data, with each article's header, for OVER/HDR's argument:
    /// a range in the current group, a message-id, or the current article.
    /// Writes the error itself.
    async fn overview_for(
        &mut self,
        io: &mut Io,
        spec: Option<&str>,
        user: &User,
    ) -> io::Result<Option<Vec<(Overview, Vec<u8>)>>> {
        let wanted: Vec<(i64, i64, i64)> = match spec {
            Some(id) if id.starts_with('<') => match self.find_by_id(id, user).await? {
                Some((area, uid)) => vec![(area, uid, 0)],
                None => {
                    send(io, b"430 no article with that message-id\r\n").await?;
                    return Ok(None);
                }
            },
            _ => {
                let Some(sel) = self.selected.as_ref() else {
                    send(io, b"412 no newsgroup selected\r\n").await?;
                    return Ok(None);
                };
                let high = sel.articles.last().map_or(0, |a| a.uid);
                let picked: Vec<i64> = match spec {
                    Some(r) => match parse_range(r, high) {
                        Some((lo, hi)) => sel
                            .articles
                            .iter()
                            .filter(|a| a.uid >= lo && a.uid <= hi)
                            .map(|a| a.uid)
                            .collect(),
                        None => {
                            send(io, b"501 bad range\r\n").await?;
                            return Ok(None);
                        }
                    },
                    None => match sel.current {
                        Some(i) => vec![sel.articles[i].uid],
                        None => {
                            send(io, b"420 no current article\r\n").await?;
                            return Ok(None);
                        }
                    },
                };
                if picked.is_empty() && spec.is_some() {
                    send(io, b"423 no articles in that range\r\n").await?;
                    return Ok(None);
                }
                picked.into_iter().map(|u| (sel.group.area_id, u, u)).collect()
            }
        };
        let group = match wanted.first() {
            Some((area, _, _)) => self.group_name(*area, user).await?,
            None => String::new(),
        };
        let host = self.server.hostname.clone();
        let got = self
            .read_store(move |s| {
                let mut out = Vec::new();
                for (area, uid, number) in wanted {
                    if let Some((e, r)) = s.read_message(area, uid, 0)? {
                        let (header, body) = article(&r.raw, &group, &host, &e);
                        let get = |n: &str| field(&header, n).unwrap_or_default();
                        let o = Overview {
                            number,
                            subject: get("Subject"),
                            from: get("From"),
                            date: get("Date"),
                            message_id: get("Message-ID"),
                            references: get("References"),
                            bytes: header.len() + 2 + body.len(),
                            lines: body.iter().filter(|&&b| b == b'\n').count(),
                        };
                        out.push((o, header));
                    }
                }
                Ok(out)
            })
            .await?;
        Ok(Some(got))
    }

    async fn post(&mut self, io: &mut Io, user: &User) -> io::Result<()> {
        if !access::may_send(user) {
            return send(io, b"440 this account can't post\r\n").await;
        }
        send(io, b"340 send the article, end with a dot\r\n").await?;
        let mut article = Vec::new();
        let mut too_big = false;
        loop {
            let mut line = Vec::new();
            let n = tokio::time::timeout(
                TIMEOUT,
                (&mut *io).take(MAX_LINE * 4).read_until(b'\n', &mut line),
            )
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let bare = line.strip_suffix(b"\n").unwrap_or(&line);
            let bare = bare.strip_suffix(b"\r").unwrap_or(bare);
            if bare == b"." {
                break;
            }
            let bare = bare.strip_prefix(b".").unwrap_or(bare);
            if article.len() + bare.len() > self.server.max_size {
                too_big = true;
                continue;
            }
            article.extend_from_slice(bare);
            article.extend_from_slice(b"\r\n");
        }
        if too_big {
            return send(io, b"441 article too large\r\n").await;
        }
        let (header, body) = split(&article);
        let Some(groups) = field(header, "Newsgroups") else {
            return send(io, b"441 no Newsgroups header\r\n").await;
        };
        let groups: Vec<&str> =
            groups.split(',').map(str::trim).filter(|g| !g.is_empty()).collect();
        let [group] = groups.as_slice() else {
            return send(io, b"441 a bulletin goes to one newsgroup\r\n").await;
        };
        let Some(g) =
            self.groups(user).await?.into_iter().find(|x| x.name.eq_ignore_ascii_case(group))
        else {
            return send(io, b"441 no such newsgroup\r\n").await;
        };
        let subject = field(header, "Subject").unwrap_or_default();
        if subject.is_empty() {
            return send(io, b"441 no Subject header\r\n").await;
        }
        let to = match field(header, "Distribution").filter(|d| !d.is_empty()) {
            Some(d) => format!("{}@{}", g.name, d.split(',').next().unwrap_or_default().trim()),
            None => g.name.clone(),
        }
        .to_ascii_uppercase();
        let cx = &self.server.mailbox;
        let (from, origin, body) =
            (cx.sender_address(&user.login), format!("nntp:{}", user.login), body.to_vec());
        // The rules as they are now, at submission, not whenever the store
        // gets to the job (A32.1).
        let rules = cx.post_rules();
        let store = cx.store.clone();
        let result = store
            .call(move |s| {
                rules.post(
                    s,
                    &Post {
                        kind: MessageType::Bulletin,
                        to: &to,
                        from: &from,
                        subject: &subject,
                        body: &body,
                        bid: None,
                        origin: &origin,
                        received_from: None,
                        raw: None,
                        received: None,
                        force_hold: None,
                        date_sent: None,
                    },
                )
            })
            .await;
        match result {
            Ok(Ok(p)) => {
                tracing::info!(peer = %self.peer, login = %user.login, bid = %p.bid, "nntp: posted");
                send(io, format!("240 posted, BID {}\r\n", p.bid).as_bytes()).await
            }
            Ok(Err(e)) => send(io, format!("441 {e}\r\n").as_bytes()).await,
            Err(_) => send(io, b"441 store unavailable\r\n").await,
        }
    }
}

/// (count, low, high), with the empty-group form RFC 3977 6.1.1.2 allows:
/// high one less than low.
fn range_of(articles: &[ListEntry], next_uid: i64) -> (usize, i64, i64) {
    match (articles.first(), articles.last()) {
        (Some(a), Some(b)) => (articles.len(), a.uid, b.uid),
        _ => (0, next_uid.max(1), next_uid.max(1) - 1),
    }
}

/// `n`, `n-`, or `n-m`.
fn parse_range(r: &str, high: i64) -> Option<(i64, i64)> {
    match r.split_once('-') {
        Some((a, "")) => Some((a.parse().ok()?, high.max(a.parse().ok()?))),
        Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
        None => {
            let n = r.parse().ok()?;
            Some((n, n))
        }
    }
}

/// NEWGROUPS/NEWNEWS date and time: `yyyymmdd hhmmss` (or `yymmdd`), UTC.
fn since(date: &str, time: &str) -> Option<i64> {
    let date = match date.len() {
        8 => date.to_string(),
        // Two-digit years: RFC 3977 7.3.2's rule, nearest century.
        6 => {
            let yy: i32 = date[..2].parse().ok()?;
            let now = jiff::Timestamp::now().as_second() / 31_556_952 + 1970;
            let century = (now as i32 / 100) * 100;
            let year =
                if century + yy > now as i32 + 50 { century - 100 + yy } else { century + yy };
            format!("{year:04}{}", &date[2..])
        }
        _ => return None,
    };
    let n = |s: &str| s.parse::<i32>().ok();
    let d =
        jiff::civil::Date::new(n(&date[..4])? as i16, n(&date[4..6])? as i8, n(&date[6..8])? as i8)
            .ok()?;
    if time.len() != 6 {
        return None;
    }
    let t = jiff::civil::Time::new(
        n(&time[..2])? as i8,
        n(&time[2..4])? as i8,
        n(&time[4..6])? as i8,
        0,
    )
    .ok()?;
    jiff::tz::Offset::UTC.to_timestamp(d.to_datetime(t)).ok().map(|t| t.as_second())
}

/// The stored message as an article: its header, with Message-ID,
/// Newsgroups, and Path added if it lacks them, and its body.
fn article<'a>(raw: &'a [u8], group: &str, host: &str, e: &ListEntry) -> (Vec<u8>, &'a [u8]) {
    let (header, body) = split(raw);
    let mut out = Vec::with_capacity(header.len() + 128);
    if field(header, "Path").is_none() {
        out.extend_from_slice(format!("Path: {host}!not-for-mail\r\n").as_bytes());
    }
    out.extend_from_slice(header);
    // A header with no blank line after it may lack a final line end.
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    if field(header, "Message-ID").is_none() {
        out.extend_from_slice(format!("Message-ID: <{}@{host}>\r\n", e.message_id).as_bytes());
    }
    if field(header, "Newsgroups").is_none() && !group.is_empty() {
        out.extend_from_slice(format!("Newsgroups: {group}\r\n").as_bytes());
    }
    (out, body)
}

fn message_id(raw: &[u8], id: i64, host: &str) -> String {
    field(split(raw).0, "Message-ID").unwrap_or_else(|| format!("<{id}@{host}>"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_and_dates() {
        assert_eq!(parse_range("3-", 9), Some((3, 9)));
        assert_eq!(parse_range("3-5", 9), Some((3, 5)));
        assert_eq!(parse_range("7", 9), Some((7, 7)));
        assert_eq!(parse_range("x", 9), None);
        assert_eq!(since("20261219", "120000"), Some(1_797_681_600));
        assert_eq!(since("261219", "120000"), Some(1_797_681_600));
        assert_eq!(since("2026121", "120000"), None);
        assert_eq!(range_of(&[], 5), (0, 5, 4));
    }

    #[test]
    fn articles_get_news_headers() {
        let raw = b"From: Q3DEF@Q1ABC\r\nSubject: hi\r\n\r\nbody\r\n.dot\r\n";
        let e = ListEntry {
            uid: 4,
            message_id: 77,
            bid: None,
            kind: Some('B'),
            size: raw.len() as i64,
            to_addr: None,
            from_addr: None,
            subject: None,
            date_sent: None,
            received_at: None,
            held: None,
            read: false,
        };
        let (h, b) = article(raw, "tech", "q1abc.example.org", &e);
        assert_eq!(
            String::from_utf8(h.clone()).unwrap(),
            "Path: q1abc.example.org!not-for-mail\r\nFrom: Q3DEF@Q1ABC\r\nSubject: hi\r\n\
             Message-ID: <77@q1abc.example.org>\r\nNewsgroups: tech\r\n"
        );
        assert_eq!(
            block("222 4 <77@q1abc.example.org>", b),
            b"222 4 <77@q1abc.example.org>\r\nbody\r\n..dot\r\n.\r\n".to_vec()
        );
        assert_eq!(field(&h, "message-id").as_deref(), Some("<77@q1abc.example.org>"));
    }

    /// F127: HEAD, BODY, and ARTICLE describe the same message whatever its
    /// line endings: LF only, no header, mixed, a header with no body, and
    /// headerless text. On the wire every line ends in CRLF and a leading dot
    /// is doubled.
    #[test]
    fn head_body_and_article_agree() {
        let e = ListEntry {
            uid: 1,
            message_id: 9,
            bid: None,
            kind: Some('B'),
            size: 0,
            to_addr: None,
            from_addr: None,
            subject: None,
            date_sent: None,
            received_at: None,
            held: None,
            read: false,
        };
        let cases: &[(&[u8], &[&str], &[&str])] = &[
            (b"Subject: hi\n\nfirst\n.second\n", &["Subject: hi"], &["first", "..second"]),
            (b"\r\nfirst\r\n\r\nsecond\r\n", &[], &["first", "", "second"]),
            (
                b"Subject: hi\n\r\nfirst\r\n\r\nsecond\r\n",
                &["Subject: hi"],
                &["first", "", "second"],
            ),
            (b"Subject: hi\r\nX-Note: header only", &["Subject: hi", "X-Note: header only"], &[]),
            (b"no header here\r\nat all\r\n", &[], &["no header here", "at all"]),
        ];
        let added = ["Path: q1abc.example.org!not-for-mail", "Message-ID: <9@q1abc.example.org>"];
        for &(raw, head, body) in cases {
            let (h, b) = article(raw, "", "q1abc.example.org", &e);
            let lines = |block: Vec<u8>| -> Vec<String> {
                let text = String::from_utf8(block).unwrap();
                assert!(!text.replace("\r\n", "").contains('\n'), "bare LF on the wire: {text:?}");
                let mut l: Vec<String> = text.split("\r\n").map(String::from).collect();
                assert_eq!(l.pop().as_deref(), Some(""), "{text:?}");
                assert_eq!(l.pop().as_deref(), Some("."), "{text:?}");
                l.remove(0);
                l
            };
            let mut want_head: Vec<String> = vec![added[0].into()];
            want_head.extend(head.iter().map(|s| s.to_string()));
            want_head.push(added[1].into());
            let got_head = lines(block("221", &h));
            assert_eq!(got_head, want_head, "HEAD of {:?}", String::from_utf8_lossy(raw));
            let got_body = lines(block("222", b));
            assert_eq!(got_body, body, "BODY of {:?}", String::from_utf8_lossy(raw));
            let mut whole = h.clone();
            whole.extend_from_slice(b"\r\n");
            whole.extend_from_slice(b);
            let mut want = want_head.clone();
            want.push(String::new());
            want.extend(body.iter().map(|s| s.to_string()));
            assert_eq!(
                lines(block("220", &whole)),
                want,
                "ARTICLE of {:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }
}
