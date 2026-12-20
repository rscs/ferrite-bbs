//! IMAP4rev1 (RFC 3501) for BBS accounts: the personal mailbox as INBOX, and
//! the bulletin areas as folders beside it.
//!
//! - Read state is the BBS's: `\Seen` here is read there, both ways.
//! - `\Deleted` and EXPUNGE kill the message in the BBS, for messages the user
//!   may kill there (their own mailbox, messages they sent, or anything for a
//!   sysop). For other messages `\Deleted` doesn't stick.
//! - Held messages are hidden except from sysops, as at the BBS prompt.
//! - Messages are where routing filed them: COPY, MOVE, APPEND, and folder
//!   changes are refused. Mail is sent by SMTP.
//! - A sysop also sees other users' mailboxes, under `Users/`.
//!
//! Extensions: IDLE (RFC 2177), NAMESPACE (RFC 2342), ID (RFC 2971), UNSELECT
//! (RFC 3691), SASL-IR (RFC 4959), LITERAL+ (RFC 7888).

mod command;
mod mime;
mod wire;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferrite_store::{AreaKind, ListEntry, StoreHandle, User};
use ferrite_tls::BoxIo;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use command::{Candidate, Item, Key, fetch_items, search_keys, section_bytes};
use mime::Part;
use wire::{SeqSet, Tok, astring, compact, internal_date, literal, literal_announced, tokenize};

/// RFC 3501's autologout timer is at least 30 minutes.
const TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_LINE: u64 = 16 * 1024;
const MAX_LITERAL: usize = 64 * 1024;

pub struct Server {
    pub store: StoreHandle,
    pub hostname: String,
    /// For STARTTLS. With TLS available, logins wait for it.
    pub tls: Option<Arc<ferrite_tls::Tls>>,
    /// How often a selected folder is checked for changes during IDLE.
    pub poll: Duration,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").field("hostname", &self.hostname).finish_non_exhaustive()
    }
}

/// A folder as this user sees it.
#[derive(Debug, Clone)]
struct Folder {
    name: String,
    area_id: i64,
    /// The user's own mailbox, where they may delete anything.
    own: bool,
    uid_validity: i64,
    next_uid: i64,
}

struct Msg {
    entry: ListEntry,
    deleted: bool,
}

struct Selected {
    folder: Folder,
    read_only: bool,
    msgs: Vec<Msg>,
    /// The highest UID this session has announced.
    top_uid: i64,
}

struct Session {
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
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

    /// Serves one connection that is already TLS (port 993).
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
        let mut s = Session { server: self, peer, secure, user: None, selected: None };
        let greeting = format!(
            "* OK [CAPABILITY {}] {} IMAP4rev1 ferrite-bbs ready\r\n",
            s.capabilities(),
            s.server.hostname
        );
        send(&mut io, greeting.as_bytes()).await?;
        loop {
            let Some(line) = read_command(&mut io).await? else { return Ok(()) };
            match s.command(&mut io, &line).await? {
                Flow::Continue => {}
                Flow::Logout => return Ok(()),
            }
        }
    }
}

enum Flow {
    Continue,
    Logout,
}

async fn send(io: &mut Io, data: &[u8]) -> io::Result<()> {
    io.get_mut().write_all(data).await?;
    io.get_mut().flush().await
}

/// Reads one command, with any literals, in wire form (without the final
/// CRLF). Synchronizing literals get their "+" continuation here.
async fn read_command(io: &mut Io) -> io::Result<Option<Vec<u8>>> {
    let mut cmd = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = match tokio::time::timeout(
            TIMEOUT,
            (&mut *io).take(MAX_LINE).read_until(b'\n', &mut line),
        )
        .await
        {
            Ok(n) => n?,
            Err(_) => {
                let _ = send(io, b"* BYE autologout\r\n").await;
                return Ok(None);
            }
        };
        if n == 0 {
            return Ok(None);
        }
        if !line.ends_with(b"\n") {
            send(io, b"* BYE line too long\r\n").await?;
            return Ok(None);
        }
        let bare = line.strip_suffix(b"\n").unwrap_or(&line);
        let bare = bare.strip_suffix(b"\r").unwrap_or(bare);
        let Some((size, plus)) = literal_announced(bare) else {
            cmd.extend_from_slice(bare);
            return Ok(Some(cmd));
        };
        if size > MAX_LITERAL || cmd.len() + size > 4 * MAX_LITERAL {
            if plus {
                send(io, b"* BYE literal too large\r\n").await?;
                return Ok(None);
            }
            // The client won't send it without our go-ahead: refuse the command.
            let first = if cmd.is_empty() { bare } else { &cmd[..] };
            let tag =
                String::from_utf8_lossy(first.split(|&b| b == b' ').next().unwrap_or_default())
                    .into_owned();
            send(io, format!("{tag} NO [TOOBIG] literal too large\r\n").as_bytes()).await?;
            cmd.clear();
            continue;
        }
        cmd.extend_from_slice(bare);
        cmd.extend_from_slice(b"\r\n");
        if !plus {
            send(io, b"+ go ahead\r\n").await?;
        }
        let mut data = vec![0; size];
        match tokio::time::timeout(TIMEOUT, io.read_exact(&mut data)).await {
            Ok(r) => r?,
            Err(_) => return Ok(None),
        };
        cmd.extend_from_slice(&data);
    }
}

impl Session {
    fn tls_pending(&self) -> bool {
        self.server.tls.is_some() && !self.secure
    }

    fn capabilities(&self) -> String {
        let mut c = String::from("IMAP4rev1 LITERAL+ SASL-IR ID IDLE NAMESPACE UNSELECT");
        if self.user.is_none() {
            if self.tls_pending() {
                c.push_str(" STARTTLS LOGINDISABLED");
            } else {
                c.push_str(" AUTH=PLAIN");
            }
        }
        c
    }

    async fn store<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut ferrite_store::Store) -> ferrite_store::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        self.server.store.call(f).await.map_err(io::Error::other)?.map_err(io::Error::other)
    }

    async fn command(&mut self, io: &mut Io, line: &[u8]) -> io::Result<Flow> {
        let text = String::from_utf8_lossy(line);
        let tag = text.split(' ').next().unwrap_or_default();
        if tag.is_empty() || tag.contains(['*', '+', '(', ')', '{', '"', '%', '\\']) {
            send(io, b"* BAD missing or invalid tag\r\n").await?;
            return Ok(Flow::Continue);
        }
        let tag = tag.to_string();
        // The rest, as bytes, so literals stay exact.
        let after_tag = &line[(tag.len() + 1).min(line.len())..];
        let (name, args) = split_word(after_tag);
        let mut name = name.to_ascii_uppercase();
        let mut args = args;
        let mut uid = false;
        if name == "UID" {
            let (n, a) = split_word(args);
            (name, args, uid) = (n.to_ascii_uppercase(), a, true);
        }
        let toks = match tokenize(args) {
            Ok(t) => t,
            Err(e) => {
                send(io, format!("{tag} BAD {e}\r\n").as_bytes()).await?;
                return Ok(Flow::Continue);
            }
        };
        let r = self.dispatch(io, &tag, &name, &toks, uid).await?;
        Ok(r)
    }

    async fn dispatch(
        &mut self,
        io: &mut Io,
        tag: &str,
        name: &str,
        toks: &[Tok],
        uid: bool,
    ) -> io::Result<Flow> {
        let ok = |what: &str| format!("{tag} OK {what} completed\r\n");
        let bad = |why: &str| format!("{tag} BAD {why}\r\n");
        let no = |why: &str| format!("{tag} NO {why}\r\n");
        // Commands for any state.
        match name {
            "CAPABILITY" => {
                let out = format!("* CAPABILITY {}\r\n{}", self.capabilities(), ok("CAPABILITY"));
                send(io, out.as_bytes()).await?;
                return Ok(Flow::Continue);
            }
            "NOOP" | "CHECK" if !uid => {
                let mut out = self.refresh(true).await?;
                out.extend(ok(name).into_bytes());
                send(io, &out).await?;
                return Ok(Flow::Continue);
            }
            "LOGOUT" => {
                send(io, format!("* BYE logging out\r\n{}", ok("LOGOUT")).as_bytes()).await?;
                return Ok(Flow::Logout);
            }
            "ID" => {
                send(io, format!("* ID (\"name\" \"ferrite-bbs\")\r\n{}", ok("ID")).as_bytes())
                    .await?;
                return Ok(Flow::Continue);
            }
            _ => {}
        }

        let Some(user) = self.user.clone() else {
            match name {
                "STARTTLS" => {
                    let Some(tls) = self.server.tls.clone().filter(|_| !self.secure) else {
                        send(io, bad("STARTTLS not available").as_bytes()).await?;
                        return Ok(Flow::Continue);
                    };
                    if !io.buffer().is_empty() {
                        // Pipelined after STARTTLS: possibly injected (RFC 3501 6.2.1).
                        send(io, bad("data after STARTTLS").as_bytes()).await?;
                        return Ok(Flow::Logout);
                    }
                    send(io, format!("{tag} OK begin TLS\r\n").as_bytes()).await?;
                    let placeholder: BoxIo = Box::new(tokio::io::duplex(1).0);
                    let plain = std::mem::replace(io, BufReader::new(placeholder)).into_inner();
                    *io = BufReader::new(tls.accept(plain).await?);
                    self.secure = true;
                }
                "LOGIN" => {
                    if self.tls_pending() {
                        send(io, no("[PRIVACYREQUIRED] STARTTLS first").as_bytes()).await?;
                        return Ok(Flow::Continue);
                    }
                    let (Some(l), Some(p)) =
                        (toks.first().and_then(Tok::text), toks.get(1).and_then(Tok::text))
                    else {
                        send(io, bad("LOGIN user password").as_bytes()).await?;
                        return Ok(Flow::Continue);
                    };
                    self.login(io, tag, &l, &p).await?;
                }
                "AUTHENTICATE" => {
                    if self.tls_pending() {
                        send(io, no("[PRIVACYREQUIRED] STARTTLS first").as_bytes()).await?;
                        return Ok(Flow::Continue);
                    }
                    let mech = toks.first().and_then(Tok::text).unwrap_or_default();
                    if !mech.eq_ignore_ascii_case("PLAIN") {
                        send(io, no("only PLAIN").as_bytes()).await?;
                        return Ok(Flow::Continue);
                    }
                    let response = match toks.get(1).and_then(Tok::text) {
                        Some(r) => r,
                        None => {
                            send(io, b"+ \r\n").await?;
                            let mut l = String::new();
                            let n = tokio::time::timeout(
                                TIMEOUT,
                                (&mut *io).take(MAX_LINE).read_line(&mut l),
                            )
                            .await
                            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                            if n == 0 {
                                return Ok(Flow::Logout);
                            }
                            l.trim().to_string()
                        }
                    };
                    if response == "*" {
                        send(io, bad("authentication canceled").as_bytes()).await?;
                        return Ok(Flow::Continue);
                    }
                    match ferrite_mailbox::auth::sasl_plain(if response == "=" {
                        ""
                    } else {
                        &response
                    }) {
                        Some((l, p)) => self.login(io, tag, &l, &p).await?,
                        None => send(io, bad("malformed PLAIN response").as_bytes()).await?,
                    }
                }
                _ => send(io, bad("log in first").as_bytes()).await?,
            }
            return Ok(Flow::Continue);
        };

        // Authenticated state.
        match name {
            "STARTTLS" | "LOGIN" | "AUTHENTICATE" => {
                send(io, bad("already logged in").as_bytes()).await?
            }
            "SELECT" | "EXAMINE" => {
                self.selected = None;
                let Some(mbox) = toks.first().and_then(Tok::text) else {
                    send(io, bad("which mailbox?").as_bytes()).await?;
                    return Ok(Flow::Continue);
                };
                let Some(folder) = self.folder(&user, &mbox).await? else {
                    send(io, no("[NONEXISTENT] no such mailbox").as_bytes()).await?;
                    return Ok(Flow::Continue);
                };
                let msgs = self.list(&user, folder.area_id).await?;
                let read_only = name == "EXAMINE";
                let unseen = msgs.iter().position(|m| !m.entry.read);
                let mut out = format!(
                    "* FLAGS (\\Seen \\Deleted)\r\n\
                     * OK [PERMANENTFLAGS (\\Seen \\Deleted)] flags kept\r\n\
                     * {} EXISTS\r\n* 0 RECENT\r\n",
                    msgs.len()
                );
                if let Some(i) = unseen {
                    out.push_str(&format!("* OK [UNSEEN {}] first unseen\r\n", i + 1));
                }
                out.push_str(&format!(
                    "* OK [UIDVALIDITY {}] UIDs valid\r\n* OK [UIDNEXT {}] next UID\r\n",
                    folder.uid_validity, folder.next_uid
                ));
                out.push_str(&format!(
                    "{tag} OK [{}] {name} completed\r\n",
                    if read_only { "READ-ONLY" } else { "READ-WRITE" }
                ));
                let top_uid = msgs.last().map_or(0, |m| m.entry.uid).max(folder.next_uid - 1);
                self.selected = Some(Selected { folder, read_only, msgs, top_uid });
                send(io, out.as_bytes()).await?;
            }
            "LIST" | "LSUB" => {
                let (Some(reference), Some(pattern)) =
                    (toks.first().and_then(Tok::text), toks.get(1).and_then(Tok::text))
                else {
                    send(io, bad("LIST reference pattern").as_bytes()).await?;
                    return Ok(Flow::Continue);
                };
                let mut out = String::new();
                if pattern.is_empty() {
                    out.push_str(&format!("* {name} (\\Noselect) \"/\" \"\"\r\n"));
                } else {
                    let full = format!("{reference}{pattern}");
                    let folders = self.folders(&user).await?;
                    let mut names: Vec<(String, &str)> =
                        folders.iter().map(|f| (f.name.clone(), "\\HasNoChildren")).collect();
                    if folders.iter().any(|f| f.name.starts_with("Users/")) {
                        names.push(("Users".into(), "\\Noselect \\HasChildren"));
                    }
                    for (n, attrs) in names {
                        if wildcard(&full, &n) {
                            out.push_str(&format!("* {name} ({attrs}) \"/\" "));
                            out.push_str(&String::from_utf8_lossy(&astring(&n)));
                            out.push_str("\r\n");
                        }
                    }
                }
                out.push_str(&ok(name));
                send(io, out.as_bytes()).await?;
            }
            "STATUS" => {
                let (Some(mbox), Some(Tok::List(what))) =
                    (toks.first().and_then(Tok::text), toks.get(1))
                else {
                    send(io, bad("STATUS mailbox (items)").as_bytes()).await?;
                    return Ok(Flow::Continue);
                };
                let Some(folder) = self.folder(&user, &mbox).await? else {
                    send(io, no("[NONEXISTENT] no such mailbox").as_bytes()).await?;
                    return Ok(Flow::Continue);
                };
                let msgs = self.list(&user, folder.area_id).await?;
                let mut items = Vec::new();
                for w in what {
                    let w = w.atom().unwrap_or_default().to_ascii_uppercase();
                    let v = match w.as_str() {
                        "MESSAGES" => msgs.len() as i64,
                        "RECENT" => 0,
                        "UIDNEXT" => folder.next_uid,
                        "UIDVALIDITY" => folder.uid_validity,
                        "UNSEEN" => msgs.iter().filter(|m| !m.entry.read).count() as i64,
                        _ => {
                            send(io, bad("unknown STATUS item").as_bytes()).await?;
                            return Ok(Flow::Continue);
                        }
                    };
                    items.push(format!("{w} {v}"));
                }
                let mut out = b"* STATUS ".to_vec();
                out.extend(astring(&folder.name));
                out.extend(format!(" ({})\r\n", items.join(" ")).into_bytes());
                out.extend(ok("STATUS").into_bytes());
                send(io, &out).await?;
            }
            "NAMESPACE" => {
                send(
                    io,
                    format!("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n{}", ok("NAMESPACE")).as_bytes(),
                )
                .await?
            }
            // Every folder counts as subscribed.
            "SUBSCRIBE" | "UNSUBSCRIBE" => send(io, ok(name).as_bytes()).await?,
            "CREATE" | "DELETE" | "RENAME" => {
                send(io, no("[CANNOT] folders are the BBS's areas").as_bytes()).await?
            }
            "APPEND" => send(io, no("[CANNOT] send mail by SMTP").as_bytes()).await?,
            "IDLE" => return self.idle(io, tag).await,
            _ => {
                if self.selected.is_none() {
                    let known = matches!(
                        name,
                        "CLOSE"
                            | "UNSELECT"
                            | "EXPUNGE"
                            | "SEARCH"
                            | "FETCH"
                            | "STORE"
                            | "COPY"
                            | "MOVE"
                    );
                    send(
                        io,
                        bad(if known { "no mailbox selected" } else { "unknown command" })
                            .as_bytes(),
                    )
                    .await?;
                    return Ok(Flow::Continue);
                }
                self.selected_command(io, tag, name, toks, uid, &user).await?;
            }
        }
        Ok(Flow::Continue)
    }

    async fn selected_command(
        &mut self,
        io: &mut Io,
        tag: &str,
        name: &str,
        toks: &[Tok],
        uid: bool,
        user: &User,
    ) -> io::Result<()> {
        let ok =
            |what: &str| format!("{tag} OK {}{what} completed\r\n", if uid { "UID " } else { "" });
        let bad = |why: &str| format!("{tag} BAD {why}\r\n");
        match name {
            "CLOSE" | "UNSELECT" if !uid => {
                if name == "CLOSE" {
                    self.expunge(user).await?;
                }
                self.selected = None;
                send(io, ok(name).as_bytes()).await?;
            }
            "EXPUNGE" if !uid => {
                let mut out = self.expunge(user).await?;
                out.extend(ok("EXPUNGE").into_bytes());
                send(io, &out).await?;
            }
            "FETCH" => {
                let (Some(set), Some(items)) =
                    (toks.first().and_then(Tok::atom), toks.get(1).and_then(fetch_items))
                else {
                    send(io, bad("FETCH set items").as_bytes()).await?;
                    return Ok(());
                };
                let Some(set) = self.seq_set(set, uid) else {
                    send(io, bad("bad sequence set").as_bytes()).await?;
                    return Ok(());
                };
                self.fetch(io, &set, &items, uid, user).await?;
                send(io, ok("FETCH").as_bytes()).await?;
            }
            "STORE" => {
                let (Some(set), Some(op), Some(flags)) = (
                    toks.first().and_then(Tok::atom),
                    toks.get(1).and_then(Tok::atom),
                    toks.get(2),
                ) else {
                    send(io, bad("STORE set op flags").as_bytes()).await?;
                    return Ok(());
                };
                let Some(set) = self.seq_set(set, uid) else {
                    send(io, bad("bad sequence set").as_bytes()).await?;
                    return Ok(());
                };
                let flags: Vec<String> = match flags {
                    Tok::List(l) => l.iter().filter_map(Tok::text).collect(),
                    t => t.text().into_iter().collect(),
                };
                let op = op.to_ascii_uppercase();
                let (mode, silent) = match op.strip_suffix(".SILENT") {
                    Some(m) => (m.to_string(), true),
                    None => (op.clone(), false),
                };
                if !matches!(mode.as_str(), "FLAGS" | "+FLAGS" | "-FLAGS") {
                    send(io, bad("STORE wants FLAGS, +FLAGS, or -FLAGS").as_bytes()).await?;
                    return Ok(());
                }
                if self.selected.as_ref().is_some_and(|s| s.read_only) {
                    send(io, format!("{tag} NO [READ-ONLY] mailbox is read-only\r\n").as_bytes())
                        .await?;
                    return Ok(());
                }
                let out = self.store_flags(&set, &mode, &flags, silent, uid, user).await?;
                let mut out = out;
                out.extend(ok("STORE").into_bytes());
                send(io, &out).await?;
            }
            "SEARCH" => {
                let sel = self.selected.as_ref().expect("selected");
                let max_seq = sel.msgs.len() as u32;
                let max_uid = sel.msgs.last().map_or(0, |m| m.entry.uid as u32);
                let Some(key) = search_keys(toks, max_seq, max_uid) else {
                    send(io, bad("bad search").as_bytes()).await?;
                    return Ok(());
                };
                let hits = self.search(&key, uid, user).await?;
                let mut out = String::from("* SEARCH");
                for h in hits {
                    out.push_str(&format!(" {h}"));
                }
                out.push_str("\r\n");
                out.push_str(&ok("SEARCH"));
                send(io, out.as_bytes()).await?;
            }
            "COPY" | "MOVE" => {
                send(
                    io,
                    format!("{tag} NO [CANNOT] messages stay where the BBS filed them\r\n")
                        .as_bytes(),
                )
                .await?
            }
            _ => send(io, bad("unknown command").as_bytes()).await?,
        }
        Ok(())
    }

    async fn login(
        &mut self,
        io: &mut Io,
        tag: &str,
        login: &str,
        password: &str,
    ) -> io::Result<()> {
        let Some(user) = ferrite_mailbox::auth::verify(&self.server.store, login, password).await
        else {
            tracing::info!(peer = %self.peer, login, "imap: login failed");
            send(
                io,
                format!("{tag} NO [AUTHENTICATIONFAILED] wrong login or password\r\n").as_bytes(),
            )
            .await?;
            return Ok(());
        };
        // The personal mailbox always exists here, so INBOX's UIDVALIDITY
        // doesn't change when the first message arrives.
        let own = user.login.to_ascii_lowercase();
        self.store(move |s| {
            s.transaction(|tx| tx.ensure_area(&own, None, AreaKind::Private, false).map(|_| ()))
        })
        .await?;
        tracing::info!(peer = %self.peer, login = %user.login, "imap: logged in");
        self.user = Some(user);
        let out = format!("{tag} OK [CAPABILITY {}] logged in\r\n", self.capabilities());
        send(io, out.as_bytes()).await
    }

    /// Every folder the user may open.
    async fn folders(&self, user: &User) -> io::Result<Vec<Folder>> {
        let uid = user.id;
        let areas = self.store(move |s| s.areas(uid)).await?;
        let own = user.login.to_ascii_lowercase();
        let sysop = user.is_sysop();
        let mut out = Vec::new();
        for a in areas {
            let is_own = a.name.eq_ignore_ascii_case(&own);
            let name = if is_own {
                "INBOX".to_string()
            } else if a.kind == AreaKind::Public {
                if user.has_role("no-read") && !sysop {
                    continue;
                }
                if !a.listed && a.messages == 0 && !sysop {
                    continue;
                }
                a.name.clone()
            } else if sysop {
                format!("Users/{}", a.name)
            } else {
                continue;
            };
            out.push(Folder {
                name,
                area_id: a.id,
                own: is_own,
                uid_validity: a.uid_validity,
                next_uid: a.next_uid,
            });
        }
        out.sort_by(|a, b| (a.name != "INBOX", &a.name).cmp(&(b.name != "INBOX", &b.name)));
        Ok(out)
    }

    async fn folder(&self, user: &User, name: &str) -> io::Result<Option<Folder>> {
        let folders = self.folders(user).await?;
        Ok(folders.into_iter().find(|f| f.name.eq_ignore_ascii_case(name)))
    }

    /// An area's messages as this user may see them.
    async fn list(&self, user: &User, area_id: i64) -> io::Result<Vec<Msg>> {
        let uid = user.id;
        let mut list = self.store(move |s| s.list_area(area_id, uid)).await?;
        if !user.is_sysop() {
            list.retain(|e| e.held.is_none());
        }
        Ok(list.into_iter().map(|entry| Msg { entry, deleted: false }).collect())
    }

    /// Picks up changes made elsewhere (new mail, kills, read state) and
    /// returns the untagged responses for them. EXPUNGE responses only when
    /// `expunges` (not during FETCH, STORE, or SEARCH: RFC 3501 7.4.1).
    async fn refresh(&mut self, expunges: bool) -> io::Result<Vec<u8>> {
        let (Some(user), Some(sel)) = (self.user.clone(), self.selected.as_ref()) else {
            return Ok(Vec::new());
        };
        let fresh = self.list(&user, sel.folder.area_id).await?;
        let sel = self.selected.as_mut().expect("selected");
        let mut out = Vec::new();
        if expunges {
            for i in (0..sel.msgs.len()).rev() {
                let uid = sel.msgs[i].entry.uid;
                if !fresh.iter().any(|f| f.entry.uid == uid) {
                    sel.msgs.remove(i);
                    out.extend(format!("* {} EXPUNGE\r\n", i + 1).into_bytes());
                }
            }
        }
        for (i, m) in sel.msgs.iter_mut().enumerate() {
            if let Some(f) = fresh.iter().find(|f| f.entry.uid == m.entry.uid)
                && f.entry.read != m.entry.read
            {
                m.entry.read = f.entry.read;
                out.extend(format!("* {} FETCH (FLAGS {})\r\n", i + 1, flags(m)).into_bytes());
            }
        }
        let before = sel.msgs.len();
        for f in fresh {
            if f.entry.uid > sel.top_uid {
                sel.top_uid = f.entry.uid;
                sel.msgs.push(f);
            }
        }
        if sel.msgs.len() != before {
            out.extend(format!("* {} EXISTS\r\n", sel.msgs.len()).into_bytes());
        }
        Ok(out)
    }

    async fn idle(&mut self, io: &mut Io, tag: &str) -> io::Result<Flow> {
        send(io, b"+ idling\r\n").await?;
        let mut tick = tokio::time::interval(self.server.poll);
        tick.tick().await;
        let deadline = tokio::time::sleep(TIMEOUT);
        tokio::pin!(deadline);
        enum Ev {
            Input(bool),
            Tick,
            Timeout,
        }
        loop {
            let ev = tokio::select! {
                r = io.fill_buf() => Ev::Input(r?.is_empty()),
                _ = tick.tick() => Ev::Tick,
                _ = &mut deadline => Ev::Timeout,
            };
            match ev {
                Ev::Input(true) => return Ok(Flow::Logout),
                Ev::Input(false) => break,
                Ev::Tick => {
                    let out = self.refresh(true).await?;
                    if !out.is_empty() {
                        send(io, &out).await?;
                    }
                }
                Ev::Timeout => {
                    send(io, b"* BYE idle too long\r\n").await?;
                    return Ok(Flow::Logout);
                }
            }
        }
        let mut l = String::new();
        (&mut *io).take(MAX_LINE).read_line(&mut l).await?;
        if l.trim().eq_ignore_ascii_case("DONE") {
            send(io, format!("{tag} OK IDLE completed\r\n").as_bytes()).await?;
        } else {
            send(io, format!("{tag} BAD expected DONE\r\n").as_bytes()).await?;
        }
        Ok(Flow::Continue)
    }

    fn seq_set(&self, s: &str, uid: bool) -> Option<SeqSet> {
        let sel = self.selected.as_ref()?;
        let max = if uid {
            sel.msgs.last().map_or(0, |m| m.entry.uid as u32)
        } else {
            sel.msgs.len() as u32
        };
        SeqSet::parse(s, max)
    }

    /// Indexes of the messages a set names.
    fn matching(&self, set: &SeqSet, uid: bool) -> Vec<usize> {
        let Some(sel) = self.selected.as_ref() else { return Vec::new() };
        (0..sel.msgs.len())
            .filter(|&i| {
                set.contains(if uid { sel.msgs[i].entry.uid as u32 } else { i as u32 + 1 })
            })
            .collect()
    }

    async fn fetch(
        &mut self,
        io: &mut Io,
        set: &SeqSet,
        items: &[Item],
        uid: bool,
        user: &User,
    ) -> io::Result<()> {
        let mut items = items.to_vec();
        if uid && !items.contains(&Item::Uid) {
            items.insert(0, Item::Uid);
        }
        let needs_raw = items
            .iter()
            .any(|i| matches!(i, Item::Envelope | Item::Structure(_) | Item::Section(_)));
        let sets_seen = items.iter().any(|i| matches!(i, Item::Section(s) if !s.peek));
        for i in self.matching(set, uid) {
            let sel = self.selected.as_ref().expect("selected");
            let (area, msg_uid, read_only) =
                (sel.folder.area_id, sel.msgs[i].entry.uid, sel.read_only);
            let raw = if needs_raw {
                let user_id = user.id;
                match self.store(move |s| s.read_message(area, msg_uid, user_id)).await? {
                    Some((_, r)) => Some(r.raw),
                    // Killed since we listed it: nothing to send.
                    None => continue,
                }
            } else {
                None
            };
            let mut flags_changed = false;
            if sets_seen
                && !read_only
                && !self.selected.as_ref().expect("selected").msgs[i].entry.read
            {
                let user_id = user.id;
                self.store(move |s| s.transaction(|tx| tx.mark_read(user_id, area, msg_uid)))
                    .await?;
                self.selected.as_mut().expect("selected").msgs[i].entry.read = true;
                flags_changed = true;
            }
            let msg = &self.selected.as_ref().expect("selected").msgs[i];
            let root = raw.as_deref().map(Part::parse);
            let mut out = format!("* {} FETCH (", i + 1).into_bytes();
            let mut first = true;
            let mut sep = |out: &mut Vec<u8>| {
                if !std::mem::take(&mut first) {
                    out.push(b' ');
                }
            };
            for item in &items {
                sep(&mut out);
                match item {
                    Item::Flags => out.extend(format!("FLAGS {}", flags(msg)).into_bytes()),
                    Item::Uid => out.extend(format!("UID {}", msg.entry.uid).into_bytes()),
                    Item::InternalDate => {
                        let t = msg.entry.received_at.or(msg.entry.date_sent).unwrap_or(0);
                        out.extend(format!("INTERNALDATE {}", internal_date(t)).into_bytes());
                    }
                    Item::Size => {
                        out.extend(format!("RFC822.SIZE {}", msg.entry.size).into_bytes())
                    }
                    Item::Envelope => {
                        out.extend_from_slice(b"ENVELOPE ");
                        out.extend(root.as_ref().map(Part::envelope).unwrap_or_default());
                    }
                    Item::Structure(ext) => {
                        out.extend_from_slice(if *ext { b"BODYSTRUCTURE " } else { b"BODY " });
                        out.extend(root.as_ref().map(|r| r.structure(*ext)).unwrap_or_default());
                    }
                    Item::Section(s) => {
                        let (raw, root) =
                            (raw.as_deref().unwrap_or_default(), root.as_ref().expect("parsed"));
                        let mut data = section_bytes(raw, root, &s.section);
                        out.extend_from_slice(s.name.as_bytes());
                        if let Some((origin, count)) = s.partial {
                            let start = origin.min(data.len());
                            let end = start.saturating_add(count).min(data.len());
                            data = data[start..end].to_vec();
                            out.extend(format!("<{origin}>").into_bytes());
                        }
                        out.push(b' ');
                        out.extend(literal(&data));
                    }
                }
            }
            if flags_changed && !items.contains(&Item::Flags) {
                sep(&mut out);
                out.extend(format!("FLAGS {}", flags(msg)).into_bytes());
            }
            out.extend_from_slice(b")\r\n");
            io.get_mut().write_all(&out).await?;
        }
        Ok(())
    }

    async fn store_flags(
        &mut self,
        set: &SeqSet,
        mode: &str,
        flags_in: &[String],
        silent: bool,
        uid: bool,
        user: &User,
    ) -> io::Result<Vec<u8>> {
        let has = |f: &str| flags_in.iter().any(|x| x.eq_ignore_ascii_case(f));
        let (seen, deleted) = (has("\\Seen"), has("\\Deleted"));
        let mut out = Vec::new();
        for i in self.matching(set, uid) {
            let sel = self.selected.as_ref().expect("selected");
            let (area, own) = (sel.folder.area_id, sel.folder.own);
            let m = &sel.msgs[i];
            let want_seen = match mode {
                "FLAGS" => Some(seen),
                "+FLAGS" => seen.then_some(true),
                _ => seen.then_some(false),
            };
            let want_deleted = match mode {
                "FLAGS" => Some(deleted),
                "+FLAGS" => deleted.then_some(true),
                _ => deleted.then_some(false),
            };
            let (msg_uid, was_read) = (m.entry.uid, m.entry.read);
            let may_kill = own
                || user.is_sysop()
                || from_user(m.entry.from_addr.as_deref()) == user.login.to_ascii_lowercase();
            if let Some(s) = want_seen
                && s != was_read
            {
                let user_id = user.id;
                self.store(move |st| {
                    st.transaction(|tx| {
                        if s {
                            tx.mark_read(user_id, area, msg_uid)
                        } else {
                            tx.mark_unread(user_id, area, msg_uid)
                        }
                    })
                })
                .await?;
            }
            let m = &mut self.selected.as_mut().expect("selected").msgs[i];
            if let Some(s) = want_seen {
                m.entry.read = s;
            }
            if let Some(d) = want_deleted {
                m.deleted = d && may_kill;
            }
            // Tell the client when a flag didn't take, even if it asked for silence.
            let refused = want_deleted == Some(true) && !m.deleted;
            if !silent || refused {
                out.extend(format!("* {} FETCH (FLAGS {}", i + 1, flags(m)).into_bytes());
                if uid {
                    out.extend(format!(" UID {}", m.entry.uid).into_bytes());
                }
                out.extend_from_slice(b")\r\n");
            }
        }
        Ok(out)
    }

    /// Kills the messages marked \Deleted and returns the EXPUNGE responses.
    async fn expunge(&mut self, _user: &User) -> io::Result<Vec<u8>> {
        let Some(sel) = self.selected.as_ref() else { return Ok(Vec::new()) };
        if sel.read_only {
            return Ok(Vec::new());
        }
        let area = sel.folder.area_id;
        let doomed: Vec<i64> = sel.msgs.iter().filter(|m| m.deleted).map(|m| m.entry.uid).collect();
        if doomed.is_empty() {
            return Ok(Vec::new());
        }
        let d = doomed.clone();
        self.store(move |s| {
            s.transaction(|tx| {
                for uid in &d {
                    tx.kill(area, *uid)?;
                }
                Ok(())
            })
        })
        .await?;
        let sel = self.selected.as_mut().expect("selected");
        let mut out = Vec::new();
        for i in (0..sel.msgs.len()).rev() {
            if sel.msgs[i].deleted {
                sel.msgs.remove(i);
                out.extend(format!("* {} EXPUNGE\r\n", i + 1).into_bytes());
            }
        }
        tracing::debug!(killed = %compact(doomed.iter().map(|&u| u as u32).collect()), "imap: expunged");
        Ok(out)
    }

    async fn search(&self, key: &Key, uid: bool, user: &User) -> io::Result<Vec<u32>> {
        let sel = self.selected.as_ref().expect("selected");
        let area = sel.folder.area_id;
        let mut hits = Vec::new();
        for (i, m) in sel.msgs.iter().enumerate() {
            let raw = if key.needs_raw() {
                let (msg_uid, user_id) = (m.entry.uid, user.id);
                match self.store(move |s| s.read_message(area, msg_uid, user_id)).await? {
                    Some((_, r)) => Some(r.raw),
                    None => continue,
                }
            } else {
                None
            };
            let c = Candidate {
                seq: i as u32 + 1,
                uid: m.entry.uid as u32,
                seen: m.entry.read,
                deleted: m.deleted,
                size: m.entry.size,
                internal: m.entry.received_at.or(m.entry.date_sent),
                sent: m.entry.date_sent,
                raw: raw.as_deref(),
            };
            if key.matches(&c) {
                hits.push(if uid { c.uid } else { c.seq });
            }
        }
        Ok(hits)
    }
}

fn flags(m: &Msg) -> String {
    let mut f = Vec::new();
    if m.entry.read {
        f.push("\\Seen");
    }
    if m.deleted {
        f.push("\\Deleted");
    }
    format!("({})", f.join(" "))
}

/// The local part of a From address, lower case: who sent it, as the BBS
/// decides whether a user may kill a message.
fn from_user(addr: Option<&str>) -> String {
    let a = addr.unwrap_or_default();
    let a = match (a.find('<'), a.rfind('>')) {
        (Some(s), Some(e)) if s < e => &a[s + 1..e],
        _ => a,
    };
    a.split('@').next().unwrap_or_default().trim().to_ascii_lowercase()
}

fn split_word(b: &[u8]) -> (String, &[u8]) {
    match b.iter().position(|&c| c == b' ') {
        Some(i) => (String::from_utf8_lossy(&b[..i]).into_owned(), &b[i + 1..]),
        None => (String::from_utf8_lossy(b).into_owned(), &b[b.len()..]),
    }
}

/// LIST matching: `*` matches anything, `%` anything but the delimiter.
/// INBOX matches without regard to case.
fn wildcard(pattern: &str, name: &str) -> bool {
    fn go(p: &[u8], n: &[u8]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some((b'*', rest)) => (0..=n.len()).any(|i| go(rest, &n[i..])),
            Some((b'%', rest)) => {
                (0..=n.len()).take_while(|&i| i == 0 || n[i - 1] != b'/').any(|i| go(rest, &n[i..]))
            }
            Some((&c, rest)) => {
                n.first().is_some_and(|&d| d.eq_ignore_ascii_case(&c)) && go(rest, &n[1..])
            }
        }
    }
    go(pattern.as_bytes(), name.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_patterns() {
        assert!(wildcard("*", "Users/q3def"));
        assert!(!wildcard("%", "Users/q3def"));
        assert!(wildcard("%", "tech"));
        assert!(wildcard("Users/%", "Users/q3def"));
        assert!(wildcard("inbox", "INBOX"));
        assert!(!wildcard("t%x", "tech"));
    }

    #[test]
    fn senders() {
        assert_eq!(from_user(Some("Q3DEF@Q1ABC.#NJ.USA.NOAM")), "q3def");
        assert_eq!(from_user(Some("Pat <q4ghi@example.org>")), "q4ghi");
        assert_eq!(from_user(None), "");
    }
}
