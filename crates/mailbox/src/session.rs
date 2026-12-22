//! A mailbox session: login, then MBL/JNOS-style commands until the user leaves.
//!
//! Command names follow the classic packet BBS conventions (`L`, `R`, `S`, `K`,
//! `A`, ...). The exact wording of prompts and listings is this project's own and
//! hasn't been compared with JNOS output yet.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferrite_config::{Gateway, GatewayKind};
use ferrite_core::{Callsign, Live, MessageType};
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Hold, ListEntry, StoreHandle, User, UserRecord};

use crate::deliver::{self, Post, PostError};
use crate::terminal::Terminal;

/// The mailbox's SID. It advertises hierarchical addresses (H), message IDs (M),
/// and BIDs ($). Must match `ferrite_fwd::sid::ours(false)`.
pub const SID: &str = "[FERRITE-0.1-HM$]";
/// The SID on binary-clean connections (NET/ROM), adding FBB B1 compressed
/// forwarding (B1F). Must match `ferrite_fwd::sid::ours(true)`.
pub const SID_B1: &str = "[FERRITE-0.1-B1FHM$]";

/// Everything a session needs, shared by all sessions.
#[derive(Debug)]
pub struct Context {
    pub store: StoreHandle,
    /// The routing rules; replaced on a config reload.
    pub routes: Live<Routes>,
    pub station: Station,
    /// This station's hierarchical address, for From lines.
    pub hierarchy: Option<String>,
    /// `[mailbox]`; replaced on a config reload.
    pub config: Live<ferrite_config::Mailbox>,
    /// Sessions in progress: id -> login.
    pub online: Mutex<BTreeMap<u64, String>>,
    /// The NET/ROM node table, as last published by the node (empty without
    /// one). Shown by the `NODES` command.
    pub nodes: Mutex<Vec<NodeInfo>>,
    pub idle_timeout: Duration,
    /// Convers chat, for `CONV`.
    pub chat: Option<Arc<ferrite_convers::Hub>>,
    /// `[station] isolated`: gateways don't connect out (F118). Fixed at
    /// startup, so a reload of `[mailbox]` can't turn them back on.
    pub isolated: bool,
    next_id: AtomicU64,
}

impl Context {
    pub fn new(
        store: StoreHandle,
        routes: Arc<Routes>,
        station: Station,
        hierarchy: Option<String>,
        config: ferrite_config::Mailbox,
    ) -> Self {
        Self {
            store,
            routes: Live::from_arc(routes),
            station,
            hierarchy,
            config: Live::new(config),
            online: Mutex::new(BTreeMap::new()),
            nodes: Mutex::new(Vec::new()),
            idle_timeout: Duration::from_secs(30 * 60),
            chat: None,
            isolated: false,
            next_id: AtomicU64::new(1),
        }
    }

    /// The rules a post submitted now is routed by (see [`PostRules`]).
    ///
    /// [`PostRules`]: crate::PostRules
    pub fn post_rules(&self) -> crate::PostRules {
        crate::PostRules { routes: self.routes.get(), station: self.station.clone() }
    }

    /// Turns on `CONV`.
    pub fn with_chat(mut self, hub: Arc<ferrite_convers::Hub>) -> Self {
        self.chat = Some(hub);
        self
    }

    /// An isolated station: gateway commands are answered, but nothing
    /// connects out.
    pub fn isolated(mut self, isolated: bool) -> Self {
        self.isolated = isolated;
        self
    }

    /// The station's callsign, without SSID.
    pub fn own(&self) -> String {
        self.station.callsign.base().to_string()
    }

    /// The From address for mail a local user sends: `login@hierarchy`, or
    /// `login@CALL` without a hierarchy.
    pub fn sender_address(&self, login: &str) -> String {
        let login = login.to_ascii_lowercase();
        match &self.hierarchy {
            Some(h) => format!("{login}@{}", h.to_ascii_lowercase()),
            None => format!("{login}@{}", self.own().to_ascii_lowercase()),
        }
    }
}

/// A NET/ROM destination for the `NODES` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    pub alias: String,
    pub call: String,
    /// (neighbor, quality, obsolescence), best first.
    pub routes: Vec<(String, u8, u8)>,
}

/// How the user is identified.
#[derive(Debug, Clone)]
pub enum Identity {
    /// Ask for login and password (telnet).
    Password,
    /// The link layer already says who it is (an AX.25 or NET/ROM connect).
    Callsign(Callsign),
    /// The transport has already checked the login (SSH).
    Account(User),
}

/// How a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    Bye,
    Disconnected,
    LoginFailed,
    IdleTimeout,
    /// The account was disabled or removed during the session (F125).
    Revoked,
    /// The far end sent a forwarding SID: hand the connection to the forwarder.
    Forwarding {
        login: String,
        sid: String,
    },
}

/// Runs one session to the end.
pub async fn run<T: Terminal>(t: &mut T, cx: &Context, identity: Identity) -> io::Result<Ended> {
    t.write_text(&format!("{} mailbox (ferrite-bbs {})\n", cx.own(), env!("CARGO_PKG_VERSION")))
        .await?;
    let via = match &identity {
        Identity::Password => Via::Telnet,
        Identity::Callsign(_) => Via::Radio,
        Identity::Account(_) => Via::Ssh,
    };
    let user = match login(t, cx, identity).await? {
        Ok(u) => u,
        Err(ended) => return Ok(ended),
    };
    let id = cx.next_id.fetch_add(1, Ordering::Relaxed);
    lock(&cx.online).insert(id, user.login.clone());
    tracing::info!(user = %user.login, peer = %t.peer(), "mailbox login");
    // Interactive output is paged, and the transport may echo and edit lines
    // itself. A BBS logging in to forward gets neither.
    let setting = if user.has_role("bbs") {
        // A partner set for FBB's B1 over telnet is offered B1 in the SID.
        if cx.routes.get().b1_over_telnet(&user.login) && !t.binary() && t.allow_binary() {
            tracing::info!(user = %user.login, "B1 over telnet, FBB's way");
        }
        Some(0)
    } else {
        t.interactive().await?;
        user.page_lines.map(|n| u16::try_from(n.max(0)).unwrap_or(u16::MAX))
    };
    let mut paged = crate::paging::Paged::new(t, setting, cx.idle_timeout);
    let result = Session::new(cx, user, via).run(&mut paged).await;
    lock(&cx.online).remove(&id);
    result
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

async fn read<T: Terminal>(t: &mut T, cx: &Context) -> io::Result<Result<String, Ended>> {
    match tokio::time::timeout(cx.idle_timeout, t.read_line()).await {
        Err(_) => Ok(Err(Ended::IdleTimeout)),
        Ok(Ok(None)) => Ok(Err(Ended::Disconnected)),
        Ok(Ok(Some(line))) => Ok(Ok(line)),
        Ok(Err(e)) => Err(e),
    }
}

macro_rules! line_or_end {
    ($t:expr, $cx:expr) => {
        match read($t, $cx).await? {
            Ok(l) => l,
            Err(ended) => return Ok(Err(ended)),
        }
    };
}

async fn login<T: Terminal>(
    t: &mut T,
    cx: &Context,
    identity: Identity,
) -> io::Result<Result<User, Ended>> {
    let identity = match identity {
        Identity::Account(u) => {
            touch(cx, u.id).await?;
            return Ok(Ok(u));
        }
        other => other,
    };
    if let Identity::Callsign(call) = identity {
        let login = call.without_ssid().to_string();
        return Ok(match find_or_guest(cx, &login, &call.to_string()).await? {
            Some(u) => Ok(u),
            None => {
                t.write_text("Not permitted.\n").await?;
                Err(Ended::LoginFailed)
            }
        });
    }
    for _ in 0..3 {
        t.write_text("login: ").await?;
        let name = line_or_end!(t, cx).trim().to_string();
        if name.is_empty() {
            continue;
        }
        let login =
            name.parse::<Callsign>().map(|c| c.without_ssid().to_string()).unwrap_or(name.clone());
        let user = {
            let l = login.clone();
            cx.store.read(move |s| s.user_by_login(&l)).await.map_err(gone)?.map_err(store_err)?
        };
        let guests = cx.config.get().guest_login && name.parse::<Callsign>().is_ok();
        // A returning guest is let in as on the first visit, and greeted the
        // same, so the two can't be told apart.
        if let Some(u) = user.as_ref().filter(|u| guests && crate::auth::passwordless_guest(u)) {
            touch(cx, u.id).await?;
            t.write_text(GUEST_WELCOME).await?;
            return Ok(Ok(u.clone()));
        }
        if user.is_none() && guests {
            if let Some(u) = find_or_guest(cx, &login, &name).await? {
                t.write_text(GUEST_WELCOME).await?;
                return Ok(Ok(u));
            }
        } else {
            // Always ask for a password, even for an unknown, disabled, or
            // password-less account, so a login can't be probed for which of
            // those it is. Accounts without a password can't log in by telnet;
            // a link-layer connect (AX.25) still can.
            t.write_text("Password: ").await?;
            t.set_echo(false).await?;
            let pw = read(t, cx).await?;
            t.set_echo(true).await?;
            t.write_text("\n").await?;
            let pw = match pw {
                Ok(p) => p,
                Err(e) => return Ok(Err(e)),
            };
            let hash = user
                .as_ref()
                .filter(|u| !u.has_role("disabled"))
                .and_then(|u| u.password_hash.clone());
            let ok = match hash {
                Some(hash) => tokio::task::spawn_blocking(move || {
                    ferrite_store::auth::verify_password(&hash, &pw)
                })
                .await
                .unwrap_or(false),
                None => false,
            };
            if let (true, Some(u)) = (ok, user) {
                touch(cx, u.id).await?;
                return Ok(Ok(u));
            }
        }
        t.write_text("Login incorrect.\n").await?;
    }
    Ok(Err(Ended::LoginFailed))
}

const GUEST_WELCOME: &str = "Welcome! You're logged in as a guest: you can read but not send.\n";

/// An existing account, or a new guest account if guests are allowed.
async fn find_or_guest(cx: &Context, login: &str, callsign: &str) -> io::Result<Option<User>> {
    let (login, callsign, guests) =
        (login.to_string(), callsign.to_string(), cx.config.get().guest_login);
    cx.store
        .call(move |s| -> ferrite_store::Result<Option<User>> {
            if let Some(u) = s.user_by_login(&login)? {
                return Ok((!u.has_role("disabled")).then_some(u));
            }
            if !guests {
                return Ok(None);
            }
            s.transaction(|tx| {
                let id = tx.upsert_user(&UserRecord {
                    login: login.clone(),
                    callsign: Some(callsign.to_uppercase()),
                    ..Default::default()
                })?;
                tx.set_roles(id, "user,no-send,guest")
            })?;
            s.user_by_login(&login)
        })
        .await
        .map_err(gone)?
        .map_err(store_err)
}

async fn touch(cx: &Context, id: i64) -> io::Result<()> {
    let now = jiff::Timestamp::now().as_second();
    cx.store
        .call(move |s| s.transaction(|tx| tx.touch_login(id, now)))
        .await
        .map_err(gone)?
        .map_err(store_err)
}

fn gone(e: ferrite_store::StoreGone) -> io::Error {
    io::Error::other(e)
}

fn store_err(e: ferrite_store::StoreError) -> io::Error {
    io::Error::other(e)
}

struct Session<'a> {
    cx: &'a Context,
    user: User,
    /// Current area name and id (the id is `None` if the area doesn't exist yet,
    /// e.g. an empty personal mailbox).
    area: String,
    area_id: Option<i64>,
    /// The message last read, as (area id, number): `SR` without a number
    /// replies to it, but only in that area (F33).
    last_read: Option<(i64, i64)>,
    /// How the session logged in.
    via: Via,
    /// The account holds the sysop role. Over radio, `user` doesn't show it
    /// until a one-time code unlocks it (see [`crate::totp`]).
    holds_sysop: bool,
    unlocked: bool,
    /// Wrong codes given to `SYSOP` in this session.
    wrong_codes: u8,
}

/// Wrong codes to `SYSOP` before the session ends.
const WRONG_CODES_PER_SESSION: u8 = 3;

/// The account as a session may use it: over radio, without sysop until a
/// one-time code unlocks it. Every check reads the session's `user`, so
/// this is the one place the difference is made.
fn effective(mut user: User, via: Via, unlocked: bool) -> User {
    if via == Via::Radio && !unlocked && user.is_sysop() {
        user.roles =
            user.roles.split(',').filter(|r| r.trim() != "sysop").collect::<Vec<_>>().join(",");
    }
    user
}

/// How a session logged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    /// A password, over telnet.
    Telnet,
    /// The link layer's callsign alone (AX.25, NET/ROM): sysop commands
    /// wait for a one-time code.
    Radio,
    /// SSH, by password or key, over an encrypted connection.
    Ssh,
}

impl<'a> Session<'a> {
    fn new(cx: &'a Context, user: User, via: Via) -> Self {
        let area = user.login.to_ascii_lowercase();
        let holds_sysop = user.is_sysop();
        let user = effective(user, via, false);
        Self {
            cx,
            user,
            area,
            area_id: None,
            last_read: None,
            via,
            holds_sysop,
            unlocked: false,
            wrong_codes: 0,
        }
    }

    async fn store<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut ferrite_store::Store) -> ferrite_store::Result<R> + Send + 'static,
    ) -> io::Result<R> {
        self.cx.store.call(f).await.map_err(gone)?.map_err(store_err)
    }

    /// [`store`](Self::store) for a read, skipped if the session goes away
    /// before it starts (F123).
    async fn read_store<R: Send + 'static>(
        &self,
        f: impl FnOnce(&ferrite_store::Store) -> ferrite_store::Result<R> + Send + 'static,
    ) -> io::Result<R> {
        self.cx.store.read(f).await.map_err(gone)?.map_err(store_err)
    }

    async fn run<T: Terminal>(mut self, t: &mut T) -> io::Result<Ended> {
        t.write_text(&format!("{}\n", if t.binary() { SID_B1 } else { SID })).await?;
        self.select_area(&self.area.clone()).await?;
        // A BBS logging in to forward gets the SID and a bare prompt, as JNOS
        // gives one (seen with JNOS 2.0r-rc): no greeting, area, or menu.
        if !self.partner() {
            self.greet(t).await?;
        }

        loop {
            t.reset_paging();
            self.prompt(t).await?;
            let line = match read(t, self.cx).await? {
                Ok(l) => l,
                Err(ended) => return Ok(ended),
            };
            let line = line.trim();
            if line.starts_with('[') && line.ends_with(']') && line.contains('-') {
                return Ok(Ended::Forwarding {
                    login: self.user.login.clone(),
                    sid: line.to_string(),
                });
            }
            if line.is_empty() {
                continue;
            }
            // The account as it is now, before each command (F125).
            match self.refresh_account(t).await? {
                Some(Flow::Continue) => continue,
                Some(Flow::End(e)) => return Ok(e),
                None => {}
            }
            match self.command(t, line).await? {
                Flow::Continue => {}
                Flow::End(e) => return Ok(e),
            }
        }
    }

    /// Takes the account as it is now (see [`crate::auth::current`]). `None`
    /// to go on with the command; `Some` to skip it (the store didn't
    /// answer) or end the session (the account was disabled or removed). If
    /// the roles changed and the current area is no longer readable, the
    /// user is moved to their own mailbox.
    async fn refresh_account<T: Terminal>(&mut self, t: &mut T) -> io::Result<Option<Flow>> {
        match crate::auth::current(&self.cx.store, &self.user).await {
            Ok(Some(fresh)) => {
                self.holds_sysop = fresh.is_sysop();
                let fresh = effective(fresh, self.via, self.unlocked);
                let changed = fresh.roles != self.user.roles;
                self.user = fresh;
                if changed {
                    tracing::info!(user = %self.user.login, roles = %self.user.roles, "mailbox: roles changed during the session");
                    let (uid, area) = (self.user.id, self.area.clone());
                    let kind = self
                        .read_store(move |s| {
                            Ok(s.areas(uid)?
                                .into_iter()
                                .find(|a| a.name.eq_ignore_ascii_case(&area))
                                .map(|a| a.kind))
                        })
                        .await?;
                    if let Some(kind) = kind
                        && !self.can_read_area(&self.area.clone(), kind)
                    {
                        let mine = self.user.login.to_ascii_lowercase();
                        self.select_area(&mine).await?;
                        t.write_text(&format!("Your access has changed: you're in {mine} now.\n"))
                            .await?;
                    }
                }
                Ok(None)
            }
            Ok(None) => {
                tracing::info!(user = %self.user.login, "mailbox: account disabled or removed; session ended");
                t.write_text("This account is no longer active. 73.\n").await?;
                Ok(Some(Flow::End(Ended::Revoked)))
            }
            Err(_) => {
                t.write_text("Your account can't be checked just now; try again shortly.\n")
                    .await?;
                Ok(Some(Flow::Continue))
            }
        }
    }

    /// A forwarding partner's account (the `bbs` role).
    fn partner(&self) -> bool {
        self.user.has_role("bbs")
    }

    /// The greeting a person gets after login.
    async fn greet<T: Terminal>(&mut self, t: &mut T) -> io::Result<()> {
        let mine = self.unread_in_mailbox().await?;
        let mut hello = format!("Hello {}", self.user.name.as_deref().unwrap_or(&self.user.login));
        if mine > 0 {
            let _ =
                write!(hello, ", you have {mine} new message{}", if mine == 1 { "" } else { "s" });
        }
        t.write_text(&format!("{hello}.\n")).await?;
        if self.via == Via::Radio && self.holds_sysop {
            t.write_text(
                "Sysop commands are locked over radio: SYSOP and a one-time code unlock them.\n",
            )
            .await?;
        }
        if self.user.name.is_none() || self.user.home_bbs.is_none() {
            t.write_text("Please register: N <your name>, then NH <your home BBS>.\n").await?;
        }
        Ok(())
    }

    async fn prompt<T: Terminal>(&self, t: &mut T) -> io::Result<()> {
        if self.partner() {
            return t.write_text(">\n").await;
        }
        if self.user.expert {
            t.write_text(&format!("{}> ", self.area)).await
        } else {
            t.write_text(&format!(
                "Area: {}\n?,A,B,H,I,K,L,N,R,S,U,X{} >\n",
                self.area,
                if self.user.is_sysop() { ",@" } else { "" }
            ))
            .await
        }
    }

    async fn command<T: Terminal>(&mut self, t: &mut T, line: &str) -> io::Result<Flow> {
        let (cmd, rest) = match line.split_once(char::is_whitespace) {
            Some((c, r)) => (c.to_ascii_uppercase(), r.trim()),
            None => (line.to_ascii_uppercase(), ""),
        };
        if let Some(g) =
            self.cx.config.get().gateway.iter().find(|g| g.name.eq_ignore_ascii_case(&cmd)).cloned()
        {
            self.gateway(t, &g).await?;
            return Ok(Flow::Continue);
        }
        let sysop = self.user.is_sysop();
        match cmd.as_str() {
            "B" | "BYE" | "Q" | "QUIT" => {
                t.write_text(&format!("73! Thank you for using {}.\n", self.cx.own())).await?;
                return Ok(Flow::End(Ended::Bye));
            }
            "?" | "H" | "HELP" => self.help(t).await?,
            "A" | "AREA" => self.area_cmd(t, rest).await?,
            "L" | "LIST" => self.list(t, ListWhat::All, rest).await?,
            "LM" => self.list(t, ListWhat::Mine, rest).await?,
            "LB" => self.list(t, ListWhat::Bulletins, rest).await?,
            "LL" => self.list(t, ListWhat::Last, rest).await?,
            "LH" if sysop => self.list(t, ListWhat::Held, rest).await?,
            "R" | "READ" => self.read_cmd(t, rest, false).await?,
            "RH" | "V" => self.read_cmd(t, rest, true).await?,
            "RM" => self.read_mine(t).await?,
            "S" | "SP" | "SB" | "ST" => self.send(t, &cmd, rest, None).await?,
            "SR" => self.reply(t, rest).await?,
            "K" | "KILL" => self.kill(t, rest).await?,
            "KM" => self.kill_mine(t).await?,
            "N" => self.register(t, Some(rest), None, None).await?,
            "NH" => self.register(t, None, Some(rest), None).await?,
            "NE" => self.register(t, None, None, Some(rest)).await?,
            "X" => {
                self.user.expert = !self.user.expert;
                let (id, e) = (self.user.id, self.user.expert);
                self.store(move |s| {
                    s.transaction(|tx| tx.update_profile(id, None, None, None, Some(e)))
                })
                .await?;
                t.write_text(if e { "Expert mode on.\n" } else { "Expert mode off.\n" }).await?;
            }
            "I" | "INFO" => {
                let text = self.cx.config.get().info.clone().unwrap_or_else(|| {
                    format!("{} running ferrite-bbs {}.", self.cx.own(), env!("CARGO_PKG_VERSION"))
                });
                t.write_text(&format!("{text}\n")).await?;
            }
            "NODES" => self.nodes(t, rest).await?,
            "CONV" | "CHAT" if self.cx.chat.is_some() => {
                let hub = self.cx.chat.clone().expect("checked");
                // Chat arrives on its own; a more-prompt would hold it up.
                t.suspend_paging(true);
                let ended = crate::chat::run(t, self.cx, &hub, &self.user, rest).await;
                t.suspend_paging(false);
                if let Some(ended) = ended? {
                    return Ok(Flow::End(ended));
                }
            }
            "U" => {
                let online: Vec<String> = lock(&self.cx.online).values().cloned().collect();
                t.write_text(&format!("Online: {}\n", online.join(", "))).await?;
            }
            // Sysop commands.
            "MM" | "MC" if sysop => self.move_copy(t, rest, cmd == "MC").await?,
            "HOLD" if sysop => self.hold(t, rest).await?,
            "LF" if sysop => self.list_queue(t, rest).await?,
            "RF" if sysop => self.read_queued(t, rest).await?,
            "REL" | "RELEASE" if sysop => self.release(t, rest).await?,
            "USERS" if sysop => self.users(t).await?,
            "SETROLE" if sysop => self.set_role(t, rest).await?,
            "PASSWD" => self.passwd(t, rest).await?,
            "SYSOP" => {
                if let Some(flow) = self.unlock(t, rest).await? {
                    return Ok(flow);
                }
            }
            "TOTP" if sysop && self.via == Via::Ssh => self.totp(t, rest).await?,
            // OP is FBB's name for it.
            "PAGE" | "OP" => self.page(t, rest).await?,
            _ => t.write_text(&format!("Unknown command {cmd}. Type ? for help.\n")).await?,
        }
        Ok(Flow::Continue)
    }

    async fn help<T: Terminal>(&self, t: &mut T) -> io::Result<()> {
        let mut h = String::from(
            "A [area]        list areas, or change to one\n\
             L [n]           list messages (from number n)\n\
             LM LB LL n      list mine / bulletins / the last n\n\
             R n...  RH n    read (RH: with full headers)\n\
             RM              read your unread personal mail\n\
             SP call[@bbs]   send personal mail; SB cat@dist a bulletin; ST zip@ntsXX traffic\n\
             SR [n]          reply to a message\n\
             K n...  KM      kill messages / kill your read mail\n\
             N name  NH bbs  NE email   register your name, home BBS, email\n\
             X               expert mode on/off\n\
             NODES [node]    the NET/ROM node table, or the routes to one node\n\
             I  U  B         info, who's online, bye\n\
             PAGE [n|AUTO]   lines per page (0 for no paging)\n\
             PASSWD          change your password\n",
        );
        if self.cx.chat.is_some() {
            h.push_str(
                "CONV [n]        convers chat (in channel n)
",
            );
        }
        for g in &self.cx.config.get().gateway {
            let what = g.description.as_deref().unwrap_or(&g.target);
            let off = if self.cx.isolated { " (off: this station is isolated)" } else { "" };
            let _ = writeln!(h, "{:<15} {what}{off}", g.name);
        }
        if self.user.is_sysop() {
            h.push_str(
                "Sysop: LH (held), HOLD n [reason], REL n|ALL [reason], MM/MC n area,\n\
                 \x20      LF [partner] (forward queue), RF n (read from it),\n\
                 \x20      USERS, SETROLE call roles, PASSWD call\n",
            );
            if self.via == Via::Ssh {
                h.push_str(
                    "       TOTP [NEW | code | OFF code]  one-time codes for SYSOP over radio\n",
                );
            }
        } else if self.holds_sysop && self.via == Via::Radio {
            h.push_str("SYSOP [code]    unlock sysop commands with a one-time code\n");
        }
        t.write_text(&h).await
    }

    /// `PAGE`: show the page length; `PAGE n` sets it (0 for off); `PAGE
    /// AUTO` follows the screen again.
    async fn page<T: Terminal>(&mut self, t: &mut T, rest: &str) -> io::Result<()> {
        let rest = rest.trim();
        if !rest.is_empty() {
            let setting = if rest.eq_ignore_ascii_case("auto") {
                None
            } else {
                match rest.parse::<u16>() {
                    Ok(n) if n == 0 || (4..=500).contains(&n) => Some(n),
                    _ => {
                        return t
                            .write_text("Usage: PAGE n (4 to 500), PAGE 0 for none, or PAGE AUTO\n")
                            .await;
                    }
                }
            };
            let (id, stored) = (self.user.id, setting.map(i64::from));
            self.store(move |s| s.transaction(|tx| tx.set_page_lines(id, stored))).await?;
            self.user.page_lines = stored;
            t.set_page_lines(setting);
        }
        let (setting, now) = t.page_lines();
        let how = match (setting, now) {
            (Some(0), _) | (None, 0) => "Paging is off.".to_string(),
            (Some(n), _) => format!("Paging: {n} lines per page."),
            (None, n) => format!("Paging: {n} lines per page (automatic)."),
        };
        t.write_text(&format!("{how}\n")).await
    }

    // ---- areas ----

    fn can_read_area(&self, name: &str, kind: AreaKind) -> bool {
        crate::access::may_read(&self.user, name, kind)
    }

    /// The current area's id. One that didn't exist when selected (a personal
    /// mailbox before its first message) is looked up again, since mail may
    /// have created it since (F34).
    async fn area(&self) -> io::Result<Option<i64>> {
        if self.area_id.is_some() {
            return Ok(self.area_id);
        }
        let n = self.area.clone();
        self.read_store(move |s| s.area_id(&n)).await
    }

    async fn select_area(&mut self, name: &str) -> io::Result<bool> {
        let n = name.to_ascii_lowercase();
        let id = self.read_store(move |s| s.area_id(&n)).await?;
        self.area = name.to_ascii_lowercase();
        self.area_id = id;
        Ok(id.is_some())
    }

    async fn area_cmd<T: Terminal>(&mut self, t: &mut T, rest: &str) -> io::Result<()> {
        let uid = self.user.id;
        let areas = self.read_store(move |s| s.areas(uid)).await?;
        if rest.is_empty() {
            let mut out = String::from("Area         Msgs   New  Description\n");
            for a in areas.iter().filter(|a| self.can_read_area(&a.name, a.kind)) {
                if !a.listed && a.messages == 0 && !self.user.is_sysop() {
                    continue;
                }
                let _ = writeln!(
                    out,
                    "{:<12} {:>4}  {:>4}  {}",
                    a.name,
                    a.messages,
                    a.unread,
                    a.description.as_deref().unwrap_or("")
                );
            }
            return t.write_text(&out).await;
        }
        let want = rest.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
        let known = areas.iter().find(|a| a.name.eq_ignore_ascii_case(&want));
        let ok = match known {
            Some(a) => self.can_read_area(&a.name, a.kind),
            None => want == self.user.login.to_ascii_lowercase(),
        };
        if !ok {
            return t.write_text(&format!("No such area: {want}\n")).await;
        }
        self.select_area(&want).await?;
        let (count, unread) = known.map_or((0, 0), |a| (a.messages, a.unread));
        t.write_text(&format!("{want}: {count} messages, {unread} new.\n")).await
    }

    async fn current_list(&self) -> io::Result<Vec<ListEntry>> {
        let Some(area) = self.area().await? else { return Ok(Vec::new()) };
        let uid = self.user.id;
        let mut list = self.read_store(move |s| s.list_area(area, uid)).await?;
        if !self.user.is_sysop() {
            list.retain(|e| e.held.is_none());
        }
        Ok(list)
    }

    async fn unread_in_mailbox(&self) -> io::Result<i64> {
        let (uid, login) = (self.user.id, self.user.login.to_ascii_lowercase());
        let areas = self.read_store(move |s| s.areas(uid)).await?;
        Ok(areas.iter().find(|a| a.name == login).map_or(0, |a| a.unread))
    }

    // ---- listing and reading ----

    async fn list<T: Terminal>(&self, t: &mut T, what: ListWhat, rest: &str) -> io::Result<()> {
        let mut list = self.current_list().await?;
        let n: Option<i64> = rest.split_whitespace().next().and_then(|n| n.parse().ok());
        let me = self.user.login.to_ascii_lowercase();
        match what {
            ListWhat::All => {
                if let Some(from) = n {
                    list.retain(|e| e.uid >= from);
                }
            }
            ListWhat::Mine => list.retain(|e| {
                user_part(e.to_addr.as_deref()) == me || user_part(e.from_addr.as_deref()) == me
            }),
            ListWhat::Bulletins => list.retain(|e| e.kind == Some('B')),
            ListWhat::Last => {
                let keep = n.unwrap_or(10).max(0) as usize;
                let skip = list.len().saturating_sub(keep);
                list.drain(..skip);
            }
            ListWhat::Held => list.retain(|e| e.held.is_some()),
        }
        if list.is_empty() {
            return t.write_text("No messages.\n").await;
        }
        let mut out = String::from("Msg#  Stat  Size To           From       Date/Time  Subject\n");
        // Newest first, as packet BBSs list.
        for e in list.iter().rev() {
            out.push_str(&list_line(e));
            out.push('\n');
            if let Some(h) = &e.held {
                let _ = writeln!(out, "      held: {h}");
            }
        }
        t.write_text(&out).await
    }

    async fn read_cmd<T: Terminal>(&mut self, t: &mut T, rest: &str, full: bool) -> io::Result<()> {
        let nums = numbers(rest);
        if nums.is_empty() {
            return t.write_text("Read which message? (R n)\n").await;
        }
        for n in nums {
            self.read_one(t, n, full).await?;
            if t.output_stopped() {
                break;
            }
        }
        Ok(())
    }

    async fn read_one<T: Terminal>(&mut self, t: &mut T, n: i64, full: bool) -> io::Result<()> {
        let Some(area) = self.area().await? else {
            return t.write_text(&format!("No message {n}.\n")).await;
        };
        let uid = self.user.id;
        let got = self.read_store(move |s| s.read_message(area, n, uid)).await?;
        let Some((entry, raw)) = got.filter(|(e, _)| e.held.is_none() || self.user.is_sysop())
        else {
            return t.write_text(&format!("No message {n}.\n")).await;
        };
        let mut head = format!("Message #{n}\n");
        if full {
            t.write_text(&head).await?;
            t.write_raw(&raw.raw).await?;
        } else {
            for (label, v) in [
                ("Date", fmt_date(entry.date_sent)),
                ("From", entry.from_addr.clone().unwrap_or_default()),
                ("To", entry.to_addr.clone().unwrap_or_default()),
                ("Subject", entry.subject.clone().unwrap_or_default()),
                ("BID", entry.bid.clone().unwrap_or_default()),
            ] {
                let _ = writeln!(head, "{label}: {v}");
            }
            if let Some(h) = &entry.held {
                let _ = writeln!(head, "Held: {h}");
            }
            head.push('\n');
            t.write_text(&head).await?;
            t.write_raw(ferrite_core::message::body_of(&raw.raw)).await?;
        }
        t.write_text("\n").await?;
        // Stopped partway (Q at the more-prompt, a timeout, a disconnect):
        // the rest wasn't seen, so it isn't read, and KM won't take it (F32).
        if t.output_stopped() {
            return Ok(());
        }
        self.store(move |s| s.transaction(|tx| tx.mark_read(uid, area, n))).await?;
        self.last_read = Some((area, n));
        Ok(())
    }

    async fn read_mine<T: Terminal>(&mut self, t: &mut T) -> io::Result<()> {
        let login = self.user.login.clone();
        self.select_area(&login).await?;
        let unread: Vec<i64> =
            self.current_list().await?.iter().filter(|e| !e.read).map(|e| e.uid).collect();
        if unread.is_empty() {
            return t.write_text("No new personal mail.\n").await;
        }
        for n in unread {
            self.read_one(t, n, false).await?;
            if t.output_stopped() {
                break;
            }
        }
        Ok(())
    }

    // ---- sending ----

    async fn send<T: Terminal>(
        &mut self,
        t: &mut T,
        cmd: &str,
        rest: &str,
        subject: Option<String>,
    ) -> io::Result<()> {
        if !crate::access::may_send(&self.user) {
            return t.write_text("Sorry, this account can't send messages. Ask the sysop.\n").await;
        }
        let kind = match cmd {
            "SB" => MessageType::Bulletin,
            "ST" => MessageType::Traffic,
            _ => MessageType::Personal,
        };
        let Some(mut args) = SendArgs::parse(rest) else {
            return t.write_text("Usage: SP call[@bbs] [< from] [$bid]\n").await;
        };
        // Naming yourself is allowed: the RRI/DTN batch format puts the
        // station of origin there (`ST 75025@NTSTX < Q1ABC`), normally the
        // operator's own call.
        if args.from.as_deref().is_some_and(|f| self.is_me(f)) {
            args.from = None;
        }
        if args.from.is_some() && !(self.user.is_sysop() || self.user.has_role("bbs")) {
            return t.write_text("Only the sysop can send as someone else.\n").await;
        }
        let subject = match subject {
            Some(s) => s,
            None => {
                t.write_text("Subject: ").await?;
                match read(t, self.cx).await? {
                    Ok(s) => s.trim().to_string(),
                    Err(_) => return Ok(()),
                }
            }
        };
        t.write_text(
            "Enter message. End with /EX or Ctrl-Z on a line of its own. /ABORT cancels.\n",
        )
        .await?;
        let mut body = Vec::new();
        loop {
            let line = match read(t, self.cx).await? {
                Ok(l) => l,
                Err(_) => return Ok(()),
            };
            let trimmed = line.trim_end();
            if trimmed.eq_ignore_ascii_case("/EX") || trimmed.starts_with('\u{1a}') {
                break;
            }
            if trimmed.eq_ignore_ascii_case("/ABORT") {
                return t.write_text("Message canceled.\n").await;
            }
            body.extend_from_slice(line.as_bytes());
            body.extend_from_slice(b"\r\n");
        }

        let from = args.from.clone().unwrap_or_else(|| self.sender_address());
        let origin = format!("mailbox:{}", self.user.login);
        let (routes, station, to, bid) =
            (self.cx.routes.get(), self.cx.station.clone(), args.to.clone(), args.bid.clone());
        let result = self
            .cx
            .store
            .call(move |s| {
                deliver::post(
                    s,
                    &routes,
                    &station,
                    &Post {
                        kind,
                        to: &to,
                        from: &from,
                        subject: &subject,
                        body: &body,
                        bid: bid.as_deref(),
                        origin: &origin,
                        received_from: None,
                        raw: None,
                        received: None,
                        force_hold: None,
                        date_sent: None,
                    },
                )
            })
            .await
            .map_err(gone)?;
        match result {
            Ok(p) => {
                let mut msg = format!("Message queued, BID {}.", p.bid);
                if let Some(h) = p.filings.iter().find_map(|f| f.hold.as_ref()) {
                    let _ = write!(msg, " It's held for the sysop: {h}.");
                }
                t.write_text(&format!("{msg}\n")).await
            }
            Err(PostError::Store(e)) => Err(store_err(e)),
            Err(e) => t.write_text(&format!("Not sent: {e}\n")).await,
        }
    }

    async fn reply<T: Terminal>(&mut self, t: &mut T, rest: &str) -> io::Result<()> {
        let here = self.area().await?;
        let last = self.last_read.filter(|(a, _)| Some(*a) == here).map(|(_, n)| n);
        let Some(n) = numbers(rest).first().copied().or(last) else {
            return t.write_text("Reply to which message? (SR n)\n").await;
        };
        let Some(area) = here else {
            return t.write_text(&format!("No message {n}.\n")).await;
        };
        let uid = self.user.id;
        let Some((e, _)) = self.read_store(move |s| s.read_message(area, n, uid)).await? else {
            return t.write_text(&format!("No message {n}.\n")).await;
        };
        let to = e.from_addr.clone().unwrap_or_default();
        let subject = e.subject.clone().unwrap_or_default();
        let subject = if subject.to_ascii_lowercase().starts_with("re:") {
            subject
        } else {
            format!("Re: {subject}")
        };
        t.write_text(&format!("Replying to {to}, subject {subject}\n")).await?;
        self.send(t, "SP", &to, Some(subject)).await
    }

    fn sender_address(&self) -> String {
        self.cx.sender_address(&self.user.login)
    }

    /// Whether `who` (a call, with or without SSID or `@bbs`) is this user.
    fn is_me(&self, who: &str) -> bool {
        let base = |s: &str| -> String {
            let s = s.split('@').next().unwrap_or(s);
            s.parse::<Callsign>()
                .map(|c| c.without_ssid().to_string())
                .unwrap_or_else(|_| s.to_string())
                .to_ascii_uppercase()
        };
        let who = base(who);
        who == base(&self.user.login)
            || self.user.callsign.as_deref().is_some_and(|c| base(c) == who)
    }

    // ---- killing ----

    async fn kill<T: Terminal>(&mut self, t: &mut T, rest: &str) -> io::Result<()> {
        let Some(area) = self.area().await? else {
            return t.write_text("Nothing to kill here.\n").await;
        };
        let list = self.current_list().await?;
        let me = self.user.login.to_ascii_lowercase();
        let own_box = self.area == me;
        let mut out = String::new();
        for n in numbers(rest) {
            let Some(e) = list.iter().find(|e| e.uid == n) else {
                let _ = writeln!(out, "No message {n}.");
                continue;
            };
            let mine =
                own_box || crate::access::may_kill(&self.user, &self.area, e.from_addr.as_deref());
            if !(mine || self.user.is_sysop()) {
                let _ = writeln!(out, "Message {n} isn't yours to kill.");
                continue;
            }
            let killed = self.store(move |s| s.transaction(|tx| tx.kill(area, n))).await?;
            let _ = writeln!(
                out,
                "{}",
                if killed { format!("Message {n} killed.") } else { format!("No message {n}.") }
            );
        }
        t.write_text(&out).await
    }

    async fn kill_mine<T: Terminal>(&mut self, t: &mut T) -> io::Result<()> {
        let login = self.user.login.clone();
        self.select_area(&login).await?;
        let Some(area) = self.area().await? else {
            return t.write_text("No personal mail.\n").await;
        };
        let read: Vec<i64> =
            self.current_list().await?.iter().filter(|e| e.read).map(|e| e.uid).collect();
        let n = read.len();
        self.store(move |s| {
            s.transaction(|tx| {
                for uid in &read {
                    tx.kill(area, *uid)?;
                }
                Ok(())
            })
        })
        .await?;
        t.write_text(&format!("{n} read message{} killed.\n", if n == 1 { "" } else { "s" })).await
    }

    // ---- registration ----

    async fn register<T: Terminal>(
        &mut self,
        t: &mut T,
        name: Option<&str>,
        home: Option<&str>,
        email: Option<&str>,
    ) -> io::Result<()> {
        let clean = |v: Option<&str>| v.map(str::trim).filter(|v| !v.is_empty()).map(String::from);
        let (name, home, email) =
            (clean(name), clean(home).map(|h| h.to_ascii_uppercase()), clean(email));
        if name.is_none() && home.is_none() && email.is_none() {
            return t
                .write_text(&format!(
                    "Name: {}\nHome BBS: {}\nEmail: {}\n",
                    self.user.name.as_deref().unwrap_or("-"),
                    self.user.home_bbs.as_deref().unwrap_or("-"),
                    self.user.email.as_deref().unwrap_or("-")
                ))
                .await;
        }
        let id = self.user.id;
        let (n, h, e) = (name.clone(), home.clone(), email.clone());
        self.store(move |s| {
            s.transaction(|tx| {
                tx.update_profile(id, n.as_deref(), h.as_deref(), e.as_deref(), None)
            })
        })
        .await?;
        if let Some(n) = name {
            self.user.name = Some(n);
        }
        if let Some(h) = home {
            self.user.home_bbs = Some(h);
        }
        if let Some(e) = email {
            self.user.email = Some(e);
        }
        t.write_text("Saved.\n").await
    }

    async fn passwd<T: Terminal>(&mut self, t: &mut T, rest: &str) -> io::Result<()> {
        let target = rest.trim();
        let login = if target.is_empty() {
            self.user.login.clone()
        } else if self.user.is_sysop() {
            target.to_uppercase()
        } else {
            return t.write_text("Only the sysop can set another user's password.\n").await;
        };
        t.write_text("New password: ").await?;
        t.set_echo(false).await?;
        let pw = read(t, self.cx).await?;
        t.set_echo(true).await?;
        t.write_text("\n").await?;
        let Ok(pw) = pw else { return Ok(()) };
        if pw.chars().count() < 6 {
            return t.write_text("Too short: use at least 6 characters.\n").await;
        }
        let hash = tokio::task::spawn_blocking(move || ferrite_store::auth::hash_password(&pw))
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        let l = login.clone();
        let done = self
            .store(move |s| {
                let Some(u) = s.user_by_login(&l)? else { return Ok(false) };
                s.transaction(|tx| tx.set_password_hash(u.id, &hash))?;
                Ok(true)
            })
            .await?;
        t.write_text(if done { "Password changed.\n" } else { "No such user.\n" }).await
    }

    // ---- NET/ROM ----

    async fn nodes<T: Terminal>(&self, t: &mut T, rest: &str) -> io::Result<()> {
        let mut table = lock(&self.cx.nodes).clone();
        if table.is_empty() {
            return t.write_text("No NET/ROM nodes known.\n").await;
        }
        let want = rest.split_whitespace().next().unwrap_or_default().to_ascii_uppercase();

        // An exact alias or call: every route to that node.
        if let Some(n) =
            table.iter().find(|n| !want.is_empty() && (n.alias == want || n.call == want))
        {
            let name = if n.alias.is_empty() {
                n.call.clone()
            } else {
                format!("{} ({})", n.alias, n.call)
            };
            let mut out = format!(
                "{name}: {} route{}\n",
                n.routes.len(),
                if n.routes.len() == 1 { "" } else { "s" }
            );
            for (i, (neighbor, quality, obs)) in n.routes.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "  {}. via {neighbor:<10} quality {quality:>3}   lapses after {obs} more broadcast{} unheard",
                    i + 1,
                    if *obs == 1 { "" } else { "s" }
                );
            }
            return t.write_text(&out).await;
        }

        // Otherwise a list, narrowed to names containing the text if any.
        table.retain(|n| want.is_empty() || n.alias.contains(&want) || n.call.contains(&want));
        if table.is_empty() {
            return t.write_text(&format!("No nodes match {want}.\n")).await;
        }
        table.sort_by(|a, b| a.alias.cmp(&b.alias).then_with(|| a.call.cmp(&b.call)));
        let mut out = String::from("Alias   Call        Quality  Via\n");
        for n in &table {
            let (via, q) = n.routes.first().map_or(("-", 0), |(v, q, _)| (v.as_str(), *q));
            let _ = writeln!(out, "{:<7} {:<11} {q:>7}  {via}", n.alias, n.call);
        }
        let _ = writeln!(
            out,
            "{} node{}. NODES <alias> shows its routes; NODES <text> narrows the list.",
            table.len(),
            if table.len() == 1 { "" } else { "s" }
        );
        t.write_text(&out).await
    }

    // ---- sysop ----

    async fn move_copy<T: Terminal>(
        &mut self,
        t: &mut T,
        rest: &str,
        copy: bool,
    ) -> io::Result<()> {
        let mut parts = rest.split_whitespace().collect::<Vec<_>>();
        let Some(target) = parts.pop().map(str::to_ascii_lowercase) else {
            return t.write_text("Usage: MM n... area (MC to copy)\n").await;
        };
        let Some(from) = self.area().await? else {
            return t.write_text("No messages here.\n").await;
        };
        let nums = numbers(&parts.join(" "));
        let tgt = target.clone();
        let results = self
            .store(move |s| {
                s.transaction(|tx| {
                    let kind = if tgt == "hold" { AreaKind::Hold } else { AreaKind::Public };
                    let to = tx.ensure_area(&tgt, None, kind, kind == AreaKind::Public)?;
                    nums.iter()
                        .map(|n| Ok((*n, tx.copy_or_move(from, *n, to, copy)?)))
                        .collect::<ferrite_store::Result<Vec<_>>>()
                })
            })
            .await?;
        let mut out = String::new();
        for (n, r) in results {
            let verb = if copy { "copied to" } else { "moved to" };
            let _ = match r {
                ferrite_store::Refiled::Copied(new) => {
                    writeln!(out, "Message {n} {verb} {target} as #{new}.")
                }
                ferrite_store::Refiled::AlreadyThere(there) if copy => {
                    writeln!(out, "Message {n} is already in {target} as #{there}.")
                }
                ferrite_store::Refiled::AlreadyThere(there) => {
                    writeln!(out, "Message {n} {verb} {target}, where it was already #{there}.")
                }
                ferrite_store::Refiled::Conflict(there) => writeln!(
                    out,
                    "Message {n} not moved: {target} already has it as #{there}, and one copy \
                     is held while the other isn't. Release, hold, or kill one copy first."
                ),
                ferrite_store::Refiled::NoSource => writeln!(out, "Message {n}: not found."),
            };
        }
        t.write_text(&out).await
    }

    async fn hold<T: Terminal>(&mut self, t: &mut T, rest: &str) -> io::Result<()> {
        let Some(area) = self.area().await? else {
            return t.write_text("No messages here.\n").await;
        };
        let (nums, reason) = split_numbers(rest);
        let reason = if reason.is_empty() { format!("by {}", self.user.login) } else { reason };
        let hold = Hold::Other(format!("manual: {reason}"));
        let n = nums.len();
        let done = self
            .store(move |s| {
                s.transaction(|tx| {
                    let mut done = 0;
                    for uid in &nums {
                        if tx.set_hold(area, *uid, Some(&hold))? {
                            done += 1;
                        }
                    }
                    Ok(done)
                })
            })
            .await?;
        t.write_text(&format!("{done} of {n} held.\n")).await
    }

    async fn release<T: Terminal>(&mut self, t: &mut T, rest: &str) -> io::Result<()> {
        let Some(area) = self.area().await? else {
            return t.write_text("No messages here.\n").await;
        };
        let mut words = rest.split_whitespace();
        if words.clone().next().is_some_and(|w| w.eq_ignore_ascii_case("all")) {
            words.next();
            let reason = words.next().map(str::to_ascii_lowercase);
            let n = self
                .store(move |s| s.transaction(|tx| tx.release_all(area, reason.as_deref())))
                .await?;
            return t.write_text(&format!("{n} released.\n")).await;
        }
        let nums = numbers(rest);
        let n = nums.len();
        let done = self
            .store(move |s| {
                s.transaction(|tx| {
                    let mut done = 0;
                    for uid in &nums {
                        if tx.set_hold(area, *uid, None)? {
                            done += 1;
                        }
                    }
                    Ok(done)
                })
            })
            .await?;
        t.write_text(&format!("{done} of {n} released.\n")).await
    }

    /// `LF [partner]`: what's waiting to be forwarded, by partner. Numbers
    /// are the queue's own (one per message, across areas), for `RF`.
    async fn list_queue<T: Terminal>(&self, t: &mut T, rest: &str) -> io::Result<()> {
        let partner = rest.split_whitespace().next().map(str::to_uppercase);
        let wanted = partner.clone();
        let (counts, list) = self
            .read_store(move |s| {
                Ok((s.forward_counts()?, s.forward_listing(wanted.as_deref(), QUEUE_LISTED)?))
            })
            .await?;
        if list.is_empty() {
            let which = partner.map(|p| format!(" for {p}")).unwrap_or_default();
            return t.write_text(&format!("Nothing is waiting to be forwarded{which}.\n")).await;
        }
        let mut out =
            String::from("Queue# Partner   T  Size To           From       Received   Subject\n");
        for l in &list {
            out.push_str(&queue_line(l));
            out.push('\n');
            if l.state == "deferred" || l.attempts > 0 {
                let next = match l.next_attempt_at {
                    Some(n) if l.state == "deferred" => {
                        format!(", next after {}", fmt_date(Some(n)))
                    }
                    _ => String::new(),
                };
                let _ = writeln!(out, "       {}, {} tries{next}", l.state, l.attempts);
            }
        }
        let total: i64 = counts
            .iter()
            .filter(|(c, _)| partner.as_deref().is_none_or(|p| c.eq_ignore_ascii_case(p)))
            .map(|(_, n)| n)
            .sum();
        if total > list.len() as i64 {
            let _ = writeln!(out, "(the first {} of {total})", list.len());
        }
        out.push_str("RF n reads one. To forward now: ferrite-bbs forward kick.\n");
        t.write_text(&out).await
    }

    /// `RF n`: one message from the forward queue, by its queue number:
    /// where it's going, where it's filed, and the message. Reading it here
    /// marks nothing read.
    async fn read_queued<T: Terminal>(&self, t: &mut T, rest: &str) -> io::Result<()> {
        let Some(id) = rest.split_whitespace().next().and_then(|n| n.parse::<i64>().ok()) else {
            return t.write_text("Read which? (RF n, with n from LF)\n").await;
        };
        let (deliveries, raw) =
            self.read_store(move |s| Ok((s.message_queue(id)?, s.message_raw(id)?))).await?;
        let (Some(m), Some(raw)) = (deliveries.first(), raw) else {
            return t.write_text(&format!("No message {id} in the forward queue.\n")).await;
        };
        let mut head = format!("Queued message #{id}\n");
        for (label, v) in [
            ("From", m.from_addr.clone().unwrap_or_default()),
            ("To", m.to_addr.clone().unwrap_or_default()),
            ("Subject", m.subject.clone().unwrap_or_default()),
            ("BID", m.bid.clone().unwrap_or_default()),
            ("Received", fmt_date(m.received_at)),
        ] {
            let _ = writeln!(head, "{label}: {v}");
        }
        let filed = match &m.filed {
            Some((area, uid)) => format!("{area} #{uid}"),
            None => "nowhere here (passing through)".into(),
        };
        let _ = writeln!(head, "Filed: {filed}");
        for d in &deliveries {
            let to = if d.recipient.is_some() { format!(" to {}", d.to()) } else { String::new() };
            let _ = writeln!(head, "Forward: {}{to}, {}, {} tries", d.partner, d.state, d.attempts);
        }
        head.push('\n');
        t.write_text(&head).await?;
        t.write_raw(ferrite_core::message::body_of(&raw)).await?;
        t.write_text("\n").await
    }

    /// `SYSOP [code]`: over radio, a one-time code unlocks sysop commands
    /// for the rest of the session. Too many wrong codes end the session.
    async fn unlock<T: Terminal>(&mut self, t: &mut T, rest: &str) -> io::Result<Option<Flow>> {
        if !self.holds_sysop {
            t.write_text("SYSOP is for sysop accounts.\n").await?;
            return Ok(None);
        }
        if self.via != Via::Radio || self.unlocked {
            t.write_text("Sysop commands are already yours in this session.\n").await?;
            return Ok(None);
        }
        let code = if rest.is_empty() {
            t.write_text("One-time code: ").await?;
            match read(t, self.cx).await? {
                Ok(l) => l,
                Err(ended) => return Ok(Some(Flow::End(ended))),
            }
        } else {
            rest.to_string()
        };
        let now = jiff::Timestamp::now().as_second();
        let (login, peer) = (self.user.login.clone(), t.peer());
        match crate::totp::check(&self.cx.store, self.user.id, &code, now).await {
            Ok(crate::totp::Checked::Accepted) => {
                self.unlocked = true;
                tracing::info!(user = %login, %peer, "mailbox: sysop commands unlocked by one-time code");
                t.write_text("Sysop commands unlocked for this session.\n").await?;
                // Take the account with sysop now, so the next prompt shows it.
                return self.refresh_account(t).await;
            }
            Ok(crate::totp::Checked::Refused) => {
                self.wrong_codes += 1;
                tracing::warn!(user = %login, %peer, "mailbox: wrong one-time code for SYSOP");
                if self.wrong_codes >= WRONG_CODES_PER_SESSION {
                    t.write_text("Too many wrong codes. 73.\n").await?;
                    return Ok(Some(Flow::End(Ended::LoginFailed)));
                }
                t.write_text("That code isn't right.\n").await?;
            }
            Ok(crate::totp::Checked::Locked(until)) => {
                tracing::warn!(user = %login, %peer, until, "mailbox: one-time codes locked for SYSOP");
                t.write_text(&format!(
                    "Too many wrong codes: they're refused for this account until {}.\n",
                    fmt_date(Some(until))
                ))
                .await?;
                return Ok(Some(Flow::End(Ended::LoginFailed)));
            }
            Ok(crate::totp::Checked::NotSetUp) => {
                t.write_text(
                    "No one-time code is set up for this account. Set one up in the web's \
                     settings, or with TOTP at the prompt over SSH.\n",
                )
                .await?;
            }
            Err(_) => {
                t.write_text("Codes can't be checked just now; try again shortly.\n").await?;
            }
        }
        Ok(None)
    }

    /// `TOTP [NEW | code | OFF code]`, over SSH only: set up, confirm, or
    /// remove the one-time codes that unlock sysop commands over radio.
    async fn totp<T: Terminal>(&self, t: &mut T, rest: &str) -> io::Result<()> {
        use crate::totp;
        let id = self.user.id;
        let now = jiff::Timestamp::now().as_second();
        let mut words = rest.split_whitespace();
        let first = words.next().map(str::to_ascii_uppercase);
        match first.as_deref() {
            None => {
                let state = self.read_store(move |s| s.totp(id)).await?;
                let text = match state
                    .as_ref()
                    .and_then(|s| s.confirmed_at.filter(|_| s.secret.is_some()))
                {
                    Some(at) => format!(
                        "One-time codes are set up (since {}). TOTP NEW replaces them; \
                         TOTP OFF code removes them.\n",
                        fmt_date(Some(at))
                    ),
                    None => "One-time codes aren't set up. TOTP NEW sets them up.\n".to_string(),
                };
                t.write_text(&text).await
            }
            Some("NEW") => {
                let Ok(secret) = totp::begin(&self.cx.store, id).await else {
                    return t
                        .write_text("Codes can't be set up just now; try again shortly.\n")
                        .await;
                };
                let uri = totp::uri(&secret, &self.user.login, &self.cx.own());
                let mut out = String::from(
                    "Scan this with an authenticator app, or type in the key below it.\n\n",
                );
                out.push_str(&totp::qr_text(&uri).unwrap_or_default());
                let _ = write!(
                    out,
                    "\nKey: {}\n(time-based, 6 digits, every 30 seconds)\n\
                     Then type TOTP and the code the app shows, to finish.\n",
                    totp::grouped(&totp::base32(&secret))
                );
                tracing::info!(user = %self.user.login, "mailbox: one-time code setup started");
                // All at once: a more-prompt part way would split the code.
                t.suspend_paging(true);
                let written = t.write_text(&out).await;
                t.suspend_paging(false);
                written
            }
            Some("OFF") => {
                let code = words.collect::<Vec<_>>().join("");
                if code.is_empty() {
                    return t
                        .write_text(
                            "TOTP OFF and a current code. Lost the app? The station's \
                             operator can remove it: ferrite-bbs user totp remove.\n",
                        )
                        .await;
                }
                match totp::check(&self.cx.store, id, &code, now).await {
                    Ok(totp::Checked::Accepted) => {
                        self.store(move |s| s.transaction(|tx| tx.totp_remove(id))).await?;
                        tracing::info!(user = %self.user.login, "mailbox: one-time codes removed");
                        t.write_text("One-time codes removed: sysop commands over radio are off.\n")
                            .await
                    }
                    Ok(totp::Checked::NotSetUp) => {
                        t.write_text("One-time codes aren't set up.\n").await
                    }
                    Ok(totp::Checked::Locked(until)) => {
                        t.write_text(&format!(
                            "Too many wrong codes: refused until {}.\n",
                            fmt_date(Some(until))
                        ))
                        .await
                    }
                    Ok(totp::Checked::Refused) => t.write_text("That code isn't right.\n").await,
                    Err(_) => t.write_text("Codes can't be checked just now.\n").await,
                }
            }
            Some(_) => match totp::confirm(&self.cx.store, id, rest, now).await {
                Ok(totp::Confirmed::Done) => {
                    tracing::info!(user = %self.user.login, "mailbox: one-time codes set up");
                    t.write_text(
                        "One-time codes are set up. Over radio, SYSOP and a code unlock sysop \
                         commands.\n",
                    )
                    .await
                }
                Ok(totp::Confirmed::Wrong) => {
                    t.write_text(
                        "That code doesn't match. Check the phone's clock, or TOTP NEW to start \
                         again.\n",
                    )
                    .await
                }
                Ok(totp::Confirmed::NothingPending) => {
                    t.write_text("Nothing to confirm: TOTP NEW first.\n").await
                }
                Err(_) => t.write_text("Codes can't be set up just now.\n").await,
            },
        }
    }

    async fn users<T: Terminal>(&self, t: &mut T) -> io::Result<()> {
        let users = self.read_store(|s| s.users()).await?;
        let mut out = String::from("Login      Roles                 Name / home BBS\n");
        for u in users {
            let _ = writeln!(
                out,
                "{:<10} {:<21} {} {}",
                u.login,
                u.roles,
                u.name.as_deref().unwrap_or("-"),
                u.home_bbs.as_deref().unwrap_or("")
            );
        }
        t.write_text(&out).await
    }

    /// `SETROLE call roles`: everything after the call is the roles, parsed
    /// as everywhere else (F110). Nothing changes unless all of it is good.
    async fn set_role<T: Terminal>(&self, t: &mut T, rest: &str) -> io::Result<()> {
        let rest = rest.trim();
        let (login, roles) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        if login.is_empty() || roles.trim().is_empty() {
            return t
                .write_text(&format!(
                    "Usage: SETROLE call roles (any of {})\n",
                    crate::auth::ROLES.join(", ")
                ))
                .await;
        }
        let roles = match crate::auth::parse_roles(roles) {
            Ok(r) => r,
            Err(e) => return t.write_text(&format!("Not changed: {e}.\n")).await,
        };
        let login = login.to_uppercase();
        if login.eq_ignore_ascii_case(&self.user.login) && !roles.split(',').any(|r| r == "sysop") {
            return t.write_text("Not changed: that would take away your own sysop role.\n").await;
        }
        let (l, r) = (login.clone(), roles.clone());
        let done = self
            .store(move |s| {
                let Some(u) = s.user_by_login(&l)? else { return Ok(false) };
                s.transaction(|tx| tx.set_roles(u.id, &r))?;
                Ok(true)
            })
            .await?;
        if done {
            t.write_text(&format!("Roles of {login}: {roles}.\n")).await
        } else {
            t.write_text("No such user.\n").await
        }
    }

    // ---- gateways ----

    async fn gateway<T: Terminal>(&self, t: &mut T, g: &Gateway) -> io::Result<()> {
        if self.cx.isolated {
            // Still recognized, so the name doesn't fall through to another
            // command; just not connected (F118).
            return t
                .write_text(&format!(
                    "{}: gateways are off while this station is isolated.\n",
                    g.name
                ))
                .await;
        }
        match g.kind {
            GatewayKind::Finger => {
                let (user, host) = g.target.split_once('@').unwrap_or(("", g.target.as_str()));
                let addr = if host.contains(':') { host.to_string() } else { format!("{host}:79") };
                t.write_text(&format!("Trying {addr}...\n")).await?;
                match finger(&addr, user).await {
                    Ok(text) => t.write_raw(&text).await?,
                    Err(e) => t.write_text(&format!("{}: {e}\n", g.name)).await?,
                }
                t.write_text("\n").await
            }
            GatewayKind::Telnet => {
                let addr = if g.target.contains(':') {
                    g.target.clone()
                } else {
                    format!("{}:23", g.target)
                };
                t.write_text(&format!("Trying {addr}...\n")).await?;
                let connect = tokio::time::timeout(
                    Duration::from_secs(30),
                    tokio::net::TcpStream::connect(&addr),
                )
                .await;
                match connect {
                    Ok(Ok(stream)) => {
                        t.write_text("Connected. Disconnect from the far end to come back.\n")
                            .await?;
                        match t.bridge(stream).await {
                            Ok(()) => {
                                t.write_text(&format!("\nBack at {}.\n", self.cx.own())).await
                            }
                            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                                t.write_text("That gateway isn't available on this connection.\n")
                                    .await
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Ok(Err(e)) => t.write_text(&format!("{}: {e}\n", g.name)).await,
                    Err(_) => t.write_text(&format!("{}: timed out\n", g.name)).await,
                }
            }
        }
    }
}

enum Flow {
    Continue,
    End(Ended),
}

#[derive(Debug, Clone, Copy)]
enum ListWhat {
    All,
    Mine,
    Bulletins,
    Last,
    Held,
}

/// RFC 1288 query: send `user`, read the reply (at most 64 KiB, 30 s).
async fn finger(addr: &str, user: &str) -> io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let work = async {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        s.write_all(format!("{user}\r\n").as_bytes()).await?;
        let mut out = Vec::new();
        s.take(64 * 1024).read_to_end(&mut out).await?;
        Ok::<_, io::Error>(out)
    };
    tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out"))?
}

/// The arguments of `SP to [@ bbs] [< from] [$bid]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SendArgs {
    to: String,
    from: Option<String>,
    bid: Option<String>,
}

impl SendArgs {
    fn parse(rest: &str) -> Option<Self> {
        let mut words = rest.split_whitespace().peekable();
        let mut to = words.next()?.to_string();
        let (mut from, mut bid) = (None, None);
        while let Some(w) = words.next() {
            if w == "@" {
                to = format!("{to}@{}", words.next()?);
            } else if let Some(at) = w.strip_prefix('@') {
                to = format!("{to}@{at}");
            } else if w == "<" {
                from = Some(words.next()?.to_string());
            } else if let Some(f) = w.strip_prefix('<') {
                from = Some(f.to_string());
            } else if w == "$" {
                bid = Some(words.next()?.to_string());
            } else {
                // Anything else must be `$bid`.
                bid = Some(w.strip_prefix('$')?.to_string());
            }
        }
        if to.starts_with(['@', '<', '$']) {
            return None;
        }
        Some(Self { to: to.to_ascii_lowercase(), from, bid })
    }
}

/// `1 3-5 9` -> `[1, 3, 4, 5, 9]`. Ranges are capped at 1000 numbers.
fn numbers(s: &str) -> Vec<i64> {
    split_numbers(s).0
}

/// Leading numbers and ranges, and the text after them (e.g. a hold reason).
fn split_numbers(s: &str) -> (Vec<i64>, String) {
    let mut out = Vec::new();
    let mut words = s.split_whitespace().peekable();
    while let Some(w) = words.peek() {
        let parsed = match w.split_once('-') {
            Some((a, b)) => match (a.parse::<i64>(), b.parse::<i64>()) {
                (Ok(a), Ok(b)) if a <= b && b - a < 1000 => Some((a..=b).collect::<Vec<_>>()),
                _ => None,
            },
            None => w.parse::<i64>().ok().map(|n| vec![n]),
        };
        match parsed {
            Some(ns) => {
                out.extend(ns);
                words.next();
            }
            None => break,
        }
    }
    (out, words.collect::<Vec<_>>().join(" "))
}

fn user_part(addr: Option<&str>) -> String {
    addr.unwrap_or_default().split('@').next().unwrap_or_default().trim().to_ascii_lowercase()
}

fn fmt_date(t: Option<i64>) -> String {
    t.and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}

fn list_line(e: &ListEntry) -> String {
    let stat = format!(
        "{}{}{}",
        e.kind.unwrap_or('?'),
        if e.read { ' ' } else { 'N' },
        if e.held.is_some() { 'H' } else { ' ' }
    );
    let date = e
        .date_sent
        .or(e.received_at)
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map(|t| t.strftime("%m%d/%H%M").to_string())
        .unwrap_or_else(|| "    /    ".into());
    let short = |s: Option<&str>, n: usize| {
        let s = s.unwrap_or_default();
        let s = s.split('@').next().unwrap_or(s);
        s.chars().take(n).collect::<String>()
    };
    let to = e.to_addr.as_deref().unwrap_or_default();
    let to: String = to.chars().take(12).collect();
    let subject: String = e.subject.as_deref().unwrap_or_default().chars().take(30).collect();
    format!(
        "{:>4}  {stat}  {:>5} {to:<12} {:<10} {date}  {subject}",
        e.uid,
        e.size,
        short(e.from_addr.as_deref(), 10)
    )
}

/// How many waiting deliveries `LF` lists.
const QUEUE_LISTED: i64 = 200;

fn queue_line(l: &ferrite_store::QueueListing) -> String {
    let date = l
        .received_at
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map(|t| t.strftime("%m%d/%H%M").to_string())
        .unwrap_or_else(|| "    /    ".into());
    let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    let from = l.from_addr.as_deref().unwrap_or_default();
    let from = from.split('@').next().unwrap_or(from);
    format!(
        "{:>6} {:<9} {}  {:>5} {:<12} {:<10} {date}  {}",
        l.message_id,
        cut(&l.partner, 9),
        l.kind.unwrap_or('?'),
        l.size,
        cut(l.to(), 12),
        cut(from, 10),
        cut(l.subject.as_deref().unwrap_or_default(), 30)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_args() {
        let a = SendArgs::parse("Q3DEF @ Q2XYZ $1234_Q1ABC").unwrap();
        assert_eq!(
            a,
            SendArgs { to: "q3def@q2xyz".into(), from: None, bid: Some("1234_Q1ABC".into()) }
        );
        let a = SendArgs::parse("tech@ww < q5jkl").unwrap();
        assert_eq!((a.to.as_str(), a.from.as_deref()), ("tech@ww", Some("q5jkl")));
        assert_eq!(SendArgs::parse("").map(|a| a.to), None);
        assert_eq!(SendArgs::parse("q3def extra"), None);
    }

    #[test]
    fn number_ranges() {
        assert_eq!(numbers("1 3-5 9"), vec![1, 3, 4, 5, 9]);
        assert_eq!(split_numbers("4 7 spam from q5jkl"), (vec![4, 7], "spam from q5jkl".into()));
        assert!(numbers("1-100000").is_empty(), "absurd ranges are refused");
    }

    #[test]
    fn body_after_headers() {}
}
