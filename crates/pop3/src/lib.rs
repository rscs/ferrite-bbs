//! POP3 (RFC 1939, with CAPA and response codes from RFC 2449, STLS from RFC
//! 2595) for a user's personal mailbox.
//!
//! Accounts and passwords are the BBS's. The mailbox is the user's private area,
//! as the BBS lists it. Messages read here are marked read there too, and
//! messages deleted here are killed there.
//!
//! - Passwords travel only under TLS (STLS, or implicit TLS on 995), except
//!   from loopback or when `plaintext_auth` allows it (e.g. a 44Net-only
//!   listener).
//! - One POP3 session per mailbox: a second login gets `[IN-USE]`. The lease
//!   ends with the session however it ends (QUIT, disconnect, timeout).
//! - The session works on the mailbox as it was at login. Mail arriving, or
//!   changes made over IMAP or at the BBS meanwhile, show at the next login;
//!   deleting something already killed elsewhere does nothing.

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferrite_store::{ListEntry, StoreHandle};
use ferrite_tls::BoxIo;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Clone)]
pub struct Server {
    pub store: StoreHandle,
    pub hostname: String,
    /// For STLS. Without it, only loopback or `plaintext_auth` can log in.
    pub tls: Option<Arc<ferrite_tls::Tls>>,
    /// Allow passwords without TLS from anywhere (not just loopback).
    pub plaintext_auth: bool,
    /// Mailboxes (user ids) with a session in progress.
    pub leases: Arc<Mutex<HashSet<i64>>>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("hostname", &self.hostname)
            .field("tls", &self.tls.is_some())
            .field("plaintext_auth", &self.plaintext_auth)
            .finish_non_exhaustive()
    }
}

/// A mailbox's lease, held for the session; released when dropped.
struct Lease {
    leases: Arc<Mutex<HashSet<i64>>>,
    user_id: i64,
}

impl Lease {
    fn take(leases: &Arc<Mutex<HashSet<i64>>>, user_id: i64) -> Option<Self> {
        let mut held = leases.lock().unwrap_or_else(|e| e.into_inner());
        held.insert(user_id).then(|| Self { leases: leases.clone(), user_id })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.leases.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.user_id);
    }
}

struct Mailbox {
    /// The account, as of its last command (F125).
    user: ferrite_store::User,
    user_id: i64,
    area_id: Option<i64>,
    messages: Vec<ListEntry>,
    deleted: Vec<bool>,
    _lease: Lease,
}

/// Why a login didn't open the mailbox.
enum Refused {
    BadPassword,
    InUse,
}

type Io = BufReader<BoxIo>;

impl Server {
    /// Serves one connection on a plain stream (STLS may upgrade it).
    pub async fn session<S: ferrite_tls::Io + 'static>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
    ) -> io::Result<()> {
        self.serve(Box::new(stream), peer, false).await
    }

    /// Serves one connection that is already TLS (port 995).
    pub async fn session_tls(self: Arc<Self>, stream: BoxIo, peer: SocketAddr) -> io::Result<()> {
        self.serve(stream, peer, true).await
    }

    fn capa(&self, secure: bool) -> String {
        let mut c = String::from("+OK\r\nUSER\r\nUIDL\r\nTOP\r\nPIPELINING\r\nRESP-CODES\r\n");
        if self.tls.is_some() && !secure {
            c.push_str("STLS\r\n");
        }
        c.push('.');
        c
    }

    /// Whether a password may be sent on this connection.
    fn may_authenticate(&self, secure: bool) -> bool {
        ferrite_mailbox::auth::password_allowed(secure, self.tls.is_some(), self.plaintext_auth)
    }

    async fn serve(
        self: Arc<Self>,
        stream: BoxIo,
        _peer: SocketAddr,
        mut secure: bool,
    ) -> io::Result<()> {
        let mut io: Io = BufReader::new(stream);
        send(io.get_mut(), &format!("+OK {} POP3 server (ferrite-bbs) ready", self.hostname))
            .await?;
        let mut user: Option<String> = None;
        let mut mbox: Option<Mailbox> = None;

        loop {
            let mut line = String::new();
            let n = match tokio::time::timeout(TIMEOUT, (&mut io).take(1024).read_line(&mut line))
                .await
            {
                Ok(n) => n?,
                Err(_) => return Ok(()),
            };
            if n == 0 {
                return Ok(());
            }
            let line = line.trim_end_matches(['\r', '\n']);
            let (cmd, arg) = match line.split_once(' ') {
                Some((c, a)) => (c.to_ascii_uppercase(), a.trim().to_string()),
                None => (line.to_ascii_uppercase(), String::new()),
            };

            let Some(mb) = mbox.as_mut() else {
                // Authorization state.
                match cmd.as_str() {
                    "CAPA" => send(io.get_mut(), &self.capa(secure)).await?,
                    "STLS" => {
                        let Some(tls) = self.tls.clone().filter(|_| !secure) else {
                            send(io.get_mut(), "-ERR STLS not available").await?;
                            continue;
                        };
                        if !io.buffer().is_empty() {
                            // Pipelined after STLS: possibly injected (RFC 2595 4).
                            send(io.get_mut(), "-ERR data after STLS").await?;
                            return Ok(());
                        }
                        send(io.get_mut(), "+OK begin TLS").await?;
                        let placeholder: BoxIo = Box::new(tokio::io::duplex(1).0);
                        let plain =
                            std::mem::replace(&mut io, BufReader::new(placeholder)).into_inner();
                        io = BufReader::new(tls.accept(plain).await?);
                        secure = true;
                        user = None;
                    }
                    "USER" | "PASS" if !self.may_authenticate(secure) => {
                        send(io.get_mut(), "-ERR [AUTH] use STLS, or port 995, to log in").await?;
                    }
                    "USER" if !arg.is_empty() => {
                        user = Some(arg);
                        send(io.get_mut(), "+OK").await?;
                    }
                    "PASS" => match user.take() {
                        Some(u) => match self.login(&u, &arg).await? {
                            Ok(m) => {
                                let (count, size) = totals(&m);
                                mbox = Some(m);
                                send(
                                    io.get_mut(),
                                    &format!("+OK {count} messages ({size} octets)"),
                                )
                                .await?;
                            }
                            Err(Refused::InUse) => {
                                send(
                                    io.get_mut(),
                                    "-ERR [IN-USE] mailbox in use by another session",
                                )
                                .await?;
                            }
                            Err(Refused::BadPassword) => {
                                // Slow down guessing.
                                tokio::time::sleep(Duration::from_secs(1)).await;
                                send(io.get_mut(), "-ERR [AUTH] authentication failed").await?;
                            }
                        },
                        None => send(io.get_mut(), "-ERR USER first").await?,
                    },
                    "QUIT" => {
                        send(io.get_mut(), "+OK bye").await?;
                        return Ok(());
                    }
                    _ => send(io.get_mut(), "-ERR log in first").await?,
                }
                continue;
            };

            // Transaction state. The account as it is now, before each
            // command but QUIT (F125): a disabled one ends the session
            // without applying its deletions.
            if cmd != "QUIT" {
                match ferrite_mailbox::auth::current(&self.store, &mb.user).await {
                    Ok(Some(fresh)) => mb.user = fresh,
                    Ok(None) => {
                        tracing::info!(user = %mb.user.login, "pop3: account disabled or removed; session ended");
                        send(io.get_mut(), "-ERR [AUTH] this account is no longer active").await?;
                        return Ok(());
                    }
                    Err(_) => {
                        send(io.get_mut(), "-ERR [SYS/TEMP] the account can't be checked just now")
                            .await?;
                        continue;
                    }
                }
            }
            let num = |arg: &str, mb: &Mailbox| -> Option<usize> {
                let n: usize = arg.split_whitespace().next()?.parse().ok()?;
                (n >= 1 && n <= mb.messages.len() && !mb.deleted[n - 1]).then_some(n - 1)
            };
            match cmd.as_str() {
                "STAT" => {
                    let (count, size) = totals(mb);
                    send(io.get_mut(), &format!("+OK {count} {size}")).await?;
                }
                "LIST" | "UIDL" => {
                    let value = |i: usize| -> String {
                        if cmd == "LIST" {
                            mb.messages[i].size.to_string()
                        } else {
                            mb.messages[i].message_id.to_string()
                        }
                    };
                    if arg.is_empty() {
                        let mut out = String::from("+OK");
                        for i in (0..mb.messages.len()).filter(|i| !mb.deleted[*i]) {
                            out.push_str(&format!("\r\n{} {}", i + 1, value(i)));
                        }
                        out.push_str("\r\n.");
                        send(io.get_mut(), &out).await?;
                    } else {
                        match num(&arg, mb) {
                            Some(i) => {
                                send(io.get_mut(), &format!("+OK {} {}", i + 1, value(i))).await?
                            }
                            None => send(io.get_mut(), "-ERR no such message").await?,
                        }
                    }
                }
                "RETR" | "TOP" => {
                    let Some(i) = num(&arg, mb) else {
                        send(io.get_mut(), "-ERR no such message").await?;
                        continue;
                    };
                    let lines: Option<usize> = if cmd == "TOP" {
                        match arg.split_whitespace().nth(1).and_then(|n| n.parse().ok()) {
                            Some(n) => Some(n),
                            None => {
                                send(io.get_mut(), "-ERR TOP needs a line count").await?;
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    let (area, uid, user_id) =
                        (mb.area_id.unwrap_or(0), mb.messages[i].uid, mb.user_id);
                    let got = self
                        .store
                        .read(move |s| s.read_message(area, uid, user_id))
                        .await
                        .map_err(io::Error::other)?;
                    let Ok(Some((_, raw))) = got else {
                        send(io.get_mut(), "-ERR message is gone").await?;
                        continue;
                    };
                    let mut out = b"+OK\r\n".to_vec();
                    out.extend(stuff(&canonical(&raw.raw), lines));
                    out.extend_from_slice(b".\r\n");
                    io.get_mut().write_all(&out).await?;
                    io.get_mut().flush().await?;
                    if lines.is_none() {
                        let marked = self
                            .store
                            .call(move |s| s.transaction(|tx| tx.mark_read(user_id, area, uid)))
                            .await;
                        if !matches!(marked, Ok(Ok(_))) {
                            tracing::warn!(
                                user_id,
                                area,
                                uid,
                                "pop3: retrieved, but not marked read"
                            );
                        }
                    }
                }
                "DELE" => match num(&arg, mb) {
                    Some(i) => {
                        mb.deleted[i] = true;
                        send(io.get_mut(), "+OK deleted").await?;
                    }
                    None => send(io.get_mut(), "-ERR no such message").await?,
                },
                "RSET" => {
                    mb.deleted.iter_mut().for_each(|d| *d = false);
                    send(io.get_mut(), "+OK").await?;
                }
                "NOOP" => send(io.get_mut(), "+OK").await?,
                "CAPA" => send(io.get_mut(), &self.capa(true)).await?,
                "QUIT" => {
                    // The update state: deletions happen only now (RFC 1939).
                    let doomed: Vec<i64> = mb
                        .messages
                        .iter()
                        .zip(&mb.deleted)
                        .filter(|(_, d)| **d)
                        .map(|(m, _)| m.uid)
                        .collect();
                    let n = doomed.len();
                    if let Some(area) = mb.area_id
                        && n > 0
                    {
                        let result = self
                            .store
                            .call(move |s| {
                                s.transaction(|tx| {
                                    for uid in &doomed {
                                        tx.kill(area, *uid)?;
                                    }
                                    Ok(())
                                })
                            })
                            .await;
                        if !matches!(result, Ok(Ok(()))) {
                            send(io.get_mut(), "-ERR some messages weren't deleted").await?;
                            return Ok(());
                        }
                    }
                    send(io.get_mut(), &format!("+OK bye ({n} deleted)")).await?;
                    return Ok(());
                }
                _ => send(io.get_mut(), "-ERR unknown command").await?,
            }
        }
    }

    /// Checks the password, takes the mailbox's lease, and loads it.
    async fn login(&self, user: &str, password: &str) -> io::Result<Result<Mailbox, Refused>> {
        let login = user.split('@').next().unwrap_or(user).trim().to_uppercase();
        let l = login.clone();
        let found = self
            .store
            .read(move |s| s.user_by_login(&l))
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        let Some(u) = found.filter(|u| !u.has_role("disabled")) else {
            return Ok(Err(Refused::BadPassword));
        };
        let Some(hash) = u.password_hash.clone() else { return Ok(Err(Refused::BadPassword)) };
        let pw = password.to_string();
        let ok =
            tokio::task::spawn_blocking(move || ferrite_store::auth::verify_password(&hash, &pw))
                .await
                .unwrap_or(false);
        if !ok {
            return Ok(Err(Refused::BadPassword));
        }
        // Before the snapshot, so two sessions never work on the same one.
        let Some(lease) = Lease::take(&self.leases, u.id) else { return Ok(Err(Refused::InUse)) };
        let (area_name, user_id) = (login.to_ascii_lowercase(), u.id);
        let (area_id, messages) = self
            .store
            .call(move |s| -> ferrite_store::Result<(Option<i64>, Vec<ListEntry>)> {
                let id = s.area_id(&area_name)?;
                let mut list = match id {
                    Some(a) => s.list_area(a, user_id)?,
                    None => Vec::new(),
                };
                // Sizes as sent: the canonical form (RFC 1939 section 11).
                if let Some(a) = id {
                    for e in &mut list {
                        if let Some((_, raw)) = s.read_message(a, e.uid, user_id)? {
                            e.size = canonical(&raw.raw).len() as i64;
                        }
                    }
                }
                Ok((id, list))
            })
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        let deleted = vec![false; messages.len()];
        Ok(Ok(Mailbox { user: u.clone(), user_id, area_id, messages, deleted, _lease: lease }))
    }
}

fn totals(mb: &Mailbox) -> (usize, i64) {
    mb.messages
        .iter()
        .zip(&mb.deleted)
        .filter(|(_, d)| !**d)
        .fold((0, 0), |(c, s), (m, _)| (c + 1, s + m.size))
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, text: &str) -> io::Result<()> {
    w.write_all(text.as_bytes()).await?;
    w.write_all(b"\r\n").await?;
    w.flush().await
}

/// The message as POP3 sends it: lines end in CR LF (a bare LF gets its CR),
/// and the last line ends too. Sizes are counted on this, so LIST and STAT
/// agree with what RETR sends (before dot-stuffing).
fn canonical(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    for (i, &b) in raw.iter().enumerate() {
        if b == b'\n' && (i == 0 || raw[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Dot-stuffs a message for the wire. With `body_lines`, sends the headers and
/// only that many body lines (TOP). `raw` is already [`canonical`].
fn stuff(raw: &[u8], body_lines: Option<usize>) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    let mut in_body = false;
    let mut body_sent = 0;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        if in_body && let Some(max) = body_lines {
            if body_sent >= max {
                break;
            }
            body_sent += 1;
        }
        if line.starts_with(b".") {
            out.push(b'.');
        }
        out.extend_from_slice(line);
        if !in_body && (line == b"\r\n" || line == b"\n") {
            in_body = true;
        }
    }
    if !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stuffing_and_top() {
        let raw = b"Subject: x\r\n\r\nline one\r\n.dot line\r\nline three\r\n";
        assert_eq!(
            stuff(raw, None),
            b"Subject: x\r\n\r\nline one\r\n..dot line\r\nline three\r\n".to_vec()
        );
        assert_eq!(stuff(raw, Some(1)), b"Subject: x\r\n\r\nline one\r\n".to_vec());
        assert_eq!(stuff(raw, Some(0)), b"Subject: x\r\n\r\n".to_vec());
    }

    /// F12: what LIST and STAT count is what RETR sends, once un-stuffed,
    /// whatever the stored line endings.
    #[test]
    fn sizes_match_what_is_sent() {
        for raw in [
            &b"Subject: lf\n\nbare LF\n.dot\n"[..],
            b"Subject: none\r\n\r\nno final newline",
            b"Subject: crlf\r\n\r\n.leading dot\r\nend\r\n",
        ] {
            let c = canonical(raw);
            assert!(!c.windows(2).any(|w| w[1] == b'\n' && w[0] != b'\r'), "no bare LF");
            assert!(c.ends_with(b"\r\n"));
            let sent = stuff(&c, None);
            let unstuffed: Vec<u8> = sent
                .split_inclusive(|&b| b == b'\n')
                .flat_map(|l| l.strip_prefix(b".").unwrap_or(l).to_vec())
                .collect();
            assert_eq!(unstuffed, c, "{}", String::from_utf8_lossy(raw));
        }
        assert_eq!(canonical(b"a\r\n"), b"a\r\n", "already canonical: unchanged");
    }
}
