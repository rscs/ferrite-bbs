//! The SMTP server (RFC 5321).
//!
//! Mail for this station is delivered locally: `user@host` to a user's mailbox,
//! and `tech%ww@host` (the old source-route form) to the packet address
//! `tech@ww`. Mail for other domains is relayed only for clients on the relay
//! list. Each recipient is routed when it's given, so a refused address gets a
//! 550 then, not a bounce later.
//!
//! Every message goes through `ferrite_mailbox::post`, the same path as the BBS,
//! and is stored exactly as received with a `Received:` line added.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferrite_config::Cidr;
use ferrite_core::{Address, Classifier, MessageType};
use ferrite_mailbox::Post;
use ferrite_routing::{Input, Outcome, Router};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// What the server needs from the rest of the station.
#[derive(Debug)]
pub struct Server {
    pub mailbox: Arc<ferrite_mailbox::Context>,
    /// The name in the greeting and `Received:` lines.
    pub hostname: String,
    pub relay: Vec<Cidr>,
    pub max_size: usize,
    /// TLS, for STARTTLS here and the implicit-TLS listeners. With it,
    /// authenticated users may send to any domain.
    pub tls: Option<std::sync::Arc<ferrite_tls::Tls>>,
    /// Take AUTH without TLS even when TLS is offered (see
    /// `ferrite_mailbox::auth::password_allowed`).
    pub plaintext_auth: bool,
}

const MAX_LINE: usize = 1000;
const MAX_RECIPIENTS: usize = 100;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// A recipient accepted by RCPT: the address to route, and its message type.
#[derive(Debug, Clone)]
struct Recipient {
    /// The packet or internet address to post to.
    dest: String,
    kind: MessageType,
}

impl Server {
    /// True if `domain` means this station.
    fn is_local(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        let st = &self.mailbox.station;
        let routes = self.mailbox.routes.get();
        d == st.callsign.base().to_ascii_lowercase()
            || d == self.hostname.to_ascii_lowercase()
            || st
                .hosts
                .iter()
                .chain(routes.local.hosts.iter())
                .any(|h| ferrite_routing::glob::matches(h, &d))
    }

    /// Decides what a RCPT address means, or why it's refused.
    async fn recipient(
        &self,
        addr: &str,
        peer: SocketAddr,
        sender: &str,
        authenticated: bool,
    ) -> Result<Recipient, String> {
        let (local, domain) = addr.rsplit_once('@').ok_or("553 5.1.3 address needs a domain")?;
        let dest = if self.is_local(domain) {
            // `tech%ww@us` -> `tech@ww`; `pat@us` -> `pat`.
            match local.rsplit_once('%') {
                Some((u, h)) => format!("{u}@{h}"),
                None => local.to_string(),
            }
        } else if authenticated || ferrite_config::permits(&self.relay, peer.ip()) {
            addr.to_string()
        } else {
            return Err("550 5.7.1 relaying denied".into());
        };
        let dest = dest.to_ascii_lowercase();
        let kind = match Classifier::default().classify(&dest, None).map(|c| c.address) {
            Ok(Address::Flood { .. }) => MessageType::Bulletin,
            Ok(Address::Nts { .. }) => MessageType::Traffic,
            Ok(_) => MessageType::Personal,
            Err(e) => return Err(format!("553 5.1.3 {e}")),
        };
        // Route it now, so a refusal is a 550 to the client rather than a bounce.
        let (routes, station, d, s) = (
            self.mailbox.routes.get(),
            self.mailbox.station.clone(),
            dest.clone(),
            sender.to_string(),
        );
        let outcome = self
            .mailbox
            .store
            .read(move |store| {
                let dir = ferrite_mailbox::deliver::directory(store)?;
                let router = Router::new((*routes).clone(), station, dir);
                Ok::<_, ferrite_store::StoreError>(
                    router
                        .route(&Input {
                            to: &d,
                            from: Some(&s),
                            kind: Some(kind),
                            received_from: None,
                        })
                        .outcome,
                )
            })
            .await
            .map_err(|_| "451 4.3.0 store unavailable".to_string())?
            .map_err(|_| "451 4.3.0 store error".to_string())?;
        match outcome {
            Outcome::Delivered { .. } => Ok(Recipient { dest, kind }),
            Outcome::Refused { .. } => Err("550 5.7.1 refused by this station's rules".into()),
            Outcome::Failed { reason } => Err(format!("550 5.1.1 can't route: {reason}")),
        }
    }

    /// Serves one SMTP connection on a plain stream (STARTTLS may upgrade it).
    pub async fn session<S: ferrite_tls::Io + 'static>(
        &self,
        stream: S,
        peer: SocketAddr,
    ) -> std::io::Result<()> {
        self.serve(Box::new(stream), peer, false).await
    }

    /// Serves one SMTP connection that is already TLS (implicit TLS, port 465).
    pub async fn session_tls(
        &self,
        stream: ferrite_tls::BoxIo,
        peer: SocketAddr,
    ) -> std::io::Result<()> {
        self.serve(stream, peer, true).await
    }

    async fn serve(
        &self,
        stream: ferrite_tls::BoxIo,
        peer: SocketAddr,
        mut secure: bool,
    ) -> std::io::Result<()> {
        let mut io = BufReader::new(stream);
        reply(
            io.get_mut(),
            format!("220 {} ESMTP ferrite-bbs {} ready", self.hostname, env!("CARGO_PKG_VERSION")),
        )
        .await?;

        let mut helo: Option<String> = None;
        let mut esmtp = false;
        let mut sender: Option<String> = None;
        let mut rcpts: Vec<Recipient> = Vec::new();
        // The authenticated account, rechecked at each MAIL (F125, F126).
        let mut authed: Option<ferrite_store::User> = None;
        let mut counter = 0u32;

        loop {
            let Some(line) = read_line(&mut io, COMMAND_TIMEOUT).await? else { return Ok(()) };
            let line = String::from_utf8_lossy(&line).to_string();
            let (verb, arg) = match line.split_once(' ') {
                Some((v, a)) => (v.to_ascii_uppercase(), a.trim().to_string()),
                None => (line.trim().to_ascii_uppercase(), String::new()),
            };
            let w = io.get_mut();
            match verb.as_str() {
                "EHLO" | "HELO" if arg.is_empty() => {
                    reply(w, "501 5.5.4 a domain is required".into()).await?
                }
                "EHLO" => {
                    helo = Some(arg.clone());
                    esmtp = true;
                    (sender, rcpts) = (None, Vec::new());
                    let mut lines = vec![
                        format!("250-{} hello {arg} [{}]", self.hostname, peer.ip()),
                        "250-8BITMIME".into(),
                        format!("250-SIZE {}", self.max_size),
                        "250-PIPELINING".into(),
                        "250-ENHANCEDSTATUSCODES".into(),
                    ];
                    if self.tls.is_some() && !secure {
                        lines.push("250-STARTTLS".into());
                    }
                    if authed.is_none() && self.password_allowed(secure) {
                        lines.push("250-AUTH PLAIN LOGIN".into());
                    }
                    lines.push("250 HELP".into());
                    reply(w, lines.join("\r\n")).await?;
                }
                "HELO" => {
                    helo = Some(arg.clone());
                    esmtp = false;
                    (sender, rcpts) = (None, Vec::new());
                    reply(w, format!("250 {}", self.hostname)).await?;
                }
                "STARTTLS" => {
                    let Some(tls) = self.tls.clone().filter(|_| !secure) else {
                        reply(w, "502 5.5.1 STARTTLS not available".into()).await?;
                        continue;
                    };
                    // Anything the client sent after STARTTLS, before the
                    // handshake, could be an injection: refuse it (RFC 3207).
                    if !io.buffer().is_empty() {
                        reply(io.get_mut(), "501 5.5.4 data after STARTTLS".into()).await?;
                        return Ok(());
                    }
                    reply(io.get_mut(), "220 2.0.0 ready to start TLS".into()).await?;
                    let plain = io.into_inner();
                    io = BufReader::new(tls.accept(plain).await?);
                    secure = true;
                    // Forget everything from before (RFC 3207 section 4.2).
                    (helo, esmtp, sender, rcpts, authed) = (None, false, None, Vec::new(), None);
                }
                "AUTH" => {
                    if !self.password_allowed(secure) {
                        reply(w, "538 5.7.11 encryption required for authentication".into())
                            .await?;
                        continue;
                    }
                    if authed.is_some() {
                        reply(w, "503 5.5.1 already authenticated".into()).await?;
                        continue;
                    }
                    match self.authenticate(&mut io, &arg).await? {
                        Some(user) => {
                            tracing::info!(%peer, user = %user.login, "smtp: authenticated");
                            authed = Some(user);
                            reply(io.get_mut(), "235 2.7.0 authenticated".into()).await?;
                        }
                        None => {
                            reply(io.get_mut(), "535 5.7.8 authentication failed".into()).await?
                        }
                    }
                }
                "MAIL" => {
                    let Some(addr) = path(&arg, "FROM:") else {
                        reply(w, "501 5.5.4 syntax: MAIL FROM:<address>".into()).await?;
                        continue;
                    };
                    if helo.is_none() {
                        reply(w, "503 5.5.1 say HELO or EHLO first".into()).await?;
                        continue;
                    }
                    if let Some(size) = param(&arg, "SIZE")
                        && size.parse::<usize>().is_ok_and(|n| n > self.max_size)
                    {
                        reply(w, "552 5.3.4 message too large".into()).await?;
                        continue;
                    }
                    // Submission by an account: as it is now, and allowed to
                    // send, as at the BBS prompt and in NNTP (F125, F126).
                    // Mail without AUTH is inbound mail, and isn't asked.
                    if let Some(old) = authed.clone() {
                        match ferrite_mailbox::auth::current(&self.mailbox.store, &old).await {
                            Ok(Some(fresh)) if !ferrite_mailbox::access::may_send(&fresh) => {
                                authed = Some(fresh);
                                reply(w, "550 5.7.1 this account can't send mail".into()).await?;
                                continue;
                            }
                            Ok(Some(fresh)) => authed = Some(fresh),
                            Ok(None) => {
                                tracing::info!(%peer, user = %old.login, "smtp: account disabled or removed; authentication dropped");
                                authed = None;
                                reply(w, "530 5.7.0 this account is no longer active".into())
                                    .await?;
                                continue;
                            }
                            Err(_) => {
                                reply(w, "454 4.7.0 the account can't be checked just now".into())
                                    .await?;
                                continue;
                            }
                        }
                    }
                    sender = Some(addr);
                    rcpts.clear();
                    reply(w, "250 2.1.0 OK".into()).await?;
                }
                "RCPT" => {
                    let Some(from) = sender.clone() else {
                        reply(w, "503 5.5.1 MAIL first".into()).await?;
                        continue;
                    };
                    let Some(addr) = path(&arg, "TO:").filter(|a| !a.is_empty()) else {
                        reply(w, "501 5.5.4 syntax: RCPT TO:<address>".into()).await?;
                        continue;
                    };
                    if rcpts.len() >= MAX_RECIPIENTS {
                        reply(w, "452 4.5.3 too many recipients".into()).await?;
                        continue;
                    }
                    let from = if from.is_empty() {
                        format!("mailer-daemon@{}", self.hostname)
                    } else {
                        from
                    };
                    match self.recipient(&addr, peer, &from, authed.is_some()).await {
                        Ok(rc) => {
                            rcpts.push(rc);
                            reply(io.get_mut(), "250 2.1.5 OK".into()).await?;
                        }
                        Err(why) => reply(io.get_mut(), why).await?,
                    }
                }
                "DATA" => {
                    if rcpts.is_empty() {
                        reply(w, "503 5.5.1 RCPT first".into()).await?;
                        continue;
                    }
                    reply(w, "354 end data with <CR><LF>.<CR><LF>".into()).await?;
                    let body = match read_data(&mut io, self.max_size).await? {
                        Data::Done(b) => b,
                        Data::TooBig => {
                            reply(io.get_mut(), "552 5.3.4 message too large".into()).await?;
                            (sender, rcpts) = (None, Vec::new());
                            continue;
                        }
                        Data::Closed => return Ok(()),
                    };
                    counter += 1;
                    let from = sender.take().unwrap_or_default();
                    // RFC 3848: ESMTP, then S for TLS, A for authenticated.
                    let with = match (esmtp, secure, authed.is_some()) {
                        (false, _, _) => "SMTP",
                        (true, false, _) => "ESMTP",
                        (true, true, false) => "ESMTPS",
                        (true, true, true) => "ESMTPSA",
                    };
                    let received = format!(
                        "Received: from {} ([{}]) by {} (ferrite-bbs) with {with} id {}-{counter}; {}",
                        helo.as_deref().unwrap_or("unknown"),
                        peer.ip(),
                        self.hostname,
                        jiff::Timestamp::now().as_second(),
                        jiff::Timestamp::now().strftime("%a, %d %b %Y %H:%M:%S +0000"),
                    );
                    let result = self
                        .deliver(
                            &from,
                            std::mem::take(&mut rcpts),
                            &body,
                            &received,
                            peer,
                            authed.as_ref().map(|u| u.login.as_str()),
                        )
                        .await;
                    reply(io.get_mut(), result).await?;
                }
                "RSET" => {
                    (sender, rcpts) = (None, Vec::new());
                    reply(w, "250 2.0.0 OK".into()).await?;
                }
                "NOOP" => reply(w, "250 2.0.0 OK".into()).await?,
                "VRFY" => reply(w, "252 2.5.0 cannot verify, but will try delivery".into()).await?,
                "HELP" => {
                    reply(
                        w,
                        "214 commands: HELO EHLO STARTTLS AUTH MAIL RCPT DATA RSET NOOP QUIT"
                            .into(),
                    )
                    .await?
                }
                "QUIT" => {
                    reply(w, format!("221 2.0.0 {} closing", self.hostname)).await?;
                    return Ok(());
                }
                // JNOS's LZW compression extension isn't offered; a client that
                // tries it gets the standard "not implemented" reply.
                "XLZW" => reply(w, "502 5.5.1 command not implemented".into()).await?,
                _ => reply(w, "500 5.5.2 command not recognized".into()).await?,
            }
        }
    }

    fn password_allowed(&self, secure: bool) -> bool {
        ferrite_mailbox::auth::password_allowed(secure, self.tls.is_some(), self.plaintext_auth)
    }

    /// Runs an AUTH exchange (PLAIN or LOGIN) and returns the login on success.
    async fn authenticate(
        &self,
        io: &mut BufReader<ferrite_tls::BoxIo>,
        arg: &str,
    ) -> std::io::Result<Option<ferrite_store::User>> {
        let mut words = arg.split_whitespace();
        let mech = words.next().unwrap_or_default().to_ascii_uppercase();
        let initial = words.next().map(String::from);
        let ask = async |io: &mut BufReader<ferrite_tls::BoxIo>,
                         prompt: &str|
               -> std::io::Result<Option<String>> {
            reply(io.get_mut(), format!("334 {prompt}")).await?;
            let Some(l) = read_line(io, COMMAND_TIMEOUT).await? else { return Ok(None) };
            let l = String::from_utf8_lossy(&l).trim().to_string();
            Ok((l != "*").then_some(l))
        };
        let (login, password) = match mech.as_str() {
            "PLAIN" => {
                let b64 = match initial {
                    Some(i) if i != "=" => i,
                    _ => match ask(io, "").await? {
                        Some(l) => l,
                        None => return Ok(None),
                    },
                };
                match ferrite_mailbox::auth::sasl_plain(&b64) {
                    Some(p) => p,
                    None => return Ok(None),
                }
            }
            "LOGIN" => {
                let user = match initial {
                    Some(i) => Some(i),
                    None => ask(io, &ferrite_core::base64::encode(b"Username:")).await?,
                };
                let Some(user) = user.and_then(|u| ferrite_core::base64::decode(&u)) else {
                    return Ok(None);
                };
                let Some(pw) = ask(io, &ferrite_core::base64::encode(b"Password:"))
                    .await?
                    .and_then(|p| ferrite_core::base64::decode(&p))
                else {
                    return Ok(None);
                };
                (
                    String::from_utf8_lossy(&user).to_string(),
                    String::from_utf8_lossy(&pw).to_string(),
                )
            }
            _ => return Ok(None),
        };
        Ok(ferrite_mailbox::auth::verify(&self.mailbox.store, &login, &password).await)
    }

    async fn deliver(
        &self,
        from: &str,
        rcpts: Vec<Recipient>,
        body: &[u8],
        received: &str,
        peer: SocketAddr,
        authed: Option<&str>,
    ) -> String {
        let sender = if from.is_empty() {
            format!("mailer-daemon@{}", self.hostname)
        } else {
            from.to_string()
        };
        let headers = parse_headers(body);
        let subject = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("subject"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        // A BBS Message-Id (`<BID@call.bbs>`) carries the BID across, for the
        // first recipient. Further copies get their own.
        let mut bid = headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("message-id")).and_then(
            |(_, v)| {
                v.trim()
                    .strip_prefix('<')?
                    .strip_suffix('>')?
                    .split_once('@')
                    .filter(|(_, h)| h.to_ascii_lowercase().ends_with(".bbs"))
                    .map(|(b, _)| b.to_string())
            },
        );
        // A logged-in sender is recorded by login, for their Sent folder.
        let origin = match authed {
            Some(login) => format!("smtp:{login}"),
            None => format!("smtp:{}", peer.ip()),
        };
        // Every recipient is stored, or none is: a 250 must cover them all,
        // and after a 451 the sender's retry mustn't duplicate any.
        let (routes, station) = (self.mailbox.routes.get(), self.mailbox.station.clone());
        let (body, received) = (body.to_vec(), received.to_string());
        let rcpts: Vec<(MessageType, String, Option<String>)> = rcpts
            .into_iter()
            .enumerate()
            .map(|(i, rc)| (rc.kind, rc.dest, if i == 0 { bid.take() } else { None }))
            .collect();
        let result = self
            .mailbox
            .store
            .call(move |s| {
                let posts: Vec<Post<'_>> = rcpts
                    .iter()
                    .map(|(kind, dest, bid)| Post {
                        kind: *kind,
                        to: dest,
                        from: &sender,
                        subject: &subject,
                        body: &[],
                        bid: bid.as_deref(),
                        origin: &origin,
                        received_from: None,
                        raw: Some(&body),
                        received: Some(&received),
                        force_hold: None,
                        date_sent: None,
                    })
                    .collect();
                ferrite_mailbox::post_all(s, &routes, &station, &posts)
            })
            .await;
        match result {
            Ok(Ok(filed)) => {
                for f in &filed {
                    match f {
                        ferrite_mailbox::Filed::Posted(p) => {
                            tracing::info!(to = %rc_dest_for_log(p), bid = %p.bid, "smtp message accepted")
                        }
                        ferrite_mailbox::Filed::Duplicate(b) => {
                            tracing::info!(bid = %b, "smtp message is a duplicate; dropped")
                        }
                    }
                }
                "250 2.0.0 OK queued".into()
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "smtp delivery failed; nothing stored");
                format!("451 4.3.0 not delivered: {e}")
            }
            Err(_) => "451 4.3.0 not delivered: store unavailable".into(),
        }
    }
}

fn rc_dest_for_log(p: &ferrite_mailbox::Posted) -> String {
    let mut v: Vec<String> = p.filings.iter().map(|f| f.area.clone()).collect();
    v.extend(p.forward.iter().map(|f| format!("->{f}")));
    v.join(",")
}

/// Sends one reply (which may span lines joined by CRLF).
async fn reply<W: AsyncWrite + Unpin>(w: &mut W, text: String) -> std::io::Result<()> {
    let mut bytes = text.into_bytes();
    bytes.extend_from_slice(b"\r\n");
    w.write_all(&bytes).await?;
    w.flush().await
}

/// `FROM:<a@b> SIZE=10` -> `a@b`. An empty path `<>` is the null sender.
fn path(arg: &str, prefix: &str) -> Option<String> {
    let rest = arg
        .get(..prefix.len())
        .filter(|p| p.eq_ignore_ascii_case(prefix))
        .map(|_| &arg[prefix.len()..])?;
    let rest = rest.trim_start();
    let inner = rest.strip_prefix('<')?.split_once('>')?.0;
    // Drop a source route (`@a,@b:user@c`).
    let inner = inner.rsplit_once(':').map_or(inner, |(_, a)| a);
    Some(inner.trim().to_string())
}

/// The value of an ESMTP parameter such as `SIZE=1234`.
fn param<'a>(arg: &'a str, name: &str) -> Option<&'a str> {
    arg.split_whitespace().skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.eq_ignore_ascii_case(name).then_some(v)
    })
}

/// One line without its line ending, or `None` at end of input or timeout.
async fn read_line<R: AsyncBufReadExt + Unpin>(
    r: &mut R,
    timeout: Duration,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let n = match tokio::time::timeout(
        timeout,
        (&mut *r).take(MAX_LINE as u64 * 4).read_until(b'\n', &mut buf),
    )
    .await
    {
        Ok(n) => n?,
        Err(_) => return Ok(None),
    };
    if n == 0 {
        return Ok(None);
    }
    while buf.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        buf.pop();
    }
    Ok(Some(buf))
}

enum Data {
    Done(Vec<u8>),
    TooBig,
    Closed,
}

/// Reads the DATA section up to the lone `.`, undoing dot-stuffing and
/// normalizing line endings to CRLF.
async fn read_data<R: AsyncBufReadExt + Unpin>(r: &mut R, max: usize) -> std::io::Result<Data> {
    let mut out = Vec::new();
    let mut too_big = false;
    loop {
        let Some(line) = read_line(r, COMMAND_TIMEOUT).await? else { return Ok(Data::Closed) };
        if line == b"." {
            return Ok(if too_big { Data::TooBig } else { Data::Done(out) });
        }
        let line = line.strip_prefix(b".").unwrap_or(&line);
        if out.len() + line.len() + 2 > max {
            too_big = true;
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
}

/// Header fields (unfolded) from the start of a message.
fn parse_headers(raw: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let text = String::from_utf8_lossy(line);
        if line[0] == b' ' || line[0] == b'\t' {
            if let Some((_, v)) = out.last_mut() {
                v.push(' ');
                v.push_str(text.trim());
            }
        } else if let Some((n, v)) = text.split_once(':') {
            out.push((n.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_params() {
        assert_eq!(
            path("FROM:<q3def@q1abc.example.org> SIZE=10", "FROM:").as_deref(),
            Some("q3def@q1abc.example.org")
        );
        assert_eq!(path("from: <>", "FROM:").as_deref(), Some(""));
        assert_eq!(
            path("TO:<@relay.example.org:pat@q1abc.example.org>", "TO:").as_deref(),
            Some("pat@q1abc.example.org")
        );
        assert_eq!(path("TO:pat@x", "TO:"), None);
        assert_eq!(param("FROM:<a@b> SIZE=1234 BODY=8BITMIME", "size"), Some("1234"));
    }

    #[test]
    fn headers() {
        let h = parse_headers(
            b"Subject: one\r\n two\r\nMessage-Id: <1_Q2XYZ@q2xyz.bbs>\r\n\r\nSubject: body\r\n",
        );
        assert_eq!(
            h,
            vec![
                ("Subject".into(), "one two".into()),
                ("Message-Id".into(), "<1_Q2XYZ@q2xyz.bbs>".into())
            ]
        );
    }
}
