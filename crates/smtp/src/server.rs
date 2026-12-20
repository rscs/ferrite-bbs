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
use ferrite_mailbox::{Post, PostError};
use ferrite_routing::{Input, Outcome, Router};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// What the server needs from the rest of the station.
#[derive(Debug)]
pub struct Server {
    pub mailbox: Arc<ferrite_mailbox::Context>,
    /// The name in the greeting and `Received:` lines.
    pub hostname: String,
    pub relay: Vec<Cidr>,
    pub max_size: usize,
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
        d == st.callsign.base().to_ascii_lowercase()
            || d == self.hostname.to_ascii_lowercase()
            || st
                .hosts
                .iter()
                .chain(self.mailbox.routes.local.hosts.iter())
                .any(|h| ferrite_routing::glob::matches(h, &d))
    }

    /// Decides what a RCPT address means, or why it's refused.
    async fn recipient(
        &self,
        addr: &str,
        peer: SocketAddr,
        sender: &str,
    ) -> Result<Recipient, String> {
        let (local, domain) = addr.rsplit_once('@').ok_or("553 5.1.3 address needs a domain")?;
        let dest = if self.is_local(domain) {
            // `tech%ww@us` -> `tech@ww`; `pat@us` -> `pat`.
            match local.rsplit_once('%') {
                Some((u, h)) => format!("{u}@{h}"),
                None => local.to_string(),
            }
        } else if ferrite_config::permits(&self.relay, peer.ip()) {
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
            self.mailbox.routes.clone(),
            self.mailbox.station.clone(),
            dest.clone(),
            sender.to_string(),
        );
        let outcome = self
            .mailbox
            .store
            .call(move |store| {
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

    /// Serves one SMTP connection.
    pub async fn session<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        peer: SocketAddr,
    ) -> std::io::Result<()> {
        let (r, mut w) = tokio::io::split(stream);
        let mut r = BufReader::new(r);
        reply(
            &mut w,
            format!("220 {} ESMTP ferrite-bbs {} ready", self.hostname, env!("CARGO_PKG_VERSION")),
        )
        .await?;

        let mut helo: Option<String> = None;
        let mut esmtp = false;
        let mut sender: Option<String> = None;
        let mut rcpts: Vec<Recipient> = Vec::new();
        let mut counter = 0u32;

        loop {
            let Some(line) = read_line(&mut r, COMMAND_TIMEOUT).await? else { return Ok(()) };
            let line = String::from_utf8_lossy(&line).to_string();
            let (verb, arg) = match line.split_once(' ') {
                Some((v, a)) => (v.to_ascii_uppercase(), a.trim().to_string()),
                None => (line.trim().to_ascii_uppercase(), String::new()),
            };
            match verb.as_str() {
                "EHLO" | "HELO" if arg.is_empty() => {
                    reply(&mut w, "501 5.5.4 a domain is required".into()).await?
                }
                "EHLO" => {
                    helo = Some(arg.clone());
                    esmtp = true;
                    (sender, rcpts) = (None, Vec::new());
                    let lines = [
                        format!("250-{} hello {arg} [{}]", self.hostname, peer.ip()),
                        "250-8BITMIME".into(),
                        format!("250-SIZE {}", self.max_size),
                        "250-PIPELINING".into(),
                        "250 HELP".into(),
                    ];
                    reply(&mut w, lines.join("\r\n")).await?;
                }
                "HELO" => {
                    helo = Some(arg.clone());
                    esmtp = false;
                    (sender, rcpts) = (None, Vec::new());
                    reply(&mut w, format!("250 {}", self.hostname)).await?;
                }
                "MAIL" => {
                    let Some(addr) = path(&arg, "FROM:") else {
                        reply(&mut w, "501 5.5.4 syntax: MAIL FROM:<address>".into()).await?;
                        continue;
                    };
                    if helo.is_none() {
                        reply(&mut w, "503 5.5.1 say HELO or EHLO first".into()).await?;
                        continue;
                    }
                    if let Some(size) = param(&arg, "SIZE")
                        && size.parse::<usize>().is_ok_and(|n| n > self.max_size)
                    {
                        reply(&mut w, "552 5.3.4 message too large".into()).await?;
                        continue;
                    }
                    sender = Some(addr);
                    rcpts.clear();
                    reply(&mut w, "250 2.1.0 OK".into()).await?;
                }
                "RCPT" => {
                    let Some(from) = sender.clone() else {
                        reply(&mut w, "503 5.5.1 MAIL first".into()).await?;
                        continue;
                    };
                    let Some(addr) = path(&arg, "TO:").filter(|a| !a.is_empty()) else {
                        reply(&mut w, "501 5.5.4 syntax: RCPT TO:<address>".into()).await?;
                        continue;
                    };
                    if rcpts.len() >= MAX_RECIPIENTS {
                        reply(&mut w, "452 4.5.3 too many recipients".into()).await?;
                        continue;
                    }
                    let from = if from.is_empty() {
                        format!("mailer-daemon@{}", self.hostname)
                    } else {
                        from
                    };
                    match self.recipient(&addr, peer, &from).await {
                        Ok(rc) => {
                            rcpts.push(rc);
                            reply(&mut w, "250 2.1.5 OK".into()).await?;
                        }
                        Err(why) => reply(&mut w, why).await?,
                    }
                }
                "DATA" => {
                    if rcpts.is_empty() {
                        reply(&mut w, "503 5.5.1 RCPT first".into()).await?;
                        continue;
                    }
                    reply(&mut w, "354 end data with <CR><LF>.<CR><LF>".into()).await?;
                    let body = match read_data(&mut r, self.max_size).await? {
                        Data::Done(b) => b,
                        Data::TooBig => {
                            reply(&mut w, "552 5.3.4 message too large".into()).await?;
                            (sender, rcpts) = (None, Vec::new());
                            continue;
                        }
                        Data::Closed => return Ok(()),
                    };
                    counter += 1;
                    let from = sender.take().unwrap_or_default();
                    let received = format!(
                        "Received: from {} ([{}]) by {} (ferrite-bbs) with {} id {}-{counter}; {}",
                        helo.as_deref().unwrap_or("unknown"),
                        peer.ip(),
                        self.hostname,
                        if esmtp { "ESMTP" } else { "SMTP" },
                        jiff::Timestamp::now().as_second(),
                        jiff::Timestamp::now().strftime("%a, %d %b %Y %H:%M:%S +0000"),
                    );
                    let result = self
                        .deliver(&from, std::mem::take(&mut rcpts), &body, &received, peer)
                        .await;
                    reply(&mut w, result).await?;
                }
                "RSET" => {
                    (sender, rcpts) = (None, Vec::new());
                    reply(&mut w, "250 2.0.0 OK".into()).await?;
                }
                "NOOP" => reply(&mut w, "250 2.0.0 OK".into()).await?,
                "VRFY" => {
                    reply(&mut w, "252 2.5.0 cannot verify, but will try delivery".into()).await?
                }
                "HELP" => {
                    reply(&mut w, "214 commands: HELO EHLO MAIL RCPT DATA RSET NOOP QUIT".into())
                        .await?
                }
                "QUIT" => {
                    reply(&mut w, format!("221 2.0.0 {} closing", self.hostname)).await?;
                    return Ok(());
                }
                // JNOS's LZW compression extension isn't offered; a client that
                // tries it gets the standard "not implemented" reply.
                "XLZW" => reply(&mut w, "502 5.5.1 command not implemented".into()).await?,
                _ => reply(&mut w, "500 5.5.2 command not recognized".into()).await?,
            }
        }
    }

    async fn deliver(
        &self,
        from: &str,
        rcpts: Vec<Recipient>,
        body: &[u8],
        received: &str,
        peer: SocketAddr,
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
        let mut ok = 0;
        let mut first_error = None;
        for rc in rcpts {
            let (routes, station) = (self.mailbox.routes.clone(), self.mailbox.station.clone());
            let (body, received, sender, subject, this_bid) =
                (body.to_vec(), received.to_string(), sender.clone(), subject.clone(), bid.take());
            let origin = format!("smtp:{}", peer.ip());
            let result = self
                .mailbox
                .store
                .call(move |s| {
                    ferrite_mailbox::post(
                        s,
                        &routes,
                        &station,
                        &Post {
                            kind: rc.kind,
                            to: &rc.dest,
                            from: &sender,
                            subject: &subject,
                            body: &[],
                            bid: this_bid.as_deref(),
                            origin: &origin,
                            received_from: None,
                            raw: Some(&body),
                            received: Some(&received),
                            force_hold: None,
                            date_sent: None,
                        },
                    )
                })
                .await;
            match result {
                Ok(Ok(p)) => {
                    tracing::info!(to = %rc_dest_for_log(&p), bid = %p.bid, "smtp message accepted");
                    ok += 1;
                }
                // Already seen: accept and drop, as a BBS does with a duplicate.
                Ok(Err(PostError::DuplicateBid(b))) => {
                    tracing::info!(bid = %b, "smtp message is a duplicate; dropped");
                    ok += 1;
                }
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "smtp delivery failed");
                    first_error.get_or_insert(e.to_string());
                }
                Err(_) => {
                    first_error.get_or_insert("store unavailable".into());
                }
            }
        }
        match (ok, first_error) {
            (0, Some(e)) => format!("451 4.3.0 not delivered: {e}"),
            _ => "250 2.0.0 OK queued".into(),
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
