//! MBL/RLI ASCII forwarding, both directions, over any mailbox [`Terminal`].
//!
//! The exchange, as this implementation runs it:
//!
//! ```text
//! sender:   SB TECH @ WW < Q2XYZ $1234_Q2XYZ
//! receiver: OK                        (or "NO ..." if it has it or won't take it)
//! sender:   <subject line>
//! sender:   <body lines, starting with the sender's R: line>
//! sender:   /EX
//! receiver: >                         (ready for the next proposal)
//! ...
//! sender:   F>                        (your turn: the receiver now sends)
//! ```
//!
//! A side whose turn it is, with nothing to send right after receiving nothing,
//! says `*** Done` and the session ends.
//!
//! Written from MBL/RLI and F6FBB conventions, and checked against stock JNOS
//! 2.0r-rc over telnet, both calling and answering (see `SOURCES.md`). JNOS
//! is terser at the end: it says `*** Done` straight after its own messages,
//! where we hand the turn back once more.

use std::io;
use std::time::Duration;

use ferrite_core::{Live, MessageType};
use ferrite_mailbox::{Post, PostError, Terminal};
use ferrite_routing::{Input, Outcome, Router, Routes, Station};
use ferrite_store::{Hold, QueuedMessage, StoreHandle};

use crate::rline;
use crate::sid::{self, Sid};

const READ_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// What forwarding needs from the station.
#[derive(Debug, Clone)]
pub struct Forwarder {
    pub store: StoreHandle,
    /// The routing rules; replaced on a config reload.
    pub routes: Live<Routes>,
    pub station: Station,
    /// This station's hierarchical address, for R: lines.
    pub hierarchy: String,
    /// Hold bulletins older than this on arrival (JNOS `holdold`). `None`
    /// disables the check, e.g. for a first bulk sync.
    pub hold_older_than: Live<Option<Duration>>,
    /// Partners in a session now, either way (see [`crate::Sessions`]).
    pub sessions: crate::Sessions,
}

/// What a session did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub sent: usize,
    /// Offered, and the partner said it already had it or didn't want it.
    pub declined_by_partner: usize,
    pub received: usize,
    pub declined_by_us: usize,
    /// Received but held (loop or age).
    pub held: usize,
}

/// A proposal: `S<type> <to> [@ <at>] [< <from>] [$<bid>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub kind: MessageType,
    pub to: String,
    pub from: Option<String>,
    pub bid: Option<String>,
}

impl Proposal {
    pub fn parse(line: &str) -> Option<Self> {
        let mut words = line.split_whitespace();
        let cmd = words.next()?.to_ascii_uppercase();
        let kind = MessageType::from_letter(cmd.strip_prefix('S')?.chars().next()?)?;
        if cmd.len() != 2 {
            return None;
        }
        let mut to = words.next()?.to_string();
        let (mut from, mut bid) = (None, None);
        while let Some(w) = words.next() {
            match w {
                "@" => to = format!("{to}@{}", words.next()?),
                "<" => from = Some(words.next()?.to_string()),
                "$" => bid = Some(words.next()?.to_string()),
                _ if w.starts_with('@') => to = format!("{to}@{}", &w[1..]),
                _ if w.starts_with('<') => from = Some(w[1..].to_string()),
                _ if w.starts_with('$') => bid = Some(w[1..].to_string()),
                _ => return None,
            }
        }
        Some(Self { kind, to: to.to_ascii_lowercase(), from, bid: bid.filter(|b| !b.is_empty()) })
    }

    pub fn line(&self) -> String {
        let mut s = format!("S{} ", self.kind.letter());
        match self.to.split_once('@') {
            Some((u, at)) => s.push_str(&format!("{} @ {}", u.to_uppercase(), at.to_uppercase())),
            None => s.push_str(&self.to.to_uppercase()),
        }
        if let Some(f) = &self.from {
            s.push_str(&format!(" < {}", f.to_uppercase()));
        }
        if let Some(b) = &self.bid {
            s.push_str(&format!(" ${b}"));
        }
        s
    }
}

enum Turn {
    Ours { received: usize },
    Done,
}

/// What became of a message received from a partner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Receipt {
    Stored,
    /// Already here (its BID was seen): fine, the partner can let go.
    Duplicate,
    /// Not stored. The partner must keep it: we say so instead of the success
    /// prompt, and end the session.
    Failed(String),
}

impl Forwarder {
    pub(crate) fn own(&self) -> String {
        self.station.callsign.base().to_string()
    }

    /// Whether `partner` is reached through our own JNOS (`relay = true`).
    pub(crate) fn is_relay(&self, partner: &str) -> bool {
        self.routes.get().partner.iter().any(|p| p.relay && p.call.eq_ignore_ascii_case(partner))
    }

    /// Our R: line for a message going to `partner`, or nothing for a relay,
    /// which stamps it as it forwards the message on.
    fn our_rline(&self, partner: &str, m: &QueuedMessage) -> Vec<u8> {
        if self.is_relay(partner) {
            return Vec::new();
        }
        let mut line =
            rline::make(&self.hierarchy, m.bid.as_deref(), jiff::Timestamp::now()).into_bytes();
        line.extend_from_slice(b"\r\n");
        line
    }

    /// We were called. The partner logged in and has sent its SID.
    pub async fn answer<T: Terminal>(
        &self,
        t: &mut T,
        partner: &str,
        their_sid: &Sid,
    ) -> io::Result<Summary> {
        let b1 = t.binary() && their_sid.b1();
        tracing::info!(%partner, sid = %their_sid, b1, "forwarding: answering");
        let mut summary = Summary::default();
        if b1 {
            // The mailbox's prompt already went out with our SID; the caller
            // proposes straight after its own SID.
            self.fbb_exchange(t, partner, false, &mut summary).await?;
        } else {
            t.write_text(">\n").await?;
            self.exchange(t, partner, false, &mut summary).await?;
        }
        Ok(summary)
    }

    /// We called and are logged in. Reads the partner's SID and prompt, sends
    /// ours, and sends first.
    pub async fn call<T: Terminal>(&self, t: &mut T, partner: &str) -> io::Result<Summary> {
        let mut their_sid = None;
        loop {
            let Some(line) = read(t).await? else { return Err(closed()) };
            let line = line.trim();
            if their_sid.is_none() {
                their_sid = Sid::parse(line);
                // The login was turned down (JNOS says `Login incorrect` and
                // asks again): no SID is coming, so don't wait for one.
                if their_sid.is_none() && login_refused(line) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("partner refused our login: {line:?}"),
                    ));
                }
            }
            if their_sid.is_some() && line.ends_with('>') {
                break;
            }
        }
        let their_sid = their_sid.ok_or_else(closed)?;
        let b1 = t.binary() && their_sid.b1();
        tracing::info!(%partner, sid = %their_sid, b1, "forwarding: calling");
        t.write_text(&format!("{}\n", sid::ours_for(t.binary()))).await?;
        let mut summary = Summary::default();
        if b1 {
            self.fbb_exchange(t, partner, true, &mut summary).await?;
        } else {
            // The answering side prompts again once it has our SID.
            wait_prompt(t).await?;
            self.exchange(t, partner, true, &mut summary).await?;
        }
        Ok(summary)
    }

    async fn exchange<T: Terminal>(
        &self,
        t: &mut T,
        partner: &str,
        mut our_turn: bool,
        summary: &mut Summary,
    ) -> io::Result<()> {
        // Whether the partner sent anything in its last turn. The caller starts
        // without having heard from the partner, so it never ends the session
        // before the partner has had a turn.
        let mut heard = true;
        loop {
            if our_turn {
                let sent = self.send_phase(t, partner, summary).await?;
                if sent == 0 && !heard {
                    t.write_text("*** Done\n").await?;
                    return Ok(());
                }
                t.write_text("F>\n").await?;
                our_turn = false;
            } else {
                match self.receive_phase(t, partner, summary).await? {
                    Turn::Ours { received } => {
                        heard = received > 0;
                        our_turn = true;
                    }
                    Turn::Done => return Ok(()),
                }
            }
        }
    }

    /// Offers every queued message. Returns how many were sent.
    async fn send_phase<T: Terminal>(
        &self,
        t: &mut T,
        partner: &str,
        summary: &mut Summary,
    ) -> io::Result<usize> {
        // The keys first, then each message as it's offered: a long queue
        // isn't read into memory at once (F97).
        let p = partner.to_string();
        let keys = self
            .store
            .read(move |s| s.queue_keys(&p, None, 500))
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        let mut sent = 0;
        for key in keys {
            let Some(m) = self
                .store
                .read(move |s| s.queued_one(&key))
                .await
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?
            else {
                continue;
            };
            let proposal = Proposal {
                kind: m.kind.and_then(MessageType::from_letter).unwrap_or(MessageType::Personal),
                to: m
                    .recipient
                    .clone()
                    .or_else(|| m.to_addr.clone())
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                from: m.from_addr.as_deref().map(|f| f.split('@').next().unwrap_or(f).to_string()),
                bid: m.bid.clone(),
            };
            t.write_text(&format!("{}\n", proposal.line())).await?;
            let reply = read_reply(t).await?.ok_or_else(closed)?;
            let reply_up = reply.trim().to_ascii_uppercase();
            let state = if reply_up.starts_with("OK") {
                self.send_message(t, &m, partner).await?;
                wait_prompt(t).await?;
                sent += 1;
                summary.sent += 1;
                "sent"
            } else if reply_up.starts_with("NO") || reply_up.starts_with("REJ") {
                // They have it or don't want it: either way, done with it.
                wait_prompt(t).await?;
                summary.declined_by_partner += 1;
                if reply_up.starts_with("REJ") { "rejected" } else { "sent" }
            } else {
                tracing::warn!(%partner, reply = %reply.trim(), "forwarding: unexpected reply; stopping");
                return Err(io::Error::other(format!("unexpected reply {:?}", reply.trim())));
            };
            let (id, p) = (m.message_id, partner.to_string());
            self.store
                .call(move |s| s.transaction(|tx| tx.set_offer_state(id, &p, state)))
                .await
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?;
        }
        Ok(sent)
    }

    /// The text sent in B1: our R: line, the trail and body, with a blank line
    /// after the R: lines (as JNOS sends it) and CR LF line endings.
    pub(crate) fn outgoing_text(&self, m: &QueuedMessage, partner: &str) -> Vec<u8> {
        let mut text = self.our_rline(partner, m);
        let body = body_of(&m.raw);
        if !text.is_empty() && !body.starts_with(b"R:") {
            text.extend_from_slice(b"\r\n");
        }
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        for line in body.split(|&b| b == b'\n') {
            text.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
            text.extend_from_slice(b"\r\n");
        }
        text
    }

    async fn send_message<T: Terminal>(
        &self,
        t: &mut T,
        m: &QueuedMessage,
        partner: &str,
    ) -> io::Result<()> {
        let subject =
            m.subject.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("(no subject)");
        t.write_text(&format!("{subject}\n")).await?;
        // The same text as B1 sends, blank line after the R: lines included
        // (JNOS sends one either way).
        let text = self.outgoing_text(m, partner);
        let text = text.strip_suffix(b"\r\n").unwrap_or(&text);
        for line in text.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let mut out = ascii_line(line);
            out.extend_from_slice(b"\r\n");
            t.write_raw(&out).await?;
        }
        t.write_text("/EX\n").await
    }

    /// Receives proposals until the partner hands the turn back (`F>`) or ends.
    async fn receive_phase<T: Terminal>(
        &self,
        t: &mut T,
        partner: &str,
        summary: &mut Summary,
    ) -> io::Result<Turn> {
        let mut received = 0;
        loop {
            let Some(line) = read(t).await? else { return Ok(Turn::Done) };
            let trimmed = line.trim();
            let upper = trimmed.to_ascii_uppercase();
            if trimmed.is_empty() {
                continue;
            }
            if upper == "F>" {
                return Ok(Turn::Ours { received });
            }
            // A bare prompt (">", or "Area: tech >") isn't a proposal.
            if trimmed.ends_with('>') {
                continue;
            }
            if upper.starts_with("***") || upper == "B" || upper == "BYE" || upper == "/EX" {
                return Ok(Turn::Done);
            }
            let Some(p) = Proposal::parse(trimmed) else {
                t.write_text("NO - not understood\n>\n").await?;
                continue;
            };
            if let Some(why) = self.decline(&p, partner).await? {
                summary.declined_by_us += 1;
                t.write_text(&format!("NO - {why}\n>\n")).await?;
                continue;
            }
            t.write_text("OK\n").await?;
            let subject = read(t).await?.ok_or_else(closed)?;
            let mut body = Vec::new();
            loop {
                let line = t.read_line_bytes().await?.ok_or_else(closed)?;
                if line.eq_ignore_ascii_case(b"/EX") || line.first() == Some(&0x1a) {
                    break;
                }
                // A Ctrl-Z at the end of the last line also ends the message.
                if let Some(text) = line.strip_suffix(&[0x1a]) {
                    body.extend_from_slice(text);
                    body.extend_from_slice(b"\r\n");
                    break;
                }
                body.extend_from_slice(&line);
                body.extend_from_slice(b"\r\n");
            }
            match self.store_received(&p, subject.trim(), &body, partner, summary).await? {
                Receipt::Stored => received += 1,
                Receipt::Duplicate => {}
                Receipt::Failed(e) => {
                    // No prompt: the partner must not take this as delivered.
                    let _ = t.write_text(&format!("*** not stored: {e}\n")).await;
                    return Err(io::Error::other(format!("received message not stored: {e}")));
                }
            }
            t.write_text(">\n").await?;
        }
    }

    /// Why a proposal is declined, if it is.
    pub(crate) async fn decline(&self, p: &Proposal, partner: &str) -> io::Result<Option<String>> {
        if p.kind == MessageType::Bulletin && p.bid.is_none() {
            return Ok(Some("bulletin without a BID".into()));
        }
        // Checked now, so a BID that can't be stored is refused up front
        // rather than accepted and lost.
        if let Some(b) = &p.bid
            && let Err(e) = b.parse::<ferrite_core::Bid>()
        {
            return Ok(Some(format!("bad BID: {e}")));
        }
        let (bid, routes, station, to, kind, from, partner) = (
            p.bid.clone(),
            self.routes.get(),
            self.station.clone(),
            p.to.clone(),
            p.kind,
            p.from.clone(),
            partner.to_string(),
        );
        self.store
            .read(move |s| -> ferrite_store::Result<Option<String>> {
                if let Some(b) = &bid
                    && s.bid_seen(&b.to_ascii_uppercase())?
                {
                    return Ok(Some("duplicate BID".into()));
                }
                let dir = ferrite_mailbox::deliver::directory(s)?;
                let router = Router::new((*routes).clone(), station, dir);
                let r = router.route(&Input {
                    to: &to,
                    from: from.as_deref(),
                    kind: Some(kind),
                    received_from: Some(&partner),
                });
                Ok(match r.outcome {
                    Outcome::Refused { .. } => Some("refused".into()),
                    Outcome::Failed { reason } => Some(format!("can't route: {reason}")),
                    Outcome::Delivered { .. } => None,
                })
            })
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)
    }

    /// Stores a received message. Returns true if it was stored.
    pub(crate) async fn store_received(
        &self,
        p: &Proposal,
        subject: &str,
        body: &[u8],
        partner: &str,
        summary: &mut Summary,
    ) -> io::Result<Receipt> {
        let trail = rline::parse(body);
        let now = jiff::Timestamp::now().as_second();
        let origin = rline::origin_time(&trail);
        // From a relay, the top R: line is our own JNOS's, under our call:
        // only a visit below it is a loop.
        let own = self.own();
        let earlier = match trail.split_first() {
            Some((top, rest))
                if self.is_relay(partner) && top.station.as_deref() == Some(own.as_str()) =>
            {
                rest
            }
            _ => &trail[..],
        };
        let force_hold = if rline::has_visited(earlier, &own) {
            Some(Hold::Loop)
        } else if let (Some(max), Some(t), MessageType::Bulletin) =
            (*self.hold_older_than.get(), origin, p.kind)
        {
            (now - t > max.as_secs() as i64).then_some(Hold::Age)
        } else {
            None
        };
        if force_hold.is_some() {
            summary.held += 1;
        }
        let from_user = p.from.clone().unwrap_or_else(|| partner.to_string()).to_ascii_lowercase();
        let from = match trail.last().and_then(|l| l.host.clone()) {
            Some(h) => format!("{from_user}@{}", h.to_ascii_lowercase()),
            None => from_user,
        };
        let (routes, station, p2, subject, body, partner, origin_s) = (
            self.routes.get(),
            self.station.clone(),
            p.clone(),
            subject.to_string(),
            body.to_vec(),
            partner.to_string(),
            format!("fwd:{partner}"),
        );
        let result = self
            .store
            .call(move |s| {
                ferrite_mailbox::post(
                    s,
                    &routes,
                    &station,
                    &Post {
                        kind: p2.kind,
                        to: &p2.to,
                        from: &from,
                        subject: &subject,
                        body: &body,
                        bid: p2.bid.as_deref(),
                        origin: &origin_s,
                        received_from: Some(&partner),
                        raw: None,
                        received: None,
                        force_hold,
                        date_sent: origin,
                    },
                )
            })
            .await
            .map_err(io::Error::other)?;
        match result {
            Ok(posted) => {
                summary.received += 1;
                tracing::info!(bid = %posted.bid, to = %p.to, "forwarding: received");
                Ok(Receipt::Stored)
            }
            Err(PostError::DuplicateBid(b)) => {
                tracing::info!(bid = %b, "forwarding: duplicate on arrival; dropped");
                Ok(Receipt::Duplicate)
            }
            Err(e) => {
                tracing::warn!(error = %e, to = %p.to, "forwarding: received message not stored");
                Ok(Receipt::Failed(e.to_string()))
            }
        }
    }
}

pub(crate) async fn read<T: Terminal>(t: &mut T) -> io::Result<Option<String>> {
    tokio::time::timeout(READ_TIMEOUT, t.read_line())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "forwarding partner went quiet"))?
}

/// The reply to a proposal, skipping blank lines and stray prompts.
async fn read_reply<T: Terminal>(t: &mut T) -> io::Result<Option<String>> {
    loop {
        match read(t).await? {
            Some(l) if l.trim().is_empty() || l.trim_end().ends_with('>') => continue,
            other => return Ok(other),
        }
    }
}

/// Reads until a prompt (a line ending in `>`).
async fn wait_prompt<T: Terminal>(t: &mut T) -> io::Result<()> {
    loop {
        let line = read(t).await?.ok_or_else(closed)?;
        if line.trim_end().ends_with('>') {
            return Ok(());
        }
    }
}

/// A body line made safe to send in an ASCII exchange, where a line `/EX`
/// or a Ctrl-Z ends the message. A line that is `/EX` (in any case, perhaps
/// with spaces after it) goes out with a leading space, so it stays text;
/// one that already starts with a space is text as it is (JNOS 2.0r-rc kept
/// `  /EX` as a body line). Ctrl-Z bytes are dropped. Everything else goes
/// as it is.
fn ascii_line(line: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = line.iter().copied().filter(|&b| b != 0x1a).collect();
    if out.trim_ascii_end().eq_ignore_ascii_case(b"/EX") {
        out.insert(0, b' ');
    }
    out
}

/// Whether a line before the partner's SID says our login was turned down.
fn login_refused(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    ["login incorrect", "bad login", "invalid password", "access denied", "permission denied"]
        .iter()
        .any(|w| l.contains(w))
}

pub(crate) fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "forwarding partner disconnected")
}

/// The body: everything after the header block.
fn body_of(raw: &[u8]) -> &[u8] {
    match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => &raw[i + 4..],
        None => match raw.windows(2).position(|w| w == b"\n\n") {
            Some(i) => &raw[i + 2..],
            None => raw,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_markers_in_a_body_stay_text() {
        assert_eq!(ascii_line(b"/EX"), b" /EX");
        assert_eq!(ascii_line(b"/ex"), b" /ex");
        assert_eq!(ascii_line(b"/Ex  "), b" /Ex  ");
        assert_eq!(ascii_line(b"  /Ex  "), b"  /Ex  ", "already text");
        assert_eq!(ascii_line(b"text\x1a"), b"text");
        assert_eq!(ascii_line(b"\x1amore"), b"more");
        assert_eq!(ascii_line(b"/EXIT plan"), b"/EXIT plan", "only a line that is /EX");
    }

    #[test]
    fn proposals_round_trip() {
        let p = Proposal::parse("SB TECH @ WW < Q2XYZ $1234_Q2XYZ").unwrap();
        assert_eq!(
            p,
            Proposal {
                kind: MessageType::Bulletin,
                to: "tech@ww".into(),
                from: Some("Q2XYZ".into()),
                bid: Some("1234_Q2XYZ".into())
            }
        );
        assert_eq!(p.line(), "SB TECH @ WW < Q2XYZ $1234_Q2XYZ");
        let p = Proposal::parse("SP q3def@q3def.#nyc.ny.usa.noam <q2xyz").unwrap();
        assert_eq!((p.to.as_str(), p.bid), ("q3def@q3def.#nyc.ny.usa.noam", None));
        assert_eq!(
            Proposal::parse("ST 10591 @ NTSNY < Q2XYZ $T1").unwrap().kind,
            MessageType::Traffic
        );
        assert_eq!(Proposal::parse("SX TECH"), None);
        assert_eq!(Proposal::parse("SBB TECH"), None);
        assert_eq!(Proposal::parse("hello there"), None);
    }
}
