//! FBB B1 compressed forwarding, both directions, over a binary-clean
//! [`Terminal`] (NET/ROM circuits).
//!
//! Written from the F6FBB forwarding protocol documentation and checked
//! against a capture of two JNOS stations forwarding over NET/ROM. The
//! exchange:
//!
//! ```text
//! answerer: [SID] and a prompt ending in ">"
//! caller:   [SID]
//! caller:   FA B Q3DEF WW TECH 15003_Q4GHI 5494     (up to five proposals)
//! caller:   F>
//! answerer: FS +-=                                  (accept, reject, defer each)
//! caller:   the accepted messages, each a binary block (below)
//! answerer: its own proposals and F>, or FF if it has none
//! ...
//! either:   FQ, after the other side said FF and it has nothing either
//! ```
//!
//! A proposal is `FA <type> <from> <at> <to> <bid> <size>`. Each accepted
//! message is sent as:
//!
//! ```text
//! SOH <len> <title> NUL <offset> NUL      offset is "0"; resuming isn't offered
//! STX <len> <up to 250 bytes>             as many as needed; len 0 means 256
//! EOT <checksum>                          the data bytes and this sum to 0 mod 256
//! ```
//!
//! The data is a CRC-16 (XMODEM: polynomial 0x1021, initial 0) of the rest,
//! low byte first, then the LZHUF stream (its four-byte length first). The
//! message text inside is the R: lines, a blank line, and the body, with
//! CR LF line endings.

use std::collections::HashSet;
use std::io;

use ferrite_core::MessageType;
use ferrite_mailbox::Terminal;
use ferrite_store::QueuedMessage;

use crate::lzhuf;
use crate::proto::{Forwarder, Proposal, Receipt, Summary, closed, read};

/// Proposals per batch, as FBB allows.
const BATCH: usize = 5;
/// Data bytes per STX block, as JNOS sends them.
const BLOCK: usize = 250;
/// The largest message accepted, uncompressed.
const MAX_MESSAGE: usize = 4 << 20;
/// Titles are cut to this many bytes, as FBB does.
const MAX_TITLE: usize = 80;

const SOH: u8 = 0x01;
const STX: u8 = 0x02;
const EOT: u8 = 0x04;

/// An FBB proposal line: `FA <type> <from> <at> <to> <bid> <size>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FbbProposal {
    /// `A` for a compressed message; `B` (a binary file) is always refused.
    pub mode: char,
    pub kind: MessageType,
    pub from: String,
    pub at: String,
    pub to: String,
    pub bid: String,
    pub size: usize,
}

impl FbbProposal {
    pub fn parse(line: &str) -> Option<Self> {
        let w: Vec<&str> = line.split_whitespace().collect();
        let [cmd, kind, from, at, to, bid, size] = w[..] else { return None };
        let mode = cmd.strip_prefix(['F', 'f'])?.chars().next()?.to_ascii_uppercase();
        if cmd.len() != 2 || !matches!(mode, 'A' | 'B') {
            return None;
        }
        let mut k = kind.chars();
        let kind = MessageType::from_letter(k.next()?.to_ascii_uppercase())?;
        if k.next().is_some() {
            return None;
        }
        Some(Self {
            mode,
            kind,
            from: from.into(),
            at: at.into(),
            to: to.into(),
            bid: bid.into(),
            size: size.parse().ok()?,
        })
    }

    pub fn line(&self) -> String {
        format!(
            "F{} {} {} {} {} {} {}",
            self.mode,
            self.kind.letter(),
            self.from.to_uppercase(),
            self.at.to_uppercase(),
            self.to.to_uppercase(),
            self.bid,
            self.size
        )
    }

    /// The same proposal in the form routing and the checks use.
    pub fn as_proposal(&self) -> Proposal {
        Proposal {
            kind: self.kind,
            to: format!("{}@{}", self.to, self.at).to_ascii_lowercase(),
            from: Some(self.from.clone()),
            bid: Some(self.bid.clone()),
        }
    }
}

/// One answer in an `FS` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Accept,
    Reject,
    Defer,
}

impl Answer {
    fn letter(self) -> char {
        match self {
            Answer::Accept => '+',
            Answer::Reject => '-',
            Answer::Defer => '=',
        }
    }
}

/// Parses `FS +-=`. FBB's letter forms (`Y`, `N`, `L`, ...) are accepted too.
/// A request to resume from an offset (`!n` or `An`) is taken as a deferral:
/// this station doesn't resume.
pub fn parse_answers(line: &str) -> Option<Vec<Answer>> {
    let rest = line.trim().strip_prefix("FS")?.trim();
    let mut out = Vec::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(match c.to_ascii_uppercase() {
            '+' | 'Y' => Answer::Accept,
            '-' | 'N' | 'R' | 'E' => Answer::Reject,
            '=' | 'L' | 'H' => Answer::Defer,
            '!' | 'A' => {
                while chars.peek().is_some_and(char::is_ascii_digit) {
                    chars.next();
                }
                Answer::Defer
            }
            c if c.is_whitespace() => continue,
            _ => return None,
        });
    }
    Some(out)
}

/// CRC-16/XMODEM.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}

/// Encodes one message for sending: header, blocks, and checksum.
pub fn encode_message(title: &str, text: &[u8]) -> Vec<u8> {
    let lz = lzhuf::compress(text);
    let mut data = crc16(&lz).to_le_bytes().to_vec();
    data.extend_from_slice(&lz);
    let mut title = title.as_bytes();
    if title.len() > MAX_TITLE {
        let mut cut = MAX_TITLE;
        while !std::str::from_utf8(&title[..cut]).is_ok() {
            cut -= 1;
        }
        title = &title[..cut];
    }
    let mut out = vec![SOH, (title.len() + 3) as u8];
    out.extend_from_slice(title);
    out.extend_from_slice(b"\x000\x00");
    for chunk in data.chunks(BLOCK) {
        out.push(STX);
        out.push(chunk.len() as u8);
        out.extend_from_slice(chunk);
    }
    let sum = data.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    out.push(EOT);
    out.push(sum.wrapping_neg());
    out
}

/// A received message: its title and text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub title: String,
    pub text: Vec<u8>,
}

/// Why a received block was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockError {
    #[error("expected a message header (SOH), got 0x{0:02x}")]
    NoHeader(u8),
    #[error("malformed message header")]
    BadHeader,
    #[error("resuming at offset {0} isn't supported")]
    Resume(u64),
    #[error("expected a data block (STX) or the end (EOT), got 0x{0:02x}")]
    BadBlock(u8),
    #[error("block checksum mismatch")]
    Checksum,
    #[error("CRC mismatch")]
    Crc,
    #[error("too short")]
    Short,
    #[error("decompression failed: {0}")]
    Lzhuf(#[from] lzhuf::LzhufError),
}

/// Reads one message block from `t`.
pub async fn read_message<T: Terminal>(t: &mut T) -> io::Result<Result<Received, BlockError>> {
    let byte =
        async |t: &mut T| -> io::Result<u8> { Ok(t.read_bytes(1).await?.ok_or_else(closed)?[0]) };
    // Line ends left over from the text before.
    let mut b = byte(t).await?;
    while b == b'\r' || b == b'\n' {
        b = byte(t).await?;
    }
    if b != SOH {
        return Ok(Err(BlockError::NoHeader(b)));
    }
    let len = usize::from(byte(t).await?);
    let header = t.read_bytes(len).await?.ok_or_else(closed)?;
    let mut fields = header.split(|&b| b == 0);
    let (Some(title), Some(offset)) = (fields.next(), fields.next()) else {
        return Ok(Err(BlockError::BadHeader));
    };
    let offset: u64 = match std::str::from_utf8(offset).ok().and_then(|s| s.trim().parse().ok()) {
        Some(o) => o,
        None => return Ok(Err(BlockError::BadHeader)),
    };
    if offset != 0 {
        return Ok(Err(BlockError::Resume(offset)));
    }
    let title = String::from_utf8_lossy(title).into_owned();
    let mut data = Vec::new();
    loop {
        match byte(t).await? {
            STX => {
                let n = match byte(t).await? {
                    0 => 256,
                    n => usize::from(n),
                };
                if data.len() + n > MAX_MESSAGE {
                    return Ok(Err(BlockError::Lzhuf(lzhuf::LzhufError::BadLength(
                        (data.len() + n) as u32,
                    ))));
                }
                data.extend(t.read_bytes(n).await?.ok_or_else(closed)?);
            }
            EOT => {
                let check = byte(t).await?;
                let sum = data.iter().fold(check, |a, &b| a.wrapping_add(b));
                if sum != 0 {
                    return Ok(Err(BlockError::Checksum));
                }
                break;
            }
            other => return Ok(Err(BlockError::BadBlock(other))),
        }
    }
    Ok(decode_data(&data).map(|text| Received { title, text }))
}

/// The CRC check and decompression of a message's data.
pub fn decode_data(data: &[u8]) -> Result<Vec<u8>, BlockError> {
    if data.len() < 6 {
        return Err(BlockError::Short);
    }
    let (crc, lz) = data.split_at(2);
    if crc16(lz).to_le_bytes() != [crc[0], crc[1]] {
        return Err(BlockError::Crc);
    }
    Ok(lzhuf::decompress(lz, MAX_MESSAGE)?)
}

enum Heard {
    /// Proposals, already answered and received.
    Proposals,
    /// FF: the partner has nothing.
    Nothing,
    /// FQ: the session is over, normally.
    Quit,
    /// `***` from the partner, or the connection dropped.
    Aborted(String),
}

impl Forwarder {
    /// The B1 exchange, once SIDs are swapped. The caller proposes first.
    pub(crate) async fn fbb_exchange<T: Terminal>(
        &self,
        t: &mut T,
        partner: &str,
        caller: bool,
        summary: &mut Summary,
    ) -> io::Result<()> {
        // The last message id offered: the session pages through the queue.
        let mut after = 0;
        // Sent, but not yet confirmed: the partner's next normal turn says it
        // got them. An abort or a dropped connection leaves them queued, to be
        // offered again (its BID check stops a duplicate).
        let mut unconfirmed: Vec<i64> = Vec::new();
        let mut their_ff = false;
        let mut our_turn = caller;
        loop {
            if our_turn {
                match self.fbb_propose(t, partner, &mut after, summary).await? {
                    Some(sent) => unconfirmed = sent,
                    None if their_ff => {
                        t.write_text("FQ\n").await?;
                        return Ok(());
                    }
                    None => t.write_text("FF\n").await?,
                }
                our_turn = false;
            } else {
                let heard = self.fbb_hear(t, partner, summary).await?;
                if let Heard::Aborted(why) = heard {
                    return Err(io::Error::other(format!(
                        "partner aborted ({why}); {} message(s) stay queued",
                        unconfirmed.len()
                    )));
                }
                self.confirm(partner, std::mem::take(&mut unconfirmed), summary).await?;
                match heard {
                    Heard::Proposals => their_ff = false,
                    Heard::Nothing => their_ff = true,
                    Heard::Quit | Heard::Aborted(_) => return Ok(()),
                }
                our_turn = true;
            }
        }
    }

    /// Marks messages the partner has confirmed as sent.
    async fn confirm(&self, partner: &str, ids: Vec<i64>, summary: &mut Summary) -> io::Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let (p, n) = (partner.to_string(), ids.len());
        self.store
            .call(move |s| {
                s.transaction(|tx| {
                    for id in &ids {
                        tx.set_offer_state(*id, &p, "sent")?;
                    }
                    Ok(())
                })
            })
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        summary.sent += n;
        Ok(())
    }

    /// Offers the next batch (after message id `after`) and sends what's
    /// accepted. Returns the ids sent, to be confirmed by the partner's next
    /// turn; `None` if there was nothing to offer. Rejections and deferrals
    /// are recorded at once.
    async fn fbb_propose<T: Terminal>(
        &self,
        t: &mut T,
        partner: &str,
        after: &mut i64,
        summary: &mut Summary,
    ) -> io::Result<Option<Vec<i64>>> {
        let (p, from) = (partner.to_string(), *after);
        let batch = self
            .store
            .read(move |s| s.forward_queue_after(&p, from, BATCH as i64))
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        if batch.is_empty() {
            return Ok(None);
        }
        let mut lines = String::new();
        for m in &batch {
            *after = (*after).max(m.message_id);
            lines.push_str(&self.fbb_proposal(m, partner).line());
            lines.push('\n');
        }
        lines.push_str("F>\n");
        t.write_text(&lines).await?;
        let answers = loop {
            let line = read(t).await?.ok_or_else(closed)?;
            let line = line.trim();
            if line.is_empty() || line.ends_with('>') {
                continue;
            }
            if line.starts_with("***") {
                return Err(io::Error::other(format!("partner aborted: {line}")));
            }
            match parse_answers(line) {
                Some(a) if a.len() == batch.len() => break a,
                _ => return Err(io::Error::other(format!("unexpected answer {line:?}"))),
            }
        };
        let mut states = Vec::new();
        let mut sent = Vec::new();
        for (m, a) in batch.iter().zip(&answers) {
            match a {
                Answer::Accept => {
                    let text = self.outgoing_text(m, partner);
                    let subject = m
                        .subject
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("(no subject)");
                    t.write_bytes(&encode_message(subject, &text)).await?;
                    sent.push(m.message_id);
                }
                // They have it or won't take it: either way, done with it.
                Answer::Reject => {
                    summary.declined_by_partner += 1;
                    states.push((m.message_id, "sent"));
                }
                Answer::Defer => states.push((m.message_id, "deferred")),
            }
        }
        let p = partner.to_string();
        self.store
            .call(move |s| {
                s.transaction(|tx| {
                    for (id, state) in &states {
                        tx.set_offer_state(*id, &p, state)?;
                    }
                    Ok(())
                })
            })
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        Ok(Some(sent))
    }

    fn fbb_proposal(&self, m: &QueuedMessage, partner: &str) -> FbbProposal {
        let to = m.recipient.clone().or_else(|| m.to_addr.clone()).unwrap_or_default();
        let (to, at) = match to.split_once('@') {
            Some((u, a)) => (u.to_string(), a.to_string()),
            None => (to.clone(), partner.to_string()),
        };
        FbbProposal {
            mode: 'A',
            kind: m.kind.and_then(MessageType::from_letter).unwrap_or(MessageType::Personal),
            from: m
                .from_addr
                .as_deref()
                .map(|f| f.split('@').next().unwrap_or(f).to_string())
                .unwrap_or_else(|| self.own()),
            at,
            to,
            bid: m.bid.clone().unwrap_or_else(|| format!("{}_{}", m.message_id, self.own())),
            size: m.raw.len(),
        }
    }

    /// Reads the partner's turn: proposals (answered, then received), FF, or FQ.
    async fn fbb_hear<T: Terminal>(
        &self,
        t: &mut T,
        partner: &str,
        summary: &mut Summary,
    ) -> io::Result<Heard> {
        let mut props: Vec<FbbProposal> = Vec::new();
        loop {
            let Some(line) = read(t).await? else {
                return Ok(Heard::Aborted("disconnected".into()));
            };
            let line = line.trim();
            let upper = line.to_ascii_uppercase();
            if line.is_empty() {
                continue;
            }
            if upper.starts_with("F>") {
                break;
            }
            if upper == "FF" && props.is_empty() {
                return Ok(Heard::Nothing);
            }
            if upper == "FQ" {
                return Ok(Heard::Quit);
            }
            if upper.starts_with("***") {
                return Ok(Heard::Aborted(line.to_string()));
            }
            if upper.starts_with("FA ") || upper.starts_with("FB ") {
                match FbbProposal::parse(line) {
                    Some(p) => props.push(p),
                    None => return Err(io::Error::other(format!("bad proposal {line:?}"))),
                }
                continue;
            }
            // A stray prompt or SID.
            if line.ends_with('>') || line.starts_with('[') {
                continue;
            }
            return Err(io::Error::other(format!("unexpected line {line:?}")));
        }
        let mut answers = Vec::new();
        let mut batch_bids: HashSet<String> = HashSet::new();
        for p in &props {
            // Declining comes first: a message already here is refused every
            // time it's offered, repeats included. Only one that would be taken
            // is deferred when the batch offers it again: take the first, ask
            // for the other later. JNOS answers the same (`+=` for a new one
            // offered twice, `--` for one it has), as the live link showed.
            let a = if p.mode != 'A' {
                Answer::Reject
            } else if let Some(why) = self.decline(&p.as_proposal(), partner).await? {
                tracing::debug!(%partner, bid = %p.bid, %why, "forwarding: declining");
                summary.declined_by_us += 1;
                Answer::Reject
            } else if !batch_bids.insert(p.bid.to_ascii_uppercase()) {
                Answer::Defer
            } else {
                Answer::Accept
            };
            answers.push(a);
        }
        let fs: String = answers.iter().map(|a| a.letter()).collect();
        t.write_text(&format!("FS {fs}\n")).await?;
        for (p, a) in props.iter().zip(&answers) {
            if *a != Answer::Accept {
                continue;
            }
            let m = match read_message(t).await? {
                Ok(m) => m,
                Err(e) => {
                    let _ = t.write_text(&format!("*** {e}\n")).await;
                    return Err(io::Error::other(format!("message {}: {e}", p.bid)));
                }
            };
            match self
                .store_received(&p.as_proposal(), m.title.trim(), &m.text, partner, summary)
                .await?
            {
                Receipt::Stored | Receipt::Duplicate => {}
                Receipt::Failed(e) => {
                    // The partner must keep it: say so, and end here.
                    let _ = t.write_text(&format!("*** not stored: {e}\n")).await;
                    return Err(io::Error::other(format!("message {} not stored: {e}", p.bid)));
                }
            }
        }
        Ok(Heard::Proposals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposals_round_trip() {
        let line = "FA B Q3DEF WW TECH 15003_Q4GHI 5494";
        let p = FbbProposal::parse(line).unwrap();
        assert_eq!(
            (p.mode, p.kind, p.from.as_str(), p.at.as_str(), p.to.as_str(), p.size),
            ('A', MessageType::Bulletin, "Q3DEF", "WW", "TECH", 5494)
        );
        assert_eq!(p.line(), line);
        assert_eq!(p.as_proposal().to, "tech@ww");
        assert_eq!(FbbProposal::parse("FA P Q2XYZ Q1ABC WP JJT6_Q2XYZ 703").unwrap().to, "WP");
        assert!(FbbProposal::parse("FA B Q3DEF WW TECH 15003_Q4GHI").is_none());
        assert!(FbbProposal::parse("FC B Q3DEF WW TECH 1_Q4GHI 1").is_none());
        assert!(FbbProposal::parse("FA BB Q3DEF WW TECH 1_Q4GHI 1").is_none());
    }

    #[test]
    fn answers() {
        use Answer::*;
        assert_eq!(parse_answers("FS +-="), Some(vec![Accept, Reject, Defer]));
        assert_eq!(parse_answers("FS +"), Some(vec![Accept]));
        assert_eq!(parse_answers("FS YNL"), Some(vec![Accept, Reject, Defer]));
        assert_eq!(parse_answers("FS !120+"), Some(vec![Defer, Accept]));
        assert_eq!(parse_answers("FS +?"), None);
        assert_eq!(parse_answers("OK"), None);
    }

    #[test]
    fn crc_is_xmodem() {
        assert_eq!(crc16(b"123456789"), 0x31c3);
    }

    #[test]
    fn a_message_encodes_and_decodes() {
        let text =
            b"R:261221/1200z @:Q1ABC.#NYC.NY.USA.NOAM $:1_Q1ABC\r\n\r\nHello.\r\n".repeat(20);
        let block = encode_message("A test", &text);
        assert_eq!(block[0], SOH);
        assert_eq!(&block[2..2 + 9], b"A test\x000\x00");
        // Blocks of 250, the last one shorter, then EOT and the checksum.
        assert_eq!(block[11], STX);
        assert_eq!(usize::from(block[12]), BLOCK.min(block.len() - 15));
        assert_eq!(block[block.len() - 2], EOT);
        let mut data = Vec::new();
        let mut i = 11;
        while block[i] == STX {
            let n = usize::from(block[i + 1]);
            data.extend_from_slice(&block[i + 2..i + 2 + n]);
            i += 2 + n;
        }
        let sum = data.iter().fold(block[i + 1], |a, &b| a.wrapping_add(b));
        assert_eq!(sum, 0);
        assert_eq!(decode_data(&data).unwrap(), text);
        let mut bad = data.clone();
        bad[10] ^= 1;
        assert_eq!(decode_data(&bad), Err(BlockError::Crc));
    }

    #[test]
    fn long_titles_are_cut_on_a_character_boundary() {
        let title = "é".repeat(60);
        let block = encode_message(&title, b"x\r\n");
        let len = usize::from(block[1]) - 3;
        assert!(len <= MAX_TITLE);
        assert!(std::str::from_utf8(&block[2..2 + len]).is_ok());
    }
}
