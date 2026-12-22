//! Outgoing internet mail: drains the `SMTP` forward queue.
//!
//! Each message goes to the MX hosts of its recipient's domain (lowest
//! preference first, then the domain's own address), or to a configured
//! smarthost. A temporary failure retries with backoff; a permanent one, or
//! running out of time, marks the message rejected. DNS lookups use
//! `hickory-resolver` with the system's resolver settings, because the plain OS
//! resolver can't return MX records.

use std::time::Duration;

use ferrite_routing::SMTP_QUEUE;
use ferrite_store::{QueuedMessage, StoreHandle};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Clone)]
pub struct Client {
    pub store: StoreHandle,
    /// The name sent in EHLO.
    pub hostname: String,
    /// `host:port` to send everything through, instead of MX lookups.
    pub smarthost: Option<String>,
    /// Give up on a message after this long.
    pub give_up: Duration,
    /// Outcomes that couldn't be recorded in the store, per delivery: state,
    /// and for a deferral when to try again. Recording is retried each pass.
    /// The delivery itself stays `offered` in the store meanwhile, so it isn't
    /// sent again, not even after a restart.
    pub unrecorded: std::sync::Arc<std::sync::Mutex<Unrecorded>>,
    /// How BBS senders are shown to the internet: the station's DNS name and
    /// call. `None` (no `[station] hostname`) sends them as they are.
    pub internet_sender: Option<InternetSender>,
    /// `[smtp] source`: where outgoing connections come from.
    pub source: Option<std::net::IpAddr>,
}

/// The station's DNS name and call, for [`internet_sender`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternetSender {
    /// `[station] hostname`: replies come back here, to the SMTP listener.
    pub domain: String,
    /// The station's callsign, without SSID.
    pub station: String,
}

/// The sender address the internet should see for a message from `from`, or
/// `None` to send it as it is (it's an internet address already). A BBS
/// address can't be replied to from the internet: `user@Q1ABC.#NYC.NY.USA.NOAM`
/// isn't a DNS name. So a user of this station becomes `user@hostname`, and
/// a user elsewhere `user%their.bbs.address@hostname`, as JNOS does, which
/// the SMTP server routes on (`%` source route) when a reply comes back.
pub fn internet_sender(from: &str, s: &InternetSender) -> Option<String> {
    use ferrite_core::address::{Address, Classifier};
    let from = from.trim();
    if from.is_empty() {
        return None;
    }
    let classified = Classifier::default().classify(from, None).ok()?;
    let (user, bbs) = match classified.address {
        Address::Internet { .. } => return None,
        Address::Hierarchical { user, bbs, .. } => (user, bbs),
        Address::Bare { user, bbs } => (user, bbs),
        Address::Flood { category, .. } => (category, None),
        Address::Nts { zip, .. } => (zip, None),
    };
    let ours = bbs.as_deref().is_none_or(|b| b.eq_ignore_ascii_case(&s.station));
    let domain = s.domain.to_ascii_lowercase();
    if ours {
        Some(format!("{user}@{domain}"))
    } else {
        let (_, host) = from.rsplit_once('@')?;
        Some(format!("{user}%{}@{domain}", host.to_ascii_lowercase()))
    }
}

/// `raw` with `old` replaced by `new` in its `From:` header (only there, and
/// without regard to case), so a reply goes where the envelope says. The
/// stored message isn't changed: this is the copy sent.
pub fn rewrite_from_header(raw: &[u8], old: &str, new: &str) -> Vec<u8> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len());
    let (head, body) = raw.split_at(end);
    let old_l = old.to_ascii_lowercase().into_bytes();
    let mut out = Vec::with_capacity(raw.len() + new.len());
    let mut in_from = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let folded = line.first().is_some_and(|b| *b == b' ' || *b == b'\t');
        in_from = if folded {
            in_from
        } else {
            line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"from:")
        };
        if !in_from {
            out.extend_from_slice(line);
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let mut i = 0;
        while i < line.len() {
            if !old_l.is_empty() && lower[i..].starts_with(&old_l) {
                out.extend_from_slice(new.as_bytes());
                i += old_l.len();
            } else {
                out.push(line[i]);
                i += 1;
            }
        }
    }
    out.extend_from_slice(body);
    out
}

/// An outcome waiting to be recorded: state, next attempt, and what an
/// unconfirmed attempt noted (F120).
pub type Outcome = (&'static str, Option<i64>, Option<String>);

/// Outcomes waiting to be recorded, by delivery.
pub type Unrecorded = std::collections::BTreeMap<ferrite_store::QueueKey, Outcome>;

/// Where a queued message goes: its recipient (one of an alias's, or a
/// rewritten address), else its own To.
fn recipient(m: &QueuedMessage) -> Option<&str> {
    m.recipient.as_deref().or(m.to_addr.as_deref())
}

/// Seconds to wait after the given number of failed attempts.
pub fn backoff(attempts: i64) -> i64 {
    const STEPS: [i64; 6] = [60, 5 * 60, 30 * 60, 2 * 3600, 6 * 3600, 12 * 3600];
    STEPS[(attempts.max(0) as usize).min(STEPS.len() - 1)]
}

/// The outcome of one delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attempt {
    /// The peer accepted it: a 250 after the end of data.
    Sent,
    /// Try again later. Nothing reached the point where the peer could have
    /// accepted it, or the peer refused it for now.
    Temporary(String),
    /// Don't try again.
    Permanent(String),
    /// The whole message and its end-of-data line went out, but no final
    /// reply came back (closed, an error, or a timeout): the peer may have
    /// it. Retried like a temporary failure, but noted on the delivery, and
    /// no other host is tried in the same pass (F120).
    Unconfirmed(String),
}

impl Client {
    /// Runs one pass over the queue: every message whose retry time has come.
    /// Returns how many were attempted (0 if the queue couldn't be read; see
    /// [`poll`](Self::poll) to tell the two apart).
    pub async fn run_once(&self) -> usize {
        self.poll().await.unwrap_or(0)
    }

    /// One pass, saying whether it could read the queue at all: `Ok(0)` is an
    /// empty queue, `Err` a store that didn't answer (F105).
    pub async fn poll(&self) -> Result<usize, String> {
        let now = jiff::Timestamp::now().as_second();
        // First, try again to record outcomes that didn't stick, with the
        // retry time each had (F08b).
        let pending: Vec<(ferrite_store::QueueKey, Outcome)> =
            self.lock_unrecorded().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        for (key, (state, next, note)) in pending {
            let id = key.message_id;
            if self.record(&key, state, next, note.as_deref()).await {
                self.lock_unrecorded().remove(&key);
                tracing::info!(message = id, state, "smtp: outcome recorded at last");
            }
        }
        // What's due, as keys; each message is read only when it's tried
        // (F97).
        let keys = match self.store.read(move |s| s.queue_keys(SMTP_QUEUE, Some(now), 100)).await {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => return Err(format!("reading the queue: {e}")),
            Err(_) => return Err("the store isn't running".into()),
        };
        let mut attempted = 0;
        for key in keys {
            // Claimed in one step: still waiting and due, now in flight. A
            // delivery held, sent, or changed since the scan is skipped (F98).
            let m = match self.store.call(move |s| s.claim_delivery(&key, now)).await {
                Ok(Ok(Some(m))) => m,
                Ok(Ok(None)) => continue,
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "smtp: couldn't claim a delivery; not sent");
                    continue;
                }
                Err(_) => return Err("the store stopped during a pass".into()),
            };
            // One delivery per recipient: `""` is the message's own To. The
            // claim made it durably in flight (`offered`): if the outcome
            // can't be recorded, or the daemon stops mid-delivery, it isn't
            // sent again on its own (F08a). One claimed again was put back
            // by a sysop, so an old unrecorded outcome no longer applies.
            let key =
                ferrite_store::QueueKey::new(m.message_id, SMTP_QUEUE, m.recipient.as_deref());
            self.lock_unrecorded().remove(&key);
            attempted += 1;
            let result = self.attempt(&m).await;
            // When this attempt ended: its retry delay and the give-up check
            // count from here, not from the start of a slow batch (F130).
            let done = jiff::Timestamp::now().as_second();
            // The retry window starts when the delivery became eligible:
            // queued, released from a hold, or requeued by a sysop. Not the
            // message's age, and not its last change (F129).
            let window_start = m.eligible_at.or(m.received_at).unwrap_or(m.updated_at);
            let expired = done - window_start > self.give_up.as_secs() as i64;
            let state = match &result {
                Attempt::Sent => "sent",
                Attempt::Permanent(_) => "rejected",
                Attempt::Temporary(_) | Attempt::Unconfirmed(_) if expired => "rejected",
                Attempt::Temporary(_) | Attempt::Unconfirmed(_) => "deferred",
            };
            let mut note = None;
            match &result {
                Attempt::Sent => {
                    tracing::info!(message = m.message_id, to = ?recipient(&m), "smtp: sent")
                }
                Attempt::Temporary(e) => {
                    tracing::warn!(message = m.message_id, error = %e, state, "smtp: not sent")
                }
                Attempt::Permanent(e) => {
                    tracing::warn!(message = m.message_id, error = %e, "smtp: rejected")
                }
                Attempt::Unconfirmed(e) => {
                    tracing::warn!(
                        message = m.message_id,
                        to = ?recipient(&m),
                        error = %e,
                        state,
                        "smtp: no final reply after the whole message was sent; the peer may \
                         have it, so a retry may duplicate it"
                    );
                    note = Some(e.clone());
                }
            }
            let next = (state == "deferred").then(|| done + backoff(m.attempts));
            if !self.record(&key, state, next, note.as_deref()).await {
                if matches!(result, Attempt::Sent) {
                    tracing::error!(
                        message = m.message_id,
                        "smtp: delivered, but not recorded; it stays offered and won't be sent again"
                    );
                }
                self.lock_unrecorded().insert(key, (state, next, note));
            }
        }
        Ok(attempted)
    }

    fn lock_unrecorded(&self) -> std::sync::MutexGuard<'_, Unrecorded> {
        self.unrecorded.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Deliveries whose outcome is unknown, as (message id, address): left
    /// `offered` by a stop or a database failure mid-delivery. They aren't
    /// retried on their own, since the far end may have them; a sysop
    /// requeues each with `ferrite-bbs forward requeue ID --to ADDRESS` if it
    /// should go again (F102). `Err` if the store couldn't say (F105).
    pub async fn uncertain(&self) -> Result<Vec<(i64, String)>, String> {
        match self.store.read(|s| s.forward_uncertain(SMTP_QUEUE)).await {
            Ok(Ok(found)) => Ok(found),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("the store isn't running".into()),
        }
    }

    /// Every delivery whose outcome nobody confirmed: the [`uncertain`]
    /// ones, and those whose last attempt got no final reply after the end
    /// of data and are being retried (F120). `ferrite-bbs forward unresolved`
    /// and the web's forward queue list the same.
    ///
    /// [`uncertain`]: Self::uncertain
    pub async fn unresolved(&self) -> Result<Vec<ferrite_store::Unresolved>, String> {
        match self.store.read(|s| s.forward_unresolved(SMTP_QUEUE)).await {
            Ok(Ok(found)) => Ok(found),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("the store isn't running".into()),
        }
    }

    /// Records an attempt's outcome, only over the claim it came from. If the
    /// delivery was changed meanwhile (a sysop requeued it, say), that change
    /// stands and the outcome is dropped with a warning (F98).
    async fn record(
        &self,
        key: &ferrite_store::QueueKey,
        state: &'static str,
        next: Option<i64>,
        note: Option<&str>,
    ) -> bool {
        let (id, k, note) = (key.message_id, key.clone(), note.map(str::to_string));
        match self
            .store
            .call(move |s| {
                s.transaction(|tx| {
                    let changed = tx.finish_delivery(&k, state, next)?;
                    if let (true, Some(note)) = (changed, &note) {
                        tx.note_unconfirmed(&k, note)?;
                    }
                    Ok(changed)
                })
            })
            .await
        {
            Ok(Ok(true)) => true,
            Ok(Ok(false)) => {
                tracing::warn!(
                    message = id,
                    state,
                    "smtp: the delivery changed while in flight; its new state stands"
                );
                true
            }
            Ok(Err(e)) => {
                tracing::warn!(message = id, state, error = %e, "smtp: outcome not recorded");
                false
            }
            Err(_) => false,
        }
    }

    /// Runs passes every `every` until `stop` turns true.
    pub async fn run(self, every: Duration, mut stop: tokio::sync::watch::Receiver<bool>) {
        match self.uncertain().await {
            Ok(found) => {
                for (id, to) in found {
                    tracing::error!(
                        message = id,
                        %to,
                        "smtp: delivery outcome unknown (stopped mid-delivery?); not resent. \
                         To send it again: ferrite-bbs forward requeue {id} --to {to}"
                    );
                }
            }
            Err(e) => tracing::error!(
                error = %e,
                "smtp: couldn't check for deliveries whose outcome is unknown"
            ),
        }
        if let Ok(found) = self.unresolved().await {
            for u in found.iter().filter(|u| u.state != "offered") {
                tracing::warn!(
                    message = u.message_id,
                    msgid = %u.msgid,
                    to = %u.address,
                    state = %u.state,
                    what = u.unconfirmed.as_deref().unwrap_or(""),
                    "smtp: an earlier attempt got no final reply after the whole message was \
                     sent; the peer may have it. Listed by: ferrite-bbs forward unresolved"
                );
            }
        }
        let mut trouble = ferrite_core::trouble::Trouble::new(Duration::from_secs(600));
        loop {
            let now = std::time::Instant::now();
            match self.poll().await {
                Ok(_) => {
                    if let ferrite_core::trouble::Say::Recovered { after } = trouble.ok(now) {
                        tracing::info!(after = ?after, "smtp: the outbound queue can be read again");
                    }
                }
                Err(e) => {
                    if let ferrite_core::trouble::Say::Failing { since, repeats } =
                        trouble.failed(now)
                    {
                        tracing::warn!(
                            error = %e,
                            failing_for = ?since,
                            repeats,
                            "smtp: outbound mail isn't being sent: the queue can't be read"
                        );
                    }
                }
            }
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                _ = stop.wait_for(|s| *s) => return,
            }
        }
    }

    async fn attempt(&self, m: &QueuedMessage) -> Attempt {
        let Some(to) = recipient(m).map(str::trim).filter(|t| t.contains('@')) else {
            return Attempt::Permanent("no internet recipient".into());
        };
        let domain = to.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
        let hosts = match &self.smarthost {
            Some(h) => vec![h.clone()],
            None => match mx_hosts(domain).await {
                Ok(MailHosts::Hosts(h)) if !h.is_empty() => {
                    h.into_iter().map(|h| format!("{h}:25")).collect()
                }
                Ok(MailHosts::Hosts(_)) => {
                    return Attempt::Permanent(format!("{domain}: no mail servers"));
                }
                Ok(MailHosts::NullMx) => {
                    return Attempt::Permanent(format!("{domain} accepts no mail (null MX)"));
                }
                Ok(MailHosts::NoDomain) => {
                    return Attempt::Permanent(format!("{domain}: no such domain"));
                }
                Err(e) => return Attempt::Temporary(format!("{domain}: DNS: {e}")),
            },
        };
        let stored_from = m.from_addr.as_deref().unwrap_or("");
        let shown = self.internet_sender.as_ref().and_then(|s| internet_sender(stored_from, s));
        let (from, raw) = match &shown {
            Some(f) => {
                (f.as_str(), std::borrow::Cow::Owned(rewrite_from_header(&m.raw, stored_from, f)))
            }
            None => (stored_from, std::borrow::Cow::Borrowed(&m.raw[..])),
        };
        let mut last = Attempt::Temporary("no hosts tried".into());
        for host in hosts {
            last = send_to(&host, self.source, &self.hostname, from, to, &raw).await;
            if !matches!(last, Attempt::Temporary(_)) {
                break;
            }
        }
        last
    }
}

/// Where mail for a domain goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailHosts {
    /// MX hosts, lowest preference first; with no MX records, the domain
    /// itself (RFC 5321 section 5.1).
    Hosts(Vec<String>),
    /// The domain says it accepts no mail: an MX of `.` (RFC 7505).
    NullMx,
    /// The domain doesn't exist (NXDOMAIN).
    NoDomain,
}

/// Where mail for `domain` goes. An `Err` is temporary (a DNS failure or
/// timeout): try again later.
pub async fn mx_hosts(domain: &str) -> Result<MailHosts, String> {
    use hickory_resolver::TokioResolver;
    use hickory_resolver::proto::rr::RData;
    let resolver = TokioResolver::builder_tokio()
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;
    match resolver.mx_lookup(format!("{domain}.")).await {
        Ok(lookup) => Ok(choose(
            domain,
            lookup
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::MX(mx) => Some((mx.preference, mx.exchange.to_string())),
                    _ => None,
                })
                .collect(),
        )),
        Err(e) => classify(domain, &e),
    }
}

/// From MX records (preference, exchange as written, e.g. `mx.example.org.`
/// or `.`): where mail goes.
fn choose(domain: &str, mut mx: Vec<(u16, String)>) -> MailHosts {
    if mx.iter().any(|(_, h)| h.trim_end_matches('.').is_empty()) {
        return MailHosts::NullMx;
    }
    if mx.is_empty() {
        return MailHosts::Hosts(vec![domain.to_string()]);
    }
    mx.sort();
    MailHosts::Hosts(mx.into_iter().map(|(_, h)| h.trim_end_matches('.').to_string()).collect())
}

/// A failed MX lookup, by its type rather than its wording: no MX records on
/// a domain that exists means the domain itself takes mail; NXDOMAIN means
/// there's no such domain; anything else is temporary.
fn classify(domain: &str, e: &hickory_resolver::net::NetError) -> Result<MailHosts, String> {
    use hickory_resolver::net::{DnsError, NetError};
    use hickory_resolver::proto::op::ResponseCode;
    match e {
        NetError::Dns(DnsError::NoRecordsFound(n)) if n.response_code == ResponseCode::NXDomain => {
            Ok(MailHosts::NoDomain)
        }
        NetError::Dns(DnsError::NoRecordsFound(_)) => {
            Ok(MailHosts::Hosts(vec![domain.to_string()]))
        }
        other => Err(other.to_string()),
    }
}

pub async fn send_to(
    host: &str,
    source: Option<std::net::IpAddr>,
    helo: &str,
    from: &str,
    to: &str,
    raw: &[u8],
) -> Attempt {
    // Set once the end-of-data line is written: from then on, a missing reply
    // means the peer may have the message (F120).
    let ended = std::sync::atomic::AtomicBool::new(false);
    let unconfirmed =
        |how: &str| Attempt::Unconfirmed(format!("{host}: no reply after the end of data ({how})"));
    let work = async {
        let stream = ferrite_net::connect(host, source)
            .await
            .map_err(|e| Attempt::Temporary(format!("{host}: {e}")))?;
        let (r, mut w) = stream.into_split();
        let mut r = BufReader::new(r);
        expect(&mut r, &[220]).await?;
        // EHLO; a server that doesn't know it gets HELO (RFC 5321 4.1.4).
        match command(&mut w, &mut r, &format!("EHLO {helo}"), &[250]).await {
            Ok(()) => {}
            Err(Reply::Code(500 | 502 | 504, _)) => {
                command(&mut w, &mut r, &format!("HELO {helo}"), &[250])
                    .await
                    .map_err(Attempt::from)?;
            }
            Err(e) => return Err(Attempt::from(e)),
        }
        command(&mut w, &mut r, &format!("MAIL FROM:<{from}>"), &[250])
            .await
            .map_err(Attempt::from)?;
        // 251: "not local; will forward" is a success too (RFC 5321 3.4).
        command(&mut w, &mut r, &format!("RCPT TO:<{to}>"), &[250, 251])
            .await
            .map_err(Attempt::from)?;
        command(&mut w, &mut r, "DATA", &[354]).await.map_err(Attempt::from)?;
        let mut data = Vec::with_capacity(raw.len() + 16);
        for line in raw.split_inclusive(|&b| b == b'\n') {
            if line.starts_with(b".") {
                data.push(b'.');
            }
            data.extend_from_slice(line);
        }
        if !data.ends_with(b"\r\n") {
            data.extend_from_slice(b"\r\n");
        }
        data.extend_from_slice(b".\r\n");
        w.write_all(&data).await.map_err(|e| Attempt::Temporary(e.to_string()))?;
        ended.store(true, std::sync::atomic::Ordering::SeqCst);
        match reply(&mut r, &[250]).await {
            Ok(()) => {}
            // An answer, even a refusal, settles it.
            Err(e @ Reply::Code(..)) => return Err(Attempt::from(e)),
            Err(Reply::Failed(how)) => return Err(unconfirmed(&how)),
        }
        let _ = w.write_all(b"QUIT\r\n").await;
        Ok::<_, Attempt>(())
    };
    match tokio::time::timeout(Duration::from_secs(5 * 60), work).await {
        Ok(Ok(())) => Attempt::Sent,
        Ok(Err(a)) => a,
        Err(_) if ended.load(std::sync::atomic::Ordering::SeqCst) => unconfirmed("timed out"),
        Err(_) => Attempt::Temporary(format!("{host}: timed out")),
    }
}

/// A reply that wasn't one of the codes wanted, or no reply at all.
#[derive(Debug)]
enum Reply {
    Code(u16, String),
    Failed(String),
}

impl From<Reply> for Attempt {
    fn from(r: Reply) -> Self {
        match r {
            Reply::Code(400..=499, line) => Attempt::Temporary(line),
            Reply::Code(500..=599, line) => Attempt::Permanent(line),
            Reply::Code(_, line) => Attempt::Temporary(format!("unexpected reply: {line}")),
            Reply::Failed(e) => Attempt::Temporary(e),
        }
    }
}

async fn command<W: AsyncWriteExt + Unpin, R: AsyncBufReadExt + Unpin>(
    w: &mut W,
    r: &mut R,
    line: &str,
    want: &[u16],
) -> Result<(), Reply> {
    w.write_all(format!("{line}\r\n").as_bytes())
        .await
        .map_err(|e| Reply::Failed(e.to_string()))?;
    reply(r, want).await
}

/// Reads a (possibly multi-line) reply and checks its code is one of `want`.
async fn reply<R: AsyncBufReadExt + Unpin>(r: &mut R, want: &[u16]) -> Result<(), Reply> {
    loop {
        let mut line = String::new();
        let n = r.read_line(&mut line).await.map_err(|e| Reply::Failed(e.to_string()))?;
        if n == 0 {
            return Err(Reply::Failed("connection closed".into()));
        }
        if line.as_bytes().get(3) == Some(&b'-') {
            continue;
        }
        let code: u16 = line.get(..3).and_then(|c| c.parse().ok()).unwrap_or(0);
        return if want.contains(&code) {
            Ok(())
        } else {
            Err(Reply::Code(code, line.trim().to_string()))
        };
    }
}

async fn expect<R: AsyncBufReadExt + Unpin>(r: &mut R, want: &[u16]) -> Result<(), Attempt> {
    reply(r, want).await.map_err(Attempt::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mx_records_and_null_mx() {
        let mx = |v: &[(u16, &str)]| v.iter().map(|(p, h)| (*p, h.to_string())).collect();
        assert_eq!(
            choose("example.org", mx(&[(20, "b.example.org."), (10, "a.example.org.")])),
            MailHosts::Hosts(vec!["a.example.org".into(), "b.example.org".into()])
        );
        assert_eq!(choose("example.org", vec![]), MailHosts::Hosts(vec!["example.org".into()]));
        assert_eq!(choose("example.org", mx(&[(0, ".")])), MailHosts::NullMx, "RFC 7505");
    }

    #[test]
    fn dns_failures_by_type() {
        use hickory_resolver::net::{DnsError, NetError, NoRecords};
        use hickory_resolver::proto::op::{Query, ResponseCode};
        use hickory_resolver::proto::rr::{Name, RecordType};
        let none = |code| {
            let q = Query::query(Name::from_ascii("example.org.").unwrap(), RecordType::MX);
            NetError::Dns(DnsError::NoRecordsFound(NoRecords::new(q, code)))
        };
        assert_eq!(classify("example.org", &none(ResponseCode::NXDomain)), Ok(MailHosts::NoDomain));
        assert_eq!(
            classify("example.org", &none(ResponseCode::NoError)),
            Ok(MailHosts::Hosts(vec!["example.org".into()])),
            "no MX on a domain that exists: the domain itself"
        );
        assert!(classify("example.org", &NetError::Busy).is_err(), "anything else: try later");
    }

    /// A server that knows only HELO (502 to EHLO) and answers RCPT with 251
    /// ("will forward"): the message still goes (F09, F10).
    #[tokio::test]
    async fn helo_fallback_and_251() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (r, mut w) = sock.into_split();
            let mut r = BufReader::new(r);
            w.write_all(b"220 old.example.org\r\n").await.unwrap();
            let mut seen = Vec::new();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                if in_data {
                    if line == "." {
                        in_data = false;
                        w.write_all(b"250 queued\r\n").await.unwrap();
                    }
                    continue;
                }
                let reply: &[u8] = match line.split(' ').next().unwrap_or("") {
                    "EHLO" => b"502 command not implemented\r\n",
                    "HELO" => b"250 old.example.org\r\n",
                    "MAIL" => b"250 ok\r\n",
                    "RCPT" => b"251 user not local; will forward\r\n",
                    "DATA" => {
                        in_data = true;
                        b"354 go ahead\r\n"
                    }
                    "QUIT" => b"221 bye\r\n",
                    _ => b"500 what\r\n",
                };
                seen.push(line.split(' ').next().unwrap_or("").to_string());
                w.write_all(reply).await.unwrap();
                if seen.last().is_some_and(|c| c == "QUIT") {
                    break;
                }
            }
            seen
        });
        let result = send_to(
            &addr,
            Some([127, 0, 0, 1].into()),
            "q1abc.example.org",
            "q3def@q1abc.example.org",
            "pat@example.org",
            b"Subject: x\r\n\r\nhi\r\n",
        )
        .await;
        assert_eq!(result, Attempt::Sent);
        let seen = server.await.unwrap();
        assert_eq!(&seen[..5], ["EHLO", "HELO", "MAIL", "RCPT", "DATA"]);
    }

    /// BBS senders get an address the internet can reply to; internet ones
    /// go as they are.
    #[test]
    fn internet_senders() {
        let s = InternetSender { domain: "BBS.example.org".into(), station: "Q1ABC".into() };
        for (from, shown) in [
            ("q3def", Some("q3def@bbs.example.org")),
            ("q3def@q1abc", Some("q3def@bbs.example.org")),
            ("q3def@q1abc.#nyc.ny.usa.noam", Some("q3def@bbs.example.org")),
            ("Q3DEF@Q1ABC.#NYC.NY.USA.NOAM", Some("q3def@bbs.example.org")),
            (
                "q5jkl@q2xyz.#rich.ny.usa.noam",
                Some("q5jkl%q2xyz.#rich.ny.usa.noam@bbs.example.org"),
            ),
            ("q5jkl@q2xyz", Some("q5jkl%q2xyz@bbs.example.org")),
            ("pat@example.org", None),
            ("pat@mail.example.org", None),
            ("", None),
        ] {
            assert_eq!(internet_sender(from, &s).as_deref(), shown, "{from}");
        }
    }

    /// Only the From: header changes, folded lines included, whatever the case.
    #[test]
    fn the_from_header_is_rewritten_alone() {
        let raw = b"Date: x\r\nFrom: Pat\r\n <Q3DEF@q1abc.#NYC.ny.usa.noam>\r\nTo: q3def@q1abc.#nyc.ny.usa.noam\r\n\r\nq3def@q1abc.#nyc.ny.usa.noam wrote\r\n";
        let out = rewrite_from_header(raw, "q3def@q1abc.#nyc.ny.usa.noam", "q3def@bbs.example.org");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Date: x\r\nFrom: Pat\r\n <q3def@bbs.example.org>\r\nTo: q3def@q1abc.#nyc.ny.usa.noam\r\n\r\nq3def@q1abc.#nyc.ny.usa.noam wrote\r\n"
        );
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(0), 60);
        assert!(backoff(2) > backoff(1));
        assert_eq!(backoff(50), 12 * 3600);
    }
}
