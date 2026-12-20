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
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct Client {
    pub store: StoreHandle,
    /// The name sent in EHLO.
    pub hostname: String,
    /// `host:port` to send everything through, instead of MX lookups.
    pub smarthost: Option<String>,
    /// Give up on a message after this long.
    pub give_up: Duration,
}

/// Seconds to wait after the given number of failed attempts.
pub fn backoff(attempts: i64) -> i64 {
    const STEPS: [i64; 6] = [60, 5 * 60, 30 * 60, 2 * 3600, 6 * 3600, 12 * 3600];
    STEPS[(attempts.max(0) as usize).min(STEPS.len() - 1)]
}

/// The outcome of one delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attempt {
    Sent,
    /// Try again later.
    Temporary(String),
    /// Don't try again.
    Permanent(String),
}

impl Client {
    /// Runs one pass over the queue: every message whose retry time has come.
    /// Returns how many were attempted.
    pub async fn run_once(&self) -> usize {
        let now = jiff::Timestamp::now().as_second();
        let queued = match self.store.call(|s| s.forward_queue(SMTP_QUEUE, 100)).await {
            Ok(Ok(q)) => q,
            _ => return 0,
        };
        let mut attempted = 0;
        for m in queued {
            if m.attempts > 0 && now < m.updated_at + backoff(m.attempts - 1) {
                continue;
            }
            attempted += 1;
            let result = self.attempt(&m).await;
            let queued_at = m.received_at.unwrap_or(m.updated_at);
            let expired = now - queued_at > self.give_up.as_secs() as i64;
            let state = match &result {
                Attempt::Sent => "sent",
                Attempt::Permanent(_) => "rejected",
                Attempt::Temporary(_) if expired => "rejected",
                Attempt::Temporary(_) => "deferred",
            };
            match &result {
                Attempt::Sent => {
                    tracing::info!(message = m.message_id, to = ?m.to_addr, "smtp: sent")
                }
                Attempt::Temporary(e) => {
                    tracing::warn!(message = m.message_id, error = %e, state, "smtp: not sent")
                }
                Attempt::Permanent(e) => {
                    tracing::warn!(message = m.message_id, error = %e, "smtp: rejected")
                }
            }
            let id = m.message_id;
            let _ = self
                .store
                .call(move |s| s.transaction(|tx| tx.set_forward_state(id, SMTP_QUEUE, state)))
                .await;
        }
        attempted
    }

    /// Runs passes every `every` until `stop` turns true.
    pub async fn run(self, every: Duration, mut stop: tokio::sync::watch::Receiver<bool>) {
        loop {
            self.run_once().await;
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                _ = stop.wait_for(|s| *s) => return,
            }
        }
    }

    async fn attempt(&self, m: &QueuedMessage) -> Attempt {
        let Some(to) = m.to_addr.as_deref().map(str::trim).filter(|t| t.contains('@')) else {
            return Attempt::Permanent("no internet recipient".into());
        };
        let domain = to.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
        let hosts = match &self.smarthost {
            Some(h) => vec![h.clone()],
            None => match mx_hosts(domain).await {
                Ok(h) if !h.is_empty() => h.into_iter().map(|h| format!("{h}:25")).collect(),
                Ok(_) => return Attempt::Permanent(format!("{domain}: no mail servers")),
                Err(e) => return Attempt::Temporary(format!("{domain}: DNS: {e}")),
            },
        };
        let from = m.from_addr.as_deref().unwrap_or("");
        let mut last = Attempt::Temporary("no hosts tried".into());
        for host in hosts {
            last = send_to(&host, &self.hostname, from, to, &m.raw).await;
            if !matches!(last, Attempt::Temporary(_)) {
                break;
            }
        }
        last
    }
}

/// MX hosts for `domain`, lowest preference first. With no MX records, the
/// domain itself (RFC 5321 section 5.1).
pub async fn mx_hosts(domain: &str) -> Result<Vec<String>, String> {
    use hickory_resolver::TokioResolver;
    use hickory_resolver::proto::rr::RData;
    let resolver = TokioResolver::builder_tokio()
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;
    match resolver.mx_lookup(format!("{domain}.")).await {
        Ok(lookup) => {
            let mut mx: Vec<(u16, String)> = lookup
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::MX(mx) => Some((
                        mx.preference,
                        mx.exchange.to_string().trim_end_matches('.').to_string(),
                    )),
                    _ => None,
                })
                .collect();
            mx.sort();
            if mx.is_empty() {
                Ok(vec![domain.to_string()])
            } else {
                Ok(mx.into_iter().map(|(_, h)| h).collect())
            }
        }
        // No MX records at all: fall back to the domain's own address.
        Err(e) if e.to_string().to_ascii_lowercase().contains("no record") => {
            Ok(vec![domain.to_string()])
        }
        Err(e) => Err(e.to_string()),
    }
}

/// One SMTP transaction with `host` (`name:port`).
pub async fn send_to(host: &str, helo: &str, from: &str, to: &str, raw: &[u8]) -> Attempt {
    let work = async {
        let stream = TcpStream::connect(host)
            .await
            .map_err(|e| Attempt::Temporary(format!("{host}: {e}")))?;
        let (r, mut w) = stream.into_split();
        let mut r = BufReader::new(r);
        expect(&mut r, 220).await?;
        command(&mut w, &mut r, &format!("EHLO {helo}"), 250)
            .await
            .or(Err(Attempt::Temporary("EHLO refused".into())))?;
        command(&mut w, &mut r, &format!("MAIL FROM:<{from}>"), 250).await?;
        command(&mut w, &mut r, &format!("RCPT TO:<{to}>"), 250).await?;
        command(&mut w, &mut r, "DATA", 354).await?;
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
        expect(&mut r, 250).await?;
        let _ = w.write_all(b"QUIT\r\n").await;
        Ok::<_, Attempt>(())
    };
    match tokio::time::timeout(Duration::from_secs(5 * 60), work).await {
        Ok(Ok(())) => Attempt::Sent,
        Ok(Err(a)) => a,
        Err(_) => Attempt::Temporary(format!("{host}: timed out")),
    }
}

async fn command<W: AsyncWriteExt + Unpin, R: AsyncBufReadExt + Unpin>(
    w: &mut W,
    r: &mut R,
    line: &str,
    want: u16,
) -> Result<(), Attempt> {
    w.write_all(format!("{line}\r\n").as_bytes())
        .await
        .map_err(|e| Attempt::Temporary(e.to_string()))?;
    expect(r, want).await
}

/// Reads a (possibly multi-line) reply and checks its code.
async fn expect<R: AsyncBufReadExt + Unpin>(r: &mut R, want: u16) -> Result<(), Attempt> {
    loop {
        let mut line = String::new();
        let n = r.read_line(&mut line).await.map_err(|e| Attempt::Temporary(e.to_string()))?;
        if n == 0 {
            return Err(Attempt::Temporary("connection closed".into()));
        }
        let code: u16 = line.get(..3).and_then(|c| c.parse().ok()).unwrap_or(0);
        if line.as_bytes().get(3) == Some(&b'-') {
            continue;
        }
        return match code {
            c if c == want => Ok(()),
            400..=499 => Err(Attempt::Temporary(line.trim().to_string())),
            500..=599 => Err(Attempt::Permanent(line.trim().to_string())),
            _ => Err(Attempt::Temporary(format!("unexpected reply: {}", line.trim()))),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(0), 60);
        assert!(backoff(2) > backoff(1));
        assert_eq!(backoff(50), 12 * 3600);
    }
}
