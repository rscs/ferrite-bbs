//! The host link: a TCP connection out to a convers hub, kept up with
//! reconnects.
//!
//! We send `HOST` first, then a `USER` line for each local user in a channel;
//! the hub answers with its own `HOST` and its whole state (nodes, users,
//! operators, modes, topics), then live traffic. The hub sends `PING`; we
//! answer `PONG -1`.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

use crate::Hub;
use crate::proto::{self, Line, Received};

/// The longest line accepted from the hub.
const MAX_LINE: usize = 8192;

/// The software name in our HOST line.
pub fn software() -> String {
    format!("ferrite-{}", env!("CARGO_PKG_VERSION"))
}

/// Settings for [`run`].
#[derive(Debug, Clone)]
pub struct Settings {
    /// `host:port` of the hub.
    pub address: String,
    /// With nothing heard for this long, the link is dropped and remade.
    pub idle: Duration,
    /// The first wait before reconnecting; it doubles up to `max_backoff`.
    pub backoff: Duration,
    pub max_backoff: Duration,
    /// Where the link comes from (`[convers] source`); `None` lets the
    /// kernel choose.
    pub source: Option<std::net::IpAddr>,
}

impl Settings {
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            idle: Duration::from_secs(15 * 60),
            backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(10 * 60),
            source: None,
        }
    }
}

/// Keeps the link up until `stop` turns true.
pub async fn run(hub: Arc<Hub>, settings: Settings, mut stop: watch::Receiver<bool>) {
    let mut wait = settings.backoff;
    loop {
        if *stop.borrow() {
            return;
        }
        let started = tokio::time::Instant::now();
        let connect = tokio::time::timeout(
            Duration::from_secs(30),
            ferrite_net::connect(&settings.address, settings.source),
        );
        match tokio::select! { r = connect => r, _ = stop.changed() => return } {
            Ok(Ok(stream)) => {
                tracing::info!(hub = %settings.address, "convers: link connected");
                let reason = session(&hub, stream, &settings, &mut stop).await;
                hub.link_down(&reason);
                tracing::info!(hub = %settings.address, %reason, "convers: link down");
                if *stop.borrow() {
                    return;
                }
                // A link that stayed up a while reconnects quickly.
                if started.elapsed() > Duration::from_secs(300) {
                    wait = settings.backoff;
                }
            }
            Ok(Err(e)) => {
                tracing::warn!(hub = %settings.address, error = %e, "convers: can't connect")
            }
            Err(_) => tracing::warn!(hub = %settings.address, "convers: connect timed out"),
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = stop.changed() => return,
        }
        wait = (wait * 2).min(settings.max_backoff);
    }
}

/// One connection. Returns why it ended.
async fn session(
    hub: &Arc<Hub>,
    stream: TcpStream,
    settings: &Settings,
    stop: &mut watch::Receiver<bool>,
) -> String {
    let _ = stream.set_nodelay(true);
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let host =
        Line::Host { name: hub.options.host.clone(), software: software(), flags: "up".into() };
    if let Err(e) = write.write_all(&host.encode()).await {
        return format!("write failed: {e}");
    }
    let (tx, mut out) = mpsc::unbounded_channel::<Vec<u8>>();
    hub.link_up(tx);
    let mut buf = Vec::new();
    let mut heard = tokio::time::Instant::now();
    loop {
        tokio::select! {
            // read_until keeps what it has read in `buf` if another branch
            // wins, so nothing is lost.
            r = read.read_until(b'\n', &mut buf) => {
                match r {
                    Err(e) => return format!("read failed: {e}"),
                    Ok(0) => return "the hub closed the connection".into(),
                    Ok(_) => heard = tokio::time::Instant::now(),
                }
                if buf.last() != Some(&b'\n') {
                    if buf.len() > MAX_LINE {
                        return "line too long".into();
                    }
                    continue;
                }
                let line = std::mem::take(&mut buf);
                let line = &line[..line.len() - 1];
                if line.len() > MAX_LINE {
                    return "line too long".into();
                }
                match proto::parse(line) {
                    Received::Text(t) => {
                        if !t.trim().is_empty() {
                            tracing::debug!(text = %t, "convers: hub says");
                        }
                    }
                    Received::Line(l) => {
                        if let Some(answer) = hub.received(l)
                            && let Err(e) = write.write_all(&answer.encode()).await
                        {
                            return format!("write failed: {e}");
                        }
                    }
                }
            }
            Some(bytes) = out.recv() => {
                if let Err(e) = write.write_all(&bytes).await {
                    return format!("write failed: {e}");
                }
            }
            () = tokio::time::sleep_until(heard + settings.idle) => {
                return "nothing heard from the hub".into();
            }
            _ = stop.changed() => return "shutting down".into(),
        }
    }
}
