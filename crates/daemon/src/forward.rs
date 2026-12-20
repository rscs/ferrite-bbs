//! Forwarding in the daemon: answering partners that call in over telnet,
//! calling partners on a schedule, and the daily expiry job.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ferrite_config::ForwardLogin;
use ferrite_fwd::{Forwarder, Sid};
use ferrite_mailbox::Terminal;
use ferrite_routing::Partner;
use ferrite_store::StoreHandle;
use ferrite_telnet::TelnetTerminal;
use tokio::net::TcpStream;
use tokio::sync::watch;

/// A partner logged in over telnet and sent its SID. Only BBS accounts may
/// forward.
pub async fn answer<T: Terminal>(t: &mut T, fwd: &Forwarder, login: &str, sid: &str) {
    let l = login.to_string();
    let is_bbs = matches!(
        fwd.store.call(move |s| s.user_by_login(&l)).await,
        Ok(Ok(Some(u))) if u.has_role("bbs")
    );
    if !is_bbs {
        tracing::warn!(%login, %sid, "forwarding refused: account doesn't have the bbs role");
        let _ = t.write_text("*** This account isn't set up for forwarding.\n").await;
        return;
    }
    let Some(sid) = Sid::parse(sid) else {
        let _ = t.write_text("*** That SID isn't understood.\n").await;
        return;
    };
    match fwd.answer(t, login, &sid).await {
        Ok(s) => tracing::info!(partner = %login, summary = ?s, "forwarding session done"),
        Err(e) => tracing::warn!(partner = %login, error = %e, "forwarding session failed"),
    }
}

/// Calls each partner with a telnet connect string when it has mail queued and
/// it's within its hours. Runs every `interval` until `stop`.
pub async fn scheduler(
    fwd: Arc<Forwarder>,
    node: Option<crate::node::NodeHandle>,
    partners: Vec<Partner>,
    logins: BTreeMap<String, ForwardLogin>,
    interval: Duration,
    mut stop: watch::Receiver<bool>,
) {
    // A short delay first, so startup finishes before the first call.
    let mut wait = Duration::from_secs(30);
    loop {
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
        wait = interval;
        for p in &partners {
            if let Err(why) = due(&fwd.store, p).await {
                tracing::debug!(partner = %p.call, %why, "forwarding: not calling");
                continue;
            }
            if let Some(dest) = netrom_target(p) {
                let Some(node) = &node else {
                    tracing::warn!(partner = %p.call, "forwarding: netrom connect, but no NET/ROM node is configured");
                    continue;
                };
                let user = ferrite_ax25::Address::new(fwd.station.callsign.base(), 0)
                    .expect("station call");
                match node.connect(user, dest).await {
                    Ok(mut t) => match fwd.call(&mut t, &p.call.to_uppercase()).await {
                        Ok(s) => {
                            tracing::info!(partner = %p.call, summary = ?s, "forwarding session done (netrom)")
                        }
                        Err(e) => {
                            tracing::warn!(partner = %p.call, error = %e, "forwarding over netrom failed")
                        }
                    },
                    Err(e) => {
                        tracing::warn!(partner = %p.call, error = %e, "netrom connect failed")
                    }
                }
                continue;
            }
            let Some(addr) = telnet_target(p) else {
                tracing::debug!(partner = %p.call, connect = ?p.connect, "forwarding: no usable connect string; skipped");
                continue;
            };
            let Some(login) = logins.get(&p.call.to_uppercase()).or_else(|| logins.get(&p.call))
            else {
                tracing::warn!(partner = %p.call, "forwarding: no login for this partner in the secrets file");
                continue;
            };
            match call(&fwd, p, &addr, login).await {
                Ok(s) => tracing::info!(partner = %p.call, summary = ?s, "forwarding session done"),
                Err(e) => tracing::warn!(partner = %p.call, error = %e, "forwarding call failed"),
            }
        }
    }
}

/// Why not to call now, if so.
async fn due(store: &StoreHandle, p: &Partner) -> Result<(), String> {
    if let Some(h) = &p.hours
        && let Some((from, to)) = ferrite_routing::rules::parse_hours(h)
    {
        let hour = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC).hour() as u8;
        let inside =
            if from <= to { (from..=to).contains(&hour) } else { hour >= from || hour <= to };
        if !inside {
            return Err(format!("outside hours {h}"));
        }
    }
    let call = p.call.to_uppercase();
    match store.call(move |s| s.forward_queue(&call, 1)).await {
        Ok(Ok(q)) if !q.is_empty() => Ok(()),
        Ok(Ok(_)) => Err("nothing queued".into()),
        _ => Err("store unavailable".into()),
    }
}

/// `netrom CALL-n`: the partner's node.
fn netrom_target(p: &Partner) -> Option<ferrite_ax25::Address> {
    let c = p.connect.as_deref()?.trim();
    let (kind, rest) = c.split_once(char::is_whitespace)?;
    kind.eq_ignore_ascii_case("netrom").then(|| ferrite_ax25::Address::parse(rest.trim())).flatten()
}

/// `telnet host:port` or `tcp host:port`. Other kinds (`netrom ...`) aren't
/// served here.
fn telnet_target(p: &Partner) -> Option<String> {
    let c = p.connect.as_deref()?.trim();
    let (kind, rest) = c.split_once(char::is_whitespace)?;
    matches!(kind.to_ascii_lowercase().as_str(), "telnet" | "tcp").then(|| {
        let rest = rest.trim();
        if rest.contains(':') { rest.to_string() } else { format!("{rest}:23") }
    })
}

async fn call(
    fwd: &Forwarder,
    p: &Partner,
    addr: &str,
    login: &ForwardLogin,
) -> std::io::Result<ferrite_fwd::Summary> {
    let stream =
        tokio::time::timeout(Duration::from_secs(60), TcpStream::connect(addr)).await.map_err(
            |_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"),
        )??;
    let _ = stream.set_nodelay(true);
    let mut t = TelnetTerminal::new(stream, format!("forward {addr}"));
    prompt(&mut t, &["login:", "callsign:"])
        .await?
        .ok_or_else(|| std::io::Error::other("closed before login"))?;
    t.write_text(&format!("{}\n", login.login)).await?;
    if let Some(pw) = &login.password {
        prompt(&mut t, &["password:"])
            .await?
            .ok_or_else(|| std::io::Error::other("closed before password"))?;
        t.write_text(&format!("{pw}\n")).await?;
    }
    fwd.call(&mut t, &p.call.to_uppercase()).await
}

/// Waits up to a minute for one of `what`.
async fn prompt(
    t: &mut TelnetTerminal<TcpStream>,
    what: &[&str],
) -> std::io::Result<Option<usize>> {
    tokio::time::timeout(Duration::from_secs(60), t.expect(what))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no login prompt"))?
}

/// Kills old bulletins once a day at `at` (`HH:MM` UTC).
pub async fn expiry(
    store: StoreHandle,
    bulletin_days: u64,
    at: String,
    mut stop: watch::Receiver<bool>,
) {
    if bulletin_days == 0 {
        return;
    }
    let (h, m) = at
        .split_once(':')
        .and_then(|(h, m)| Some((h.parse::<i8>().ok()?, m.parse::<i8>().ok()?)))
        .filter(|(h, m)| (0..24).contains(h) && (0..60).contains(m))
        .unwrap_or((2, 15));
    loop {
        let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
        let today = now.date().at(h, m, 0, 0).to_zoned_datetime(jiff::tz::TimeZone::UTC).ok();
        let next = match today {
            Some(t) if t > now => t,
            Some(t) => t.checked_add(jiff::Span::new().days(1)).unwrap_or(t),
            None => now.clone(),
        };
        let wait = (next.timestamp().as_second() - now.timestamp().as_second()).max(60) as u64;
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(wait)) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
        let cutoff = jiff::Timestamp::now().as_second() - bulletin_days as i64 * 86_400;
        match store.call(move |s| s.transaction(|tx| tx.expire_bulletins(cutoff))).await {
            Ok(Ok(n)) => {
                tracing::info!(killed = n, days = bulletin_days, "expiry: old bulletins killed")
            }
            _ => tracing::warn!("expiry failed"),
        }
    }
}
