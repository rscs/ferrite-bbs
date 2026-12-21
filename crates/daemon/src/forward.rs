//! Forwarding in the daemon: answering partners that call in over telnet,
//! calling partners on a schedule, and the daily expiry job.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ferrite_config::ForwardLogin;
use ferrite_core::Live;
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
        fwd.store.read(move |s| s.user_by_login(&l)).await,
        Ok(Ok(Some(u))) if u.has_role("bbs") && !u.has_role("disabled")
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

/// The forwarding schedule's inputs. Partners come from the forwarder's
/// routing rules; those, the logins, and the interval are read afresh each
/// round, so a config reload takes effect at the next one.
#[derive(Debug)]
pub struct Scheduler {
    pub fwd: Arc<Forwarder>,
    pub node: Option<crate::node::NodeHandle>,
    /// Partners, logins, and interval, taken once per round (F112).
    pub settings: Live<crate::reload::ForwardSettings>,
    pub registry: Arc<crate::registry::Registry>,
    /// A test station: keep the queues up to date, but never call.
    pub isolated: bool,
}

/// Calls each partner on the schedule, or at once when kicked, until `stop`.
pub async fn scheduler(
    sched: Scheduler,
    mut kicks: tokio::sync::mpsc::Receiver<Option<String>>,
    mut stop: watch::Receiver<bool>,
) {
    let Scheduler { fwd, node, settings, registry, isolated } = sched;
    // A short delay first, so startup finishes before the first call.
    let mut next = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut trouble = ferrite_core::trouble::Trouble::new(Duration::from_secs(600));
    loop {
        let partners = settings.get().partners.clone();
        let refreshed = publish(&fwd.store, &partners, &registry).await;
        let now = std::time::Instant::now();
        match &refreshed {
            Ok(()) => {
                if let ferrite_core::trouble::Say::Recovered { after } = trouble.ok(now) {
                    tracing::info!(after = ?after, "forwarding: queue counts can be read again");
                }
            }
            Err(e) => {
                if let ferrite_core::trouble::Say::Failing { since, repeats } = trouble.failed(now)
                {
                    tracing::warn!(
                        error = %e,
                        failing_for = ?since,
                        repeats,
                        "forwarding: queue counts couldn't be read; status shows old ones"
                    );
                }
            }
        }
        registry.partners_refreshed(refreshed);
        // A kick calls now, ignoring hours and an empty queue: it's also how to
        // collect mail waiting at the partner.
        let kick = tokio::select! {
            () = tokio::time::sleep_until(next) => None,
            Some(k) = kicks.recv() => Some(k),
            () = stopped(&mut stop) => return,
        };
        let forced = kick.is_some();
        let only = kick.flatten().map(|p| p.to_ascii_uppercase());
        // One snapshot for the whole round: partners and their logins from the
        // same reload (F112).
        let round = settings.get();
        registry.forward_round(round.generation);
        if !forced {
            next = tokio::time::Instant::now() + round.interval;
        }
        let (partners, logins) = (&round.partners, &round.logins);
        if isolated {
            continue;
        }
        for p in partners {
            if only.as_deref().is_some_and(|o| !p.call.eq_ignore_ascii_case(o)) {
                continue;
            }
            if !forced && let Err(why) = due(&fwd.store, p).await {
                tracing::debug!(partner = %p.call, %why, "forwarding: not calling");
                continue;
            }
            let result = call_partner(&fwd, node.as_ref(), p, logins).await;
            match &result {
                Ok(s) => tracing::info!(partner = %p.call, summary = ?s, "forwarding session done"),
                Err(e) => tracing::warn!(partner = %p.call, error = %e, "forwarding call failed"),
            }
            registry.update_partner(&p.call.to_uppercase(), |info| {
                info.last_session = Some(jiff::Timestamp::now());
                info.last_result = Some(match &result {
                    Ok(s) => format!("sent {}, received {}", s.sent, s.received),
                    Err(e) => format!("failed: {e}"),
                });
            });
        }
    }
}

/// Resolves once `stop` turns true; keeps the borrow guard inside, so the
/// scheduler future stays `Send`.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

/// Updates each partner's queue depth in the registry, for `status`, and
/// drops partners the rules no longer name (F63). `Err` if the counts
/// couldn't be read: status then keeps the old ones, marked stale (F105).
async fn publish(
    store: &StoreHandle,
    partners: &[Partner],
    registry: &crate::registry::Registry,
) -> Result<(), String> {
    registry.reconcile_partners(partners);
    let counts = match store.read(|s| s.forward_counts()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return Err(format!("reading queue counts: {e}")),
        Err(_) => return Err("the store isn't running".into()),
    };
    for p in partners {
        let call = p.call.to_uppercase();
        let queued = counts.iter().find(|(c, _)| *c == call).map_or(0, |(_, n)| *n);
        let connect = p.connect.clone().unwrap_or_default();
        registry.update_partner(&call, |info| {
            info.queued = queued;
            info.connect = connect.clone();
        });
    }
    Ok(())
}

/// One forwarding session with `p`, by NET/ROM or telnet.
async fn call_partner(
    fwd: &Forwarder,
    node: Option<&crate::node::NodeHandle>,
    p: &Partner,
    logins: &BTreeMap<String, ForwardLogin>,
) -> std::io::Result<ferrite_fwd::Summary> {
    if let Some(dest) = netrom_target(p) {
        let node = node.ok_or_else(|| {
            std::io::Error::other("netrom connect, but no NET/ROM node is configured")
        })?;
        let user =
            ferrite_ax25::Address::new(fwd.station.callsign.base(), 0).expect("station call");
        let mut t = node.connect(user, dest).await?;
        return fwd.call(&mut t, &p.call.to_uppercase()).await;
    }
    let addr = telnet_target(p).ok_or_else(|| std::io::Error::other("no usable connect string"))?;
    let login = logins
        .get(&p.call.to_uppercase())
        .or_else(|| logins.get(&p.call))
        .ok_or_else(|| std::io::Error::other("no login for this partner in the secrets file"))?;
    call(fwd, p, &addr, login).await
}

/// Why not to call now, if so.
async fn due(store: &StoreHandle, p: &Partner) -> Result<(), String> {
    if let Some(h) = &p.hours
        && let Some(window) = ferrite_routing::rules::parse_hours(h)
    {
        let hour = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC).hour() as u8;
        if !ferrite_routing::rules::in_hours(window, hour) {
            return Err(format!("outside hours {h}"));
        }
    }
    let call = p.call.to_uppercase();
    match store.read(move |s| s.has_queued(&call)).await {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => Err("nothing queued".into()),
        _ => Err("store unavailable".into()),
    }
}

/// `netrom CALL-n`: the partner's node.
fn netrom_target(p: &Partner) -> Option<ferrite_ax25::Address> {
    let c = p.connect.as_deref()?.trim();
    let (kind, rest) = c.split_once(char::is_whitespace)?;
    kind.eq_ignore_ascii_case("netrom").then(|| ferrite_ax25::Address::parse(rest.trim())).flatten()
}

/// `telnet host:port` or `tcp host:port`, or JNOS's `telnet host port`; the
/// port is 23 if none is given. Other kinds (`netrom ...`) aren't served here,
/// and neither is anything after the port (F116: `host port` used to become
/// one host name).
fn telnet_target(p: &Partner) -> Option<String> {
    let c = p.connect.as_deref()?.trim();
    let (kind, rest) = c.split_once(char::is_whitespace)?;
    if !matches!(kind.to_ascii_lowercase().as_str(), "telnet" | "tcp") {
        return None;
    }
    let words: Vec<&str> = rest.split_whitespace().collect();
    match words[..] {
        [host] if host.contains(':') => Some(host.to_string()),
        [host] => Some(format!("{host}:23")),
        [host, port] if !host.contains(':') && port.parse::<u16>().is_ok() => {
            Some(format!("{host}:{port}"))
        }
        _ => None,
    }
}

/// How the scheduler reaches `p`, for `check-config`: `Ok` with a
/// description, or `Err` with what's wrong. `login` is whether the secrets
/// file has a login for it; `node` whether `[netrom]` is configured.
pub fn describe_connect(p: &Partner, login: bool, node: bool) -> Result<String, String> {
    let Some(c) = p.connect.as_deref().map(str::trim).filter(|c| !c.is_empty()) else {
        return Ok("no connect line: waits to be called".into());
    };
    if let Some(dest) = netrom_target(p) {
        return if node {
            Ok(format!("NET/ROM to {dest}"))
        } else {
            Err(format!("connect = {c:?} needs [netrom], which isn't configured"))
        };
    }
    if let Some(addr) = telnet_target(p) {
        return if login {
            Ok(format!("telnet to {addr}"))
        } else {
            Err(format!(
                "connect = {c:?}, but the secrets file has no [forward.{}] login",
                p.call.to_uppercase()
            ))
        };
    }
    Err(format!("connect = {c:?} isn't understood: use \"telnet host:port\" or \"netrom CALL-n\""))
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
    settings: Live<ferrite_config::Expire>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        // Read each day, so a reload changes the time and the age.
        let cfg = settings.get();
        // Checked when the config was loaded (F59).
        let (h, m) = cfg.time().unwrap_or((2, 15));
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
        let bulletin_days = settings.get().bulletin_days;
        if bulletin_days == 0 {
            continue;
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
