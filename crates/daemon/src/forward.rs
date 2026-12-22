//! Forwarding in the daemon: answering partners that call in over telnet,
//! calling partners on a schedule, and the daily expiry job.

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
    // In session meanwhile, so the scheduler doesn't call it too. If we're
    // calling it already, it's still answered.
    let _in_session = fwd.sessions.begin(login);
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
    // Each partner's call runs on its own, at most `max_sessions` at once.
    let slots = Arc::new(Slots::default());
    // Partners with a call waiting for a slot or under way.
    let calling = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
    let mut calls = tokio::task::JoinSet::new();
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
            // A call finished: refresh the queue counts for status.
            Some(_) = calls.join_next(), if !calls.is_empty() => continue,
            () = stopped(&mut stop) => {
                // Calls under way end as a dropped connection would: what
                // wasn't confirmed stays queued.
                calls.abort_all();
                while calls.join_next().await.is_some() {}
                return;
            }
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
        if isolated {
            continue;
        }
        for p in &round.partners {
            if only.as_deref().is_some_and(|o| !p.call.eq_ignore_ascii_case(o)) {
                continue;
            }
            let call = p.call.to_uppercase();
            if lock(&calling).contains(&call) {
                tracing::debug!(partner = %call, "forwarding: not calling: a call is waiting or under way");
                continue;
            }
            if fwd.sessions.contains(&call) {
                tracing::debug!(partner = %call, "forwarding: not calling: already in session");
                continue;
            }
            if !forced && let Err(why) = due(&fwd.store, p).await {
                tracing::debug!(partner = %call, %why, "forwarding: not calling");
                continue;
            }
            lock(&calling).insert(call.clone());
            let call_one = CallOne {
                fwd: fwd.clone(),
                node: node.clone(),
                registry: registry.clone(),
                settings: settings.clone(),
                slots: slots.clone(),
                calling: calling.clone(),
                partner: p.clone(),
                logins: round.clone(),
            };
            calls.spawn(call_one.run());
        }
    }
}

/// One partner's call, as its own task: it waits for a free slot, then
/// forwards, within the session limit. A slow or silent partner holds up
/// nobody else.
struct CallOne {
    fwd: Arc<Forwarder>,
    node: Option<crate::node::NodeHandle>,
    registry: Arc<crate::registry::Registry>,
    settings: Live<crate::reload::ForwardSettings>,
    slots: Arc<Slots>,
    calling: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    partner: Partner,
    /// The round's settings, for this partner's login (F112).
    logins: Arc<crate::reload::ForwardSettings>,
}

impl CallOne {
    async fn run(self) {
        let call = self.partner.call.to_uppercase();
        let slot = self.slots.take(|| self.settings.get().max_sessions).await;
        // It may have called in while this call waited.
        let result = match self.fwd.sessions.begin(&call) {
            None => {
                tracing::debug!(partner = %call, "forwarding: not calling: it called in meanwhile");
                None
            }
            Some(in_session) => {
                let limit = self.settings.get().session_limit;
                let session =
                    call_partner(&self.fwd, self.node.as_ref(), &self.partner, &self.logins);
                let result = match tokio::time::timeout(limit, session).await {
                    Ok(r) => r,
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("the session went past {}", span(limit)),
                    )),
                };
                drop(in_session);
                Some(result)
            }
        };
        drop(slot);
        lock(&self.calling).remove(&call);
        let Some(result) = result else { return };
        match &result {
            Ok(s) => tracing::info!(partner = %call, summary = ?s, "forwarding session done"),
            Err(e) => tracing::warn!(partner = %call, error = %e, "forwarding call failed"),
        }
        self.registry.update_partner(&call, |info| {
            info.last_session = Some(jiff::Timestamp::now());
            info.last_result = Some(match &result {
                Ok(s) => format!("sent {}, received {}", s.sent, s.received),
                Err(e) => format!("failed: {e}"),
            });
        });
    }
}

/// A time limit in words: whole minutes, or seconds below one.
fn span(d: Duration) -> String {
    let (n, unit) =
        if d.as_secs() >= 60 { (d.as_secs() / 60, "minute") } else { (d.as_secs(), "second") };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// Slots for outgoing calls: at most `max` at once, `max` read afresh each
/// time (a reload changes it).
#[derive(Debug, Default)]
struct Slots {
    running: std::sync::Mutex<usize>,
    freed: tokio::sync::Notify,
}

impl Slots {
    async fn take(self: &Arc<Self>, max: impl Fn() -> usize) -> Slot {
        loop {
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            {
                let mut running = lock(&self.running);
                if *running < max().max(1) {
                    *running += 1;
                    return Slot(self.clone());
                }
            }
            freed.await;
        }
    }
}

/// A taken slot; dropping it frees it.
struct Slot(Arc<Slots>);

impl Drop for Slot {
    fn drop(&mut self) {
        *lock(&self.0.running) -= 1;
        self.0.freed.notify_waiters();
    }
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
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
    round: &crate::reload::ForwardSettings,
) -> std::io::Result<ferrite_fwd::Summary> {
    let logins = &round.logins;
    if let Some(dest) = netrom_target(p) {
        let node = node.ok_or_else(|| {
            std::io::Error::other("netrom connect, but no NET/ROM node is configured")
        })?;
        let user =
            ferrite_ax25::Address::new(fwd.station.callsign.base(), 0).expect("station call");
        let mut t = node.connect(user, dest).await?;
        return fwd.call(&mut t, &p.call.to_uppercase()).await;
    }
    let (raw, addr) =
        ip_target(p).ok_or_else(|| std::io::Error::other("no usable connect string"))?;
    let login = logins
        .get(&p.call.to_uppercase())
        .or_else(|| logins.get(&p.call))
        .ok_or_else(|| std::io::Error::other("no login for this partner in the secrets file"))?;
    // The partner's own source, else [forward]'s. Never another: a call that
    // can't be made from it fails.
    let stream = open(&addr, p.source.or(round.source)).await?;
    if raw {
        call_raw(fwd, p, stream, &addr, login).await
    } else {
        call(fwd, p, stream, &addr, login).await
    }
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

/// `telnet host:port` (or JNOS's `telnet host port`), or `tcp host:port`, a
/// plain TCP connection: whether it's plain, and the address. The port is 23
/// if none is given. Other kinds (`netrom ...`) aren't served here, and
/// neither is anything after the port (F116: `host port` used to become one
/// host name).
fn ip_target(p: &Partner) -> Option<(bool, String)> {
    let c = p.connect.as_deref()?.trim();
    let (kind, rest) = c.split_once(char::is_whitespace)?;
    let raw = match kind.to_ascii_lowercase().as_str() {
        "telnet" => false,
        "tcp" => true,
        _ => return None,
    };
    let words: Vec<&str> = rest.split_whitespace().collect();
    let addr = match words[..] {
        [host] if host.contains(':') => host.to_string(),
        [host] => format!("{host}:23"),
        [host, port] if !host.contains(':') && port.parse::<u16>().is_ok() => {
            format!("{host}:{port}")
        }
        _ => return None,
    };
    Some((raw, addr))
}

/// How the scheduler reaches `p`, for `check-config`: `Ok` with a
/// description, or `Err` with what's wrong. `login` is whether the secrets
/// file has a login for it; `node` whether `[netrom]` is configured;
/// `source` is `[forward] source`.
pub fn describe_connect(
    p: &Partner,
    login: bool,
    node: bool,
    source: Option<std::net::IpAddr>,
) -> Result<String, String> {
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
    if let Some((raw, addr)) = ip_target(p) {
        let how = match (raw, p.b1_over_telnet) {
            (true, _) => "plain TCP (B1 possible)",
            (false, true) => "telnet, B1 with 0xFF doubled (FBB's way)",
            (false, false) => "telnet",
        };
        let from = p.source.or(source).map(|s| format!(", from {s}")).unwrap_or_default();
        return if login {
            Ok(format!("{how} to {addr}{from}"))
        } else {
            Err(format!(
                "connect = {c:?}, but the secrets file has no [forward.{}] login",
                p.call.to_uppercase()
            ))
        };
    }
    Err(format!(
        "connect = {c:?} isn't understood: use \"telnet host:port\", \"tcp host:port\" or \"netrom CALL-n\""
    ))
}

/// Connects to a partner at `addr`, from `source` if `[forward] source` is
/// set, within a minute.
async fn open(addr: &str, source: Option<std::net::IpAddr>) -> std::io::Result<TcpStream> {
    let stream = tokio::time::timeout(Duration::from_secs(60), ferrite_net::connect(addr, source))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn call(
    fwd: &Forwarder,
    p: &Partner,
    stream: TcpStream,
    addr: &str,
    login: &ForwardLogin,
) -> std::io::Result<ferrite_fwd::Summary> {
    let mut t = TelnetTerminal::new(stream, format!("forward {addr}"));
    log_in(&mut t, login).await?;
    if p.b1_over_telnet {
        t.allow_binary();
    }
    fwd.call(&mut t, &p.call.to_uppercase()).await
}

/// Calls `p` over a plain TCP connection: binary-clean, so B1 can run if the
/// partner offers it. Nothing prompts there (LinBPQ's FBB port says nothing
/// until it has a login), so the login and password go as lines at once,
/// then the partner's `after_login` lines (`BBS` for a LinBPQ node).
async fn call_raw(
    fwd: &Forwarder,
    p: &Partner,
    stream: TcpStream,
    addr: &str,
    login: &ForwardLogin,
) -> std::io::Result<ferrite_fwd::Summary> {
    let mut t = ferrite_telnet::RawTerminal::new(stream, format!("forward tcp {addr}"));
    t.write_text(&format!("{}\n", login.login)).await?;
    if let Some(pw) = &login.password {
        t.write_text(&format!("{pw}\n")).await?;
    }
    for line in &p.after_login {
        t.write_text(&format!("{line}\n")).await?;
    }
    fwd.call(&mut t, &p.call.to_uppercase()).await
}

/// Answers the partner's login prompts. JNOS asks `Password [6b2aaf5b] : `,
/// a challenge in brackets that a plain password also answers (observed
/// against JNOS 2.0r-rc); FBB asks `Callsign : ` and `Password : `, a space
/// before each colon (LinFBB 7.04 and 7.0.15); ferrite asks `Password: `.
async fn log_in(t: &mut TelnetTerminal<TcpStream>, login: &ForwardLogin) -> std::io::Result<()> {
    let closed = || std::io::Error::other("closed during login");
    prompt(t, &["login:", "callsign:", "callsign :"]).await?.ok_or_else(closed)?;
    t.write_text(&format!("{}\n", login.login)).await?;
    if let Some(pw) = &login.password {
        let which =
            prompt(t, &["password:", "password [", "password :"]).await?.ok_or_else(closed)?;
        if which == 1 {
            prompt(t, &["]:", "] :"]).await?.ok_or_else(closed)?;
        }
        t.write_text(&format!("{pw}\n")).await?;
    }
    Ok(())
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

/// How often expiry looks at the clock and its settings.
const EXPIRY_TICK: Duration = Duration::from_secs(30);

/// Whether expiry runs now (F131): once per UTC day, at or after `at`
/// (`(hour, minute)`), unless it already ran that day (`last_run`) or is
/// off. The settings are read afresh each time, so a reload of the time or
/// the age applies within a tick, from one consistent configuration:
/// - a time moved later than now waits for it; one moved earlier, past now,
///   runs at once if today's run hasn't happened;
/// - turned off (`bulletin_days = 0`), nothing runs; turned on again the
///   same day after `at`, it runs then;
/// - after downtime, or a clock jump forward, a day whose time has passed
///   and that hasn't run, runs once (catch-up); a jump back to a day that
///   already ran doesn't run it again;
/// - at midnight a new day begins.
pub fn expiry_due(
    cfg: &ferrite_config::Expire,
    now: &jiff::ZonedDateTime,
    last_run: Option<jiff::civil::Date>,
) -> bool {
    if cfg.bulletin_days == 0 {
        return false;
    }
    let today = now.date();
    if last_run.is_some_and(|d| d >= today) {
        return false;
    }
    // Checked when the config was loaded (F59).
    let (h, m) = cfg.time().unwrap_or((2, 15));
    now.time() >= jiff::civil::Time::constant(h, m, 0, 0)
}

/// Kills old bulletins once a day at `at` (`HH:MM` UTC); see [`expiry_due`].
pub async fn expiry(
    store: StoreHandle,
    settings: Live<ferrite_config::Expire>,
    mut stop: watch::Receiver<bool>,
) {
    let mut last_run: Option<jiff::civil::Date> = None;
    let mut tick = tokio::time::interval(EXPIRY_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.wait_for(|s| *s) => return,
        }
        let cfg = settings.get();
        let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
        if !expiry_due(&cfg, &now, last_run) {
            continue;
        }
        let days = cfg.bulletin_days;
        let cutoff = now.timestamp().as_second() - days as i64 * 86_400;
        match store.call(move |s| s.transaction(|tx| tx.expire_bulletins(cutoff))).await {
            Ok(Ok(n)) => {
                last_run = Some(now.date());
                tracing::info!(killed = n, days, "expiry: old bulletins killed");
            }
            // Tried again at the next tick.
            _ => {
                tracing::warn!("expiry failed");
                continue;
            }
        }
        // And, if asked for, what was killed long enough ago (F138).
        let purge_days = cfg.purge_after_days;
        if purge_days > 0 {
            let before = now.timestamp().as_second() - purge_days as i64 * 86_400;
            match store.call(move |s| s.transaction(|tx| tx.purge(before))).await {
                Ok(Ok(p)) => tracing::info!(
                    messages = p.messages,
                    bytes = p.raw_bytes,
                    days = purge_days,
                    "expiry: killed messages purged"
                ),
                _ => tracing::warn!("purge failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::expiry_due;

    /// A station for these tests: `call`, with `partners` (call, connect).
    fn forwarder(call: &str, partners: &[(&str, &str)]) -> super::Forwarder {
        let mut routes = String::new();
        for (p, connect) in partners {
            routes +=
                &format!("[[partner]]\ncall = '{p}'\nconnect = '{connect}'\nareas = ['tech']\n");
        }
        super::Forwarder {
            store: ferrite_store::StoreHandle::spawn(
                ferrite_store::Store::open_in_memory().unwrap(),
            ),
            routes: super::Live::new(ferrite_routing::Routes::parse("t", &routes).unwrap()),
            station: ferrite_routing::Station { callsign: call.parse().unwrap(), hosts: vec![] },
            hierarchy: format!("{call}.#NYC.NY.USA.NOAM"),
            hold_older_than: super::Live::new(None),
            sessions: Default::default(),
        }
    }

    /// A partner that logs us in and then never says another word.
    async fn silent_partner() -> std::net::SocketAddr {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"login: ").await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
            drop(s);
        });
        addr
    }

    /// A partner that logs us in and forwards, with ferrite's own code.
    async fn working_partner() -> std::net::SocketAddr {
        use ferrite_mailbox::Terminal;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let far = forwarder("Q3DEF", &[("Q1ABC", "telnet 192.0.2.1:23")]);
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let mut t = super::TelnetTerminal::new(s, "far");
            t.write_text("login: ").await.unwrap();
            t.read_line().await.unwrap();
            t.write_text("Password: ").await.unwrap();
            t.read_line().await.unwrap();
            t.write_text(&format!("{}\n>\n", ferrite_fwd::sid::ours())).await.unwrap();
            let sid = super::Sid::parse(&t.read_line().await.unwrap().unwrap()).unwrap();
            far.answer(&mut t, "Q1ABC", &sid).await.unwrap();
        });
        addr
    }

    /// A silent partner (Q2XYZ, listed first) and a working one (Q3DEF),
    /// called by one kick with `max_sessions`: the scheduler, its registry,
    /// the forwarder, and how to stop it.
    struct Two {
        fwd: std::sync::Arc<super::Forwarder>,
        registry: std::sync::Arc<crate::registry::Registry>,
        stop: tokio::sync::watch::Sender<bool>,
        running: tokio::task::JoinHandle<()>,
    }

    impl Two {
        fn result(&self, call: &str) -> Option<String> {
            let status = self.registry.status();
            status.partners.iter().find(|p| p.call == call).and_then(|p| p.last_result.clone())
        }

        /// Whether Q3DEF's session finished within `secs`.
        async fn working_done_within(&self, secs: u64) -> bool {
            tokio::time::timeout(std::time::Duration::from_secs(secs), async {
                while self.result("Q3DEF").is_none() {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok()
        }
    }

    async fn two_partners(max_sessions: usize, limit_secs: u64) -> Two {
        let (silent, working) = (silent_partner().await, working_partner().await);
        let fwd = std::sync::Arc::new(forwarder(
            "Q1ABC",
            &[("Q2XYZ", &format!("telnet {silent}")), ("Q3DEF", &format!("telnet {working}"))],
        ));
        let config: ferrite_config::Config =
            toml::from_str("[station]\ncallsign = 'Q1ABC'").unwrap();
        let login =
            |l: &str| ferrite_config::ForwardLogin { login: l.into(), password: Some("pw".into()) };
        let settings = crate::reload::ForwardSettings {
            generation: 0,
            partners: fwd.routes.get().partner.clone(),
            logins: [("Q2XYZ".to_string(), login("Q1ABC")), ("Q3DEF".to_string(), login("Q1ABC"))]
                .into(),
            interval: std::time::Duration::from_secs(3600),
            max_sessions,
            session_limit: std::time::Duration::from_secs(limit_secs),
            source: None,
        };
        let registry = std::sync::Arc::new(crate::registry::Registry::new("t".into(), &config));
        registry.set_forward_sessions(fwd.sessions.clone());
        let sched = super::Scheduler {
            fwd: fwd.clone(),
            node: None,
            settings: super::Live::new(settings),
            registry: registry.clone(),
            isolated: false,
        };
        let (kick, kicks) = tokio::sync::mpsc::channel(4);
        let (stop_tx, stop) = tokio::sync::watch::channel(false);
        let running = tokio::spawn(super::scheduler(sched, kicks, stop));
        kick.send(None).await.unwrap();
        Two { fwd, registry, stop: stop_tx, running }
    }

    /// A partner's `source` overrides `[forward] source`; a source that
    /// can't be used fails the call rather than going out from another
    /// address (192.0.2.1 isn't this host's).
    #[tokio::test(flavor = "multi_thread")]
    async fn the_partners_source_or_none_at_all() {
        let near = forwarder("Q1ABC", &[("Q3DEF", "telnet 127.0.0.1:1")]);
        let login =
            |l: &str| ferrite_config::ForwardLogin { login: l.into(), password: Some("pw".into()) };
        let round = |source: Option<std::net::IpAddr>| crate::reload::ForwardSettings {
            generation: 0,
            partners: vec![],
            logins: [("Q3DEF".to_string(), login("Q1ABC"))].into(),
            interval: std::time::Duration::from_secs(3600),
            max_sessions: 1,
            session_limit: std::time::Duration::from_secs(60),
            source,
        };
        let unusable: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let mut p = near.routes.get().partner[0].clone();
        p.connect = Some(format!("telnet {}", working_partner().await));

        let e = super::call_partner(&near, None, &p, &round(Some(unusable))).await.unwrap_err();
        assert!(e.to_string().contains("source 192.0.2.1"), "{e}");

        p.source = Some([127, 0, 0, 1].into());
        let s = super::call_partner(&near, None, &p, &round(Some(unusable))).await.unwrap();
        assert_eq!(s.sent, 0, "called from the partner's own source");

        p.connect = Some(format!("telnet {}", working_partner().await));
        p.source = Some(unusable);
        let e = super::call_partner(&near, None, &p, &round(None)).await.unwrap_err();
        assert!(
            e.to_string().contains("source 192.0.2.1"),
            "the partner's, though [forward] has none"
        );
    }

    /// Each partner's call is its own: one that logs in and then goes quiet
    /// doesn't hold up another, which finishes at once. Stopping ends the
    /// quiet one too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_silent_partner_holds_up_nobody_else() {
        let two = two_partners(4, 3600).await;
        assert!(two.working_done_within(10).await, "finished while the silent one waited");
        assert_eq!(two.result("Q3DEF").as_deref(), Some("sent 0, received 0"));
        assert_eq!(two.result("Q2XYZ"), None, "the silent one is still waiting");
        assert!(two.fwd.sessions.contains("Q2XYZ") && !two.fwd.sessions.contains("Q3DEF"));
        // status says which is in session now.
        let in_session = |call: &str| {
            two.registry.status().partners.iter().find(|p| p.call == call).unwrap().in_session
        };
        assert!(in_session("Q2XYZ") && !in_session("Q3DEF"));
        two.stop.send(true).unwrap();
        two.running.await.unwrap();
        assert!(!two.fwd.sessions.contains("Q2XYZ"), "stopping ended the silent call");
        assert!(!in_session("Q2XYZ"), "and status says so");
    }

    /// A session past its limit is ended and reported, and frees its slot.
    /// With one slot, both partners get their turn, in whichever order they
    /// took it: the silent one is cut at the limit, the working one done.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_past_its_limit_is_ended() {
        let two = two_partners(1, 1).await;
        let both = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while two.result("Q2XYZ").is_none() || two.result("Q3DEF").is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        });
        assert!(both.await.is_ok(), "both had a turn");
        assert_eq!(two.result("Q2XYZ").as_deref(), Some("failed: the session went past 1 second"));
        assert_eq!(two.result("Q3DEF").as_deref(), Some("sent 0, received 0"));
        assert!(two.fwd.sessions.list().is_empty());
        two.stop.send(true).unwrap();
        two.running.await.unwrap();
    }

    /// With one slot, never two sessions at once; the silent partner ends
    /// up holding it whichever went first (the working one finishes).
    #[tokio::test(flavor = "multi_thread")]
    async fn calls_beyond_max_sessions_wait_for_a_slot() {
        let two = two_partners(1, 3600).await;
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < until {
            assert!(two.fwd.sessions.list().len() <= 1, "{:?}", two.fwd.sessions.list());
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(two.fwd.sessions.list(), ["Q2XYZ"]);
        assert_eq!(two.result("Q2XYZ"), None, "the silent one still has the slot");
        two.stop.send(true).unwrap();
        two.running.await.unwrap();
    }

    /// `tcp host:port`: a plain TCP connection, as to LinBPQ's FBB port. The
    /// login, password and `after_login` lines go out at once (nothing
    /// prompts), our SID offers B1 because the connection is binary-clean,
    /// and a bulletin goes over B1 and arrives intact.
    #[tokio::test(flavor = "multi_thread")]
    async fn b1_over_plain_tcp() {
        use ferrite_mailbox::Terminal;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let far = std::sync::Arc::new(forwarder("Q3DEF", &[("Q1ABC", "telnet 192.0.2.1:23")]));
        let far2 = far.clone();
        let partner = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let mut t = ferrite_telnet::RawTerminal::new(s, "far");
            let mut first = Vec::new();
            for _ in 0..3 {
                first.push(t.read_line().await.unwrap().unwrap());
            }
            t.write_text(&format!("{}\n>\n", ferrite_fwd::sid::ours_for(true))).await.unwrap();
            let their_sid = t.read_line().await.unwrap().unwrap();
            let sid = super::Sid::parse(&their_sid).unwrap();
            let summary = far2.answer(&mut t, "Q1ABC", &sid).await.unwrap();
            (first, their_sid, summary)
        });
        let near = forwarder("Q1ABC", &[("Q3DEF", &format!("tcp {addr}"))]);
        post_tech(&near, b"Sent by B1 over a plain TCP connection.\r\n").await;
        let mut p = near.routes.get().partner[0].clone();
        p.after_login = vec!["BBS".into()];
        let login =
            ferrite_config::ForwardLogin { login: "Q1ABC".into(), password: Some("pw".into()) };
        let stream = super::open(&addr.to_string(), None).await.unwrap();
        let summary = super::call_raw(&near, &p, stream, &addr.to_string(), &login).await.unwrap();
        let (first, their_sid, far_summary) = partner.await.unwrap();
        assert_eq!(first, ["Q1ABC", "pw", "BBS"], "login, password, after_login");
        assert!(super::Sid::parse(&their_sid).unwrap().b1(), "B1 offered: {their_sid}");
        assert_eq!((summary.sent, far_summary.received), (1, 1));
        let body = first_in_tech(&far).await;
        assert!(String::from_utf8_lossy(&body).contains("Sent by B1 over a plain TCP connection."));
    }

    /// Posts a bulletin to tech@ww at `near`.
    async fn post_tech(near: &super::Forwarder, body: &'static [u8]) {
        let (routes, station) = (near.routes.get(), near.station.clone());
        near.store
            .call(move |s| {
                ferrite_mailbox::post(
                    s,
                    &routes,
                    &station,
                    &ferrite_mailbox::Post {
                        kind: ferrite_core::MessageType::Bulletin,
                        to: "tech@ww",
                        from: "q1abc@q1abc.#nyc.ny.usa.noam",
                        subject: "A test bulletin",
                        body,
                        bid: None,
                        origin: "test",
                        received_from: None,
                        raw: None,
                        received: None,
                        force_hold: None,
                        date_sent: None,
                    },
                )
            })
            .await
            .unwrap()
            .unwrap();
    }

    /// The first message filed in tech at `far`, as stored.
    async fn first_in_tech(far: &super::Forwarder) -> Vec<u8> {
        far.store
            .call(|s| {
                let a = s.area_id("tech")?.expect("filed in tech");
                Ok::<_, ferrite_store::StoreError>(s.read_message(a, 1, 0)?.unwrap().1.raw)
            })
            .await
            .unwrap()
            .unwrap()
    }

    /// `[telnet] listen_raw`: a partner calls in over plain TCP, sending its
    /// login and password at once (as ferrite does to LinBPQ's FBB port),
    /// through the mailbox's own login and SID, and the two agree on B1:
    /// ferrite calling ferrite, a bulletin whose compressed form holds 0xFF.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_partner_calls_in_over_plain_tcp() {
        let far = forwarder("Q3DEF", &[("Q1ABC", "telnet 192.0.2.1:23")]);
        far.store
            .call(|s| {
                s.transaction(|tx| {
                    let id = tx.upsert_user(&ferrite_store::UserRecord {
                        login: "Q1ABC".into(),
                        callsign: Some("Q1ABC".into()),
                        ..Default::default()
                    })?;
                    tx.set_roles(id, "user,bbs")?;
                    tx.set_password_hash(id, &ferrite_store::auth::hash_password("pw").unwrap())
                })
            })
            .await
            .unwrap()
            .unwrap();
        let cx = std::sync::Arc::new(ferrite_mailbox::Context::new(
            far.store.clone(),
            far.routes.get(),
            far.station.clone(),
            None,
            Default::default(),
        ));
        let far = std::sync::Arc::new(far);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answering = {
            let far = far.clone();
            tokio::spawn(async move {
                let (s, peer) = listener.accept().await.unwrap();
                crate::telnet::raw_session(s, peer, cx, far).await;
            })
        };
        let near = forwarder("Q1ABC", &[("Q3DEF", &format!("tcp {addr}"))]);
        let body: &'static [u8] = Box::leak(varied_text().into_boxed_slice());
        post_tech(&near, body).await;
        let p = near.routes.get().partner[0].clone();
        let login =
            ferrite_config::ForwardLogin { login: "Q1ABC".into(), password: Some("pw".into()) };
        let stream = super::open(&addr.to_string(), None).await.unwrap();
        let summary = super::call_raw(&near, &p, stream, &addr.to_string(), &login).await.unwrap();
        assert_eq!(summary.sent, 1);
        answering.await.unwrap();
        let stored = first_in_tech(&far).await;
        let text = String::from_utf8_lossy(&stored);
        assert!(text.contains("V 000 ") && text.contains("V 059 "), "all of it: {text}");
    }

    /// `b1_over_telnet`: B1 over telnet with 0xFF doubled, as to LinFBB's
    /// telnet port. The far end here is ferrite answering such a partner
    /// (as the session does when it logs in). The bulletin is long and
    /// varied enough that its compressed form holds 0xFF bytes, and CRs.
    #[tokio::test(flavor = "multi_thread")]
    async fn b1_over_telnet_fbbs_way() {
        use ferrite_mailbox::Terminal;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let far = std::sync::Arc::new(forwarder("Q4GHI", &[("Q1ABC", "telnet 192.0.2.1:23")]));
        let far2 = far.clone();
        let partner = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let mut t = super::TelnetTerminal::new(s, "far");
            t.write_text("Callsign : ").await.unwrap();
            t.read_line().await.unwrap();
            t.write_text("Password : ").await.unwrap();
            t.read_line().await.unwrap();
            assert!(t.allow_binary());
            t.write_text(&format!("{}\n>\n", ferrite_fwd::sid::ours_for(true))).await.unwrap();
            let their_sid = t.read_line().await.unwrap().unwrap();
            let sid = super::Sid::parse(&their_sid).unwrap();
            let summary = far2.answer(&mut t, "Q1ABC", &sid).await.unwrap();
            (their_sid, summary)
        });
        let near = forwarder("Q1ABC", &[("Q4GHI", &format!("telnet {addr}"))]);
        let body: &'static [u8] = Box::leak(varied_text().into_boxed_slice());
        post_tech(&near, body).await;
        let mut p = near.routes.get().partner[0].clone();
        p.b1_over_telnet = true;
        let login =
            ferrite_config::ForwardLogin { login: "Q1ABC".into(), password: Some("pw".into()) };
        // From the loopback address given as [forward] source.
        let stream = super::open(&addr.to_string(), Some([127, 0, 0, 1].into())).await.unwrap();
        let summary = super::call(&near, &p, stream, &addr.to_string(), &login).await.unwrap();
        let (their_sid, far_summary) = partner.await.unwrap();
        assert!(super::Sid::parse(&their_sid).unwrap().b1(), "B1 offered: {their_sid}");
        assert_eq!((summary.sent, far_summary.received), (1, 1));
        let stored = first_in_tech(&far).await;
        let text = String::from_utf8_lossy(&stored);
        assert!(text.contains("V 000 ") && text.contains("V 059 "), "all of it: {text}");
        let compressed = ferrite_fwd::fbb::encode_message("A test bulletin", body);
        assert!(compressed.contains(&0xFF) && compressed.contains(&b'\r'), "a real test");
    }

    /// 60 lines of hex, different on each line: compresses poorly.
    fn varied_text() -> Vec<u8> {
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut out = Vec::new();
        for i in 0..60 {
            let mut line = format!("V {i:03} ");
            for _ in 0..8 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                line += &format!("{x:016x}");
            }
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out
    }

    /// The login LinFBB 7.04 asks for over telnet, byte for byte as seen:
    /// `Callsign : ` and `Password : `, a space before each colon.
    #[tokio::test]
    async fn logs_in_to_fbb_over_telnet() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fbb = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            w.write_all(b"\xff\xfc\x01Q4GHI test BBS (LinFBB).\r\nCallsign : ").await.unwrap();
            let mut call = String::new();
            r.read_line(&mut call).await.unwrap();
            w.write_all(b"Password : ").await.unwrap();
            let mut pw = String::new();
            r.read_line(&mut pw).await.unwrap();
            (call, pw)
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut t = super::TelnetTerminal::new(stream, "test");
        let login = ferrite_config::ForwardLogin {
            login: "Q1ABC".into(),
            password: Some("FWDFROMFERRI".into()),
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), super::log_in(&mut t, &login))
            .await
            .expect("answers FBB's prompts")
            .unwrap();
        let (call, pw) = fbb.await.unwrap();
        assert_eq!((call.trim(), pw.trim()), ("Q1ABC", "FWDFROMFERRI"));
    }

    /// The login JNOS 2.0r-rc asks for over telnet, byte for byte as seen:
    /// the password prompt carries a challenge in brackets, then offers to
    /// echo. The plain password goes after the whole prompt.
    #[tokio::test]
    async fn logs_in_to_jnos_over_telnet() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let jnos = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            w.write_all(b"\r\nJNOS (q2xyz.example.org)\r\n\r\nlogin: ").await.unwrap();
            let mut call = String::new();
            r.read_line(&mut call).await.unwrap();
            w.write_all(b"Password [6b2aaf5b] : \xff\xfb\x01").await.unwrap();
            let mut pw = Vec::new();
            r.read_until(b'\n', &mut pw).await.unwrap();
            // Telnet answers to the echo offer may come first.
            let pw: Vec<u8> = pw.into_iter().filter(|b| *b < 0xf0).collect();
            (call, String::from_utf8_lossy(&pw).into_owned())
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut t = super::TelnetTerminal::new(stream, "test");
        let login = ferrite_config::ForwardLogin {
            login: "Q1ABC".into(),
            password: Some("fwd-to-jnos".into()),
        };
        super::log_in(&mut t, &login).await.unwrap();
        let (call, pw) = jnos.await.unwrap();
        assert_eq!(call.trim(), "Q1ABC");
        assert_eq!(pw.trim_matches(|c: char| c.is_control() || c == ' '), "fwd-to-jnos");
    }

    fn at(day: i8, h: i8, m: i8) -> jiff::ZonedDateTime {
        jiff::civil::date(2026, 12, day)
            .at(h, m, 0, 0)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
    }

    fn cfg(at: &str, days: u64) -> ferrite_config::Expire {
        ferrite_config::Expire { bulletin_days: days, at: at.into(), purge_after_days: 0 }
    }

    /// F131: once per UTC day at or after `at`, from the settings as they
    /// are at each check.
    #[test]
    fn expiry_runs_once_a_day_from_current_settings() {
        let d21 = Some(jiff::civil::date(2026, 12, 21));
        let d20 = Some(jiff::civil::date(2026, 12, 20));
        let cases = [
            // Not yet, then at the time, then not again that day.
            ("before 02:15", cfg("02:15", 30), at(21, 2, 14), d20, false),
            ("at 02:15", cfg("02:15", 30), at(21, 2, 15), d20, true),
            ("ran today", cfg("02:15", 30), at(21, 9, 0), d21, false),
            // A reload moving the time later than now waits for it.
            ("moved to 22:00, at 02:15", cfg("22:00", 7), at(21, 2, 15), d20, false),
            ("moved to 22:00, at 22:00", cfg("22:00", 7), at(21, 22, 0), d20, true),
            // Moved earlier, past now, on a day that hasn't run: at once.
            ("moved to 01:00, at 02:00", cfg("01:00", 30), at(21, 2, 0), d20, true),
            // Off while asleep: nothing; back on after the time: runs.
            ("turned off", cfg("02:15", 0), at(21, 3, 0), d20, false),
            ("turned on again", cfg("02:15", 30), at(21, 3, 0), d20, true),
            // Midnight starts a new day.
            ("just before midnight, ran", cfg("23:59", 30), at(21, 23, 59), d21, false),
            ("new day, before the time", cfg("23:59", 30), at(22, 0, 0), d21, false),
            ("new day, at the time", cfg("23:59", 30), at(22, 23, 59), d21, true),
            // Downtime: a day that never ran catches up once; a clock set
            // back to a day that ran doesn't run it again.
            ("first start, after the time", cfg("02:15", 30), at(21, 12, 0), None, true),
            ("clock set back a day", cfg("02:15", 30), at(20, 12, 0), d21, false),
        ];
        for (name, c, now, last, want) in cases {
            assert_eq!(expiry_due(&c, &now, last), want, "{name}");
        }
    }
}
