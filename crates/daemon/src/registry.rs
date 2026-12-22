//! What the daemon is running right now: listeners, links, and sessions.
//!
//! Every service registers its listeners here when it starts, or when it fails to.
//! `status` and (later) `/health` read from it, so nothing is listening without
//! being visible (review lesson: listeners were invisible in JNOS).

use std::sync::{Arc, RwLock};
use std::time::Instant;

use ferrite_config::Config;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerInfo {
    /// The service, for example `admin` or `telnet`.
    pub name: String,
    /// The transport, for example `unix`, `pipe`, or `tcp`.
    pub transport: String,
    /// Where it listens: an address and port, a socket path, or a pipe name.
    pub address: String,
    pub state: ListenerState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum ListenerState {
    /// Configured, not bound yet.
    Starting,
    Listening,
    /// Stopped because the daemon asked it to.
    Stopped,
    Failed {
        error: String,
    },
    /// A state this program doesn't know, from a newer daemon (A36.2): read
    /// rather than refused, and never counted as listening.
    #[serde(other)]
    Unknown,
}

/// The status report returned by the admin `status` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub version: String,
    /// The build: version, git revision, compiler, target (F137).
    #[serde(default)]
    pub build: String,
    pub pid: u32,
    pub started_at: jiff::Timestamp,
    pub uptime_seconds: u64,
    pub config_path: String,
    /// The configuration in effect, after defaults and path resolution: what
    /// the daemon started with, plus what reloads applied live. Secrets are
    /// not part of it.
    pub config: serde_json::Value,
    /// The configuration as the files now say, when it differs from what's in
    /// effect in a way that waits for a restart (see `pending_restart`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed: Option<serde_json::Value>,
    /// Every configured listener has started, and none failed: the station
    /// is serving (F61). Running isn't enough to be ready.
    #[serde(default)]
    pub ready: bool,
    /// When the configuration was last reloaded, if it has been.
    #[serde(default)]
    pub reloaded_at: Option<jiff::Timestamp>,
    /// Changed sections that wait for a restart.
    #[serde(default)]
    pub pending_restart: Vec<String>,
    /// How many reloads have been applied (0 at startup).
    #[serde(default)]
    pub config_generation: u64,
    /// The generation the last forwarding round used.
    #[serde(default)]
    pub forward_generation: Option<u64>,
    /// Every list defaults to empty, so a daemon that sends fewer of them
    /// still reads (A36.2).
    #[serde(default)]
    pub listeners: Vec<ListenerInfo>,
    /// AX.25 links to NET/ROM neighbors.
    #[serde(default)]
    pub links: Vec<LinkInfo>,
    /// Forwarding partners.
    #[serde(default)]
    pub partners: Vec<PartnerInfo>,
    /// When the partners' queue counts were last read.
    #[serde(default)]
    pub partners_refreshed_at: Option<jiff::Timestamp>,
    /// Why the last read failed, if it did: the counts shown are older.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partners_error: Option<String>,
    /// Connections in progress.
    #[serde(default)]
    pub sessions: Vec<SessionInfo>,
    /// Places for connections: the overall limit first, then each service's,
    /// then HTTPS handshakes; with what's in use and what was turned away
    /// (F124).
    #[serde(default)]
    pub capacity: Vec<ferrite_core::admission::AdmissionStats>,
    /// The store worker's queue (F123).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<StoreQueue>,
    /// Background workers that ended while the daemon was serving (A34.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stopped_workers: Vec<StoppedWorker>,
}

/// A background worker that ended before shutdown: which, how, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoppedWorker {
    pub name: String,
    pub how: String,
    pub at: jiff::Timestamp,
}

/// The store worker's queue, for `status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreQueue {
    pub capacity: usize,
    pub queued: usize,
    pub running_ms: Option<u64>,
    pub max_wait_ms: u64,
    pub skipped: u64,
    pub refused: u64,
}

/// An AX.25 link to a neighbor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkInfo {
    pub port: String,
    pub neighbor: String,
    pub state: String,
    /// Bytes sent but not yet acknowledged, or waiting to go.
    pub backlog: usize,
    /// NET/ROM circuits open on this node.
    pub circuits: usize,
}

/// A forwarding partner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerInfo {
    pub call: String,
    pub connect: String,
    /// Messages waiting to go.
    pub queued: i64,
    pub last_session: Option<jiff::Timestamp>,
    pub last_result: Option<String>,
    /// In a forwarding session with us now, either way (called or calling).
    /// Absent from an older daemon's answer: not shown.
    #[serde(default)]
    pub in_session: bool,
}

/// Ways to prod running services from the admin socket.
#[derive(Default)]
struct Controls {
    kick: Option<tokio::sync::mpsc::Sender<Option<String>>>,
    broadcast: Option<tokio::sync::mpsc::Sender<()>>,
    reload: Option<ReloadHook>,
}

/// Reloads the configuration, returning what it did or why it couldn't.
pub type ReloadHook = std::sync::Arc<dyn Fn() -> Result<String, String> + Send + Sync>;

impl std::fmt::Debug for Controls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Controls")
            .field("kick", &self.kick.is_some())
            .field("broadcast", &self.broadcast.is_some())
            .field("reload", &self.reload.is_some())
            .finish()
    }
}

/// A connection in progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: u64,
    /// The service, for example `telnet`.
    pub service: String,
    pub peer: String,
    pub since: jiff::Timestamp,
}

/// The reload fields must be read and published as a single generation.
#[derive(Debug, Clone, Default)]
struct ConfigStatus {
    effective: serde_json::Value,
    proposed: Option<serde_json::Value>,
    reloaded_at: Option<jiff::Timestamp>,
    pending_restart: Vec<String>,
    generation: u64,
}

#[derive(Debug)]
pub struct Registry {
    started_at: jiff::Timestamp,
    started: Instant,
    config_path: String,
    config: RwLock<ConfigStatus>,
    forward_generation: RwLock<Option<u64>>,
    /// Startup has spawned everything it starts.
    started_all: std::sync::atomic::AtomicBool,
    /// The routing rules in use, for checking partner names (F63).
    routes: RwLock<Option<ferrite_core::Live<ferrite_routing::Routes>>>,
    /// The store, whose worker must be running to be ready (F85).
    store: RwLock<Option<ferrite_store::StoreHandle>>,
    /// The last partner count refresh: when it last worked, and the error
    /// if the latest failed (F105).
    partners_refresh: RwLock<(Option<jiff::Timestamp>, Option<String>)>,
    listeners: RwLock<Vec<ListenerInfo>>,
    sessions: RwLock<std::collections::BTreeMap<u64, SessionInfo>>,
    next_session: std::sync::atomic::AtomicU64,
    links: RwLock<Vec<LinkInfo>>,
    partners: RwLock<std::collections::BTreeMap<String, PartnerInfo>>,
    /// Which partners are in session now, from the forwarder.
    forward_sessions: RwLock<Option<ferrite_fwd::Sessions>>,
    controls: std::sync::Mutex<Controls>,
    isolated: bool,
    /// Workers that ended while serving (A34.2).
    stopped_workers: RwLock<Vec<StoppedWorker>>,
    /// Every listener's connections together (F124).
    connections: Arc<ferrite_core::admission::Admission>,
    /// Each service's places, made on first use, inside `connections`.
    services: std::sync::Mutex<
        std::collections::BTreeMap<String, Arc<ferrite_core::admission::Admission>>,
    >,
    per_service: usize,
    /// HTTPS handshakes in progress.
    handshakes: Arc<ferrite_core::admission::Admission>,
}

impl Registry {
    pub fn new(config_path: String, config: &Config) -> Self {
        Self {
            started_at: jiff::Timestamp::now(),
            started: Instant::now(),
            config_path,
            config: RwLock::new(ConfigStatus {
                effective: serde_json::to_value(config).unwrap_or(serde_json::Value::Null),
                ..Default::default()
            }),
            forward_generation: RwLock::new(None),
            started_all: std::sync::atomic::AtomicBool::new(false),
            routes: RwLock::new(None),
            store: RwLock::new(None),
            partners_refresh: RwLock::new((None, None)),
            listeners: RwLock::new(Vec::new()),
            sessions: RwLock::new(std::collections::BTreeMap::new()),
            next_session: std::sync::atomic::AtomicU64::new(1),
            links: RwLock::new(Vec::new()),
            partners: RwLock::new(std::collections::BTreeMap::new()),
            forward_sessions: RwLock::new(None),
            controls: std::sync::Mutex::new(Controls::default()),
            isolated: config.station.isolated,
            stopped_workers: RwLock::new(Vec::new()),
            connections: ferrite_core::admission::Admission::new(
                "connections",
                config.limits.connections,
            ),
            services: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            per_service: config.limits.per_service,
            handshakes: ferrite_core::admission::Admission::new(
                "https handshakes",
                config.limits.handshakes,
            ),
        }
    }

    /// The places for `service`'s connections (every address it listens
    /// on), inside the overall limit.
    pub fn admission(&self, service: &str) -> Arc<ferrite_core::admission::Admission> {
        self.services
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(service.to_string())
            .or_insert_with(|| self.connections.child(service, self.per_service))
            .clone()
    }

    /// The places for HTTPS handshakes in progress.
    pub fn handshakes(&self) -> Arc<ferrite_core::admission::Admission> {
        self.handshakes.clone()
    }

    /// Records a listener's state, replacing any earlier entry with the same name
    /// and address.
    pub fn set_listener(&self, info: ListenerInfo) {
        let mut listeners = self.listeners.write().unwrap_or_else(|e| e.into_inner());
        match listeners.iter_mut().find(|l| l.name == info.name && l.address == info.address) {
            Some(existing) => *existing = info,
            None => listeners.push(info),
        }
    }

    /// Records a new connection and returns a guard that removes it when dropped.
    pub fn session(self: &std::sync::Arc<Self>, service: &str, peer: &str) -> SessionGuard {
        let id = self.next_session.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let info = SessionInfo {
            id,
            service: service.to_string(),
            peer: peer.to_string(),
            since: jiff::Timestamp::now(),
        };
        self.sessions.write().unwrap_or_else(|e| e.into_inner()).insert(id, info);
        SessionGuard { registry: self.clone(), id }
    }

    pub fn set_links(&self, links: Vec<LinkInfo>) {
        *self.links.write().unwrap_or_else(|e| e.into_inner()) = links;
    }

    /// Updates (creating if needed) a partner's entry.
    pub fn update_partner(&self, call: &str, f: impl FnOnce(&mut PartnerInfo)) {
        let mut partners = self.partners.write().unwrap_or_else(|e| e.into_inner());
        let info = partners
            .entry(call.to_string())
            .or_insert_with(|| PartnerInfo { call: call.to_string(), ..Default::default() });
        f(info);
    }

    pub fn set_kick(&self, tx: tokio::sync::mpsc::Sender<Option<String>>) {
        self.controls.lock().unwrap_or_else(|e| e.into_inner()).kick = Some(tx);
    }

    pub fn set_reload(&self, hook: ReloadHook) {
        self.controls.lock().unwrap_or_else(|e| e.into_inner()).reload = Some(hook);
    }

    /// Reloads the configuration (the admin `reload` request).
    pub fn reload(&self) -> Result<String, String> {
        let hook = self.controls.lock().unwrap_or_else(|e| e.into_inner()).reload.clone();
        hook.ok_or_else(|| "reloading isn't available".to_string())?()
    }

    /// Records a reload: the configuration now in effect (startup values,
    /// with what applied live), the files' version if it differs in a way
    /// that waits for a restart, and what waits (F56, F57).
    pub fn reloaded(
        &self,
        effective: serde_json::Value,
        proposed: Option<serde_json::Value>,
        pending_restart: Vec<String>,
        generation: u64,
    ) {
        let snapshot = ConfigStatus {
            effective,
            proposed,
            reloaded_at: Some(jiff::Timestamp::now()),
            pending_restart,
            generation,
        };
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = snapshot;
    }

    /// The configuration generation a forwarding round used.
    pub fn forward_round(&self, generation: u64) {
        *self.forward_generation.write().unwrap_or_else(|e| e.into_inner()) = Some(generation);
    }

    /// The routing rules partner names are checked against.
    pub fn set_routes(&self, routes: ferrite_core::Live<ferrite_routing::Routes>) {
        *self.routes.write().unwrap_or_else(|e| e.into_inner()) = Some(routes);
    }

    /// Keeps the partner list to those `partners` names, adding new ones.
    pub fn reconcile_partners(&self, partners: &[ferrite_routing::Partner]) {
        let mut known = self.partners.write().unwrap_or_else(|e| e.into_inner());
        known.retain(|call, _| partners.iter().any(|p| p.call.eq_ignore_ascii_case(call)));
        for p in partners {
            let call = p.call.to_uppercase();
            known.entry(call.clone()).or_insert_with(|| PartnerInfo {
                call,
                connect: p.connect.clone().unwrap_or_default(),
                ..Default::default()
            });
        }
    }

    /// Records how the latest partner count refresh went.
    pub fn partners_refreshed(&self, result: Result<(), String>) {
        let mut r = self.partners_refresh.write().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok(()) => *r = (Some(jiff::Timestamp::now()), None),
            Err(e) => r.1 = Some(e),
        }
    }

    /// The store readiness depends on.
    /// Where `status` learns which partners are in session now.
    pub fn set_forward_sessions(&self, sessions: ferrite_fwd::Sessions) {
        *self.forward_sessions.write().unwrap_or_else(|e| e.into_inner()) = Some(sessions);
    }

    pub fn set_store(&self, store: ferrite_store::StoreHandle) {
        *self.store.write().unwrap_or_else(|e| e.into_inner()) = Some(store);
    }

    /// Whether the store worker is running (true if there's none to check).
    pub fn store_alive(&self) -> bool {
        self.store.read().unwrap_or_else(|e| e.into_inner()).as_ref().is_none_or(|s| s.is_alive())
    }

    /// Startup has spawned every listener and worker it starts.
    pub fn startup_done(&self) {
        self.started_all.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Serving: startup is done, the store worker is running, and every
    /// listener is listening (none still starting, none failed). Reads no
    /// database, so a busy store doesn't slow it.
    /// A background worker ended while the daemon was serving: recorded for
    /// status, and the daemon is no longer ready (A34.2).
    pub fn worker_stopped(&self, name: &str, how: &str) {
        self.stopped_workers.write().unwrap_or_else(|e| e.into_inner()).push(StoppedWorker {
            name: name.into(),
            how: how.into(),
            at: jiff::Timestamp::now(),
        });
    }

    /// Ready: startup is done, the store and every background worker are
    /// running (a stopped one means a configured feature has silently
    /// stopped), and every listener is up.
    pub fn ready(&self) -> bool {
        self.started_all.load(std::sync::atomic::Ordering::SeqCst)
            && self.store_alive()
            && self.stopped_workers.read().unwrap_or_else(|e| e.into_inner()).is_empty()
            && self
                .listeners
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .all(|l| l.state == ListenerState::Listening)
    }

    /// Connections in progress.
    pub fn open_sessions(&self) -> usize {
        self.sessions.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn set_broadcast(&self, tx: tokio::sync::mpsc::Sender<()>) {
        self.controls.lock().unwrap_or_else(|e| e.into_inner()).broadcast = Some(tx);
    }

    /// Asks the scheduler to forward now: to one partner, or all.
    pub fn kick(&self, partner: Option<String>) -> Result<(), String> {
        if self.isolated {
            return Err(
                "this station is isolated ([station] isolated = true): it doesn't call partners"
                    .into(),
            );
        }
        if let Some(p) = &partner {
            // The rules as they are now, not the last round's list (F63).
            let routes = self.routes.read().unwrap_or_else(|e| e.into_inner()).clone();
            let known = match routes {
                Some(r) => r.get().partner.iter().any(|x| x.call.eq_ignore_ascii_case(p)),
                None => self
                    .partners
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&p.to_ascii_uppercase()),
            };
            if !known {
                return Err(format!("no forwarding partner {}", p.to_ascii_uppercase()));
            }
        }
        let tx = self.controls.lock().unwrap_or_else(|e| e.into_inner()).kick.clone();
        let tx = tx.ok_or("forwarding isn't running")?;
        // Full: busy, and a retry will do. Closed: the scheduler has gone,
        // and no retry will bring it back (A34.2).
        tx.try_send(partner).map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => {
                "the scheduler is busy; try again".to_string()
            }
            tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                "the forwarding scheduler has stopped; see `ferrite-bbs status`".to_string()
            }
        })
    }

    /// Asks the NET/ROM node to send NODES now.
    pub fn broadcast(&self) -> Result<(), &'static str> {
        let tx = self.controls.lock().unwrap_or_else(|e| e.into_inner()).broadcast.clone();
        tx.ok_or("no NET/ROM node is running")?.try_send(()).map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => "the node is busy; try again",
            tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                "the NET/ROM node has stopped; see `ferrite-bbs status`"
            }
        })
    }

    pub fn status(&self) -> StatusReport {
        let listeners = self.listeners.read().unwrap_or_else(|e| e.into_inner()).clone();
        let mut capacity = vec![self.connections.stats()];
        capacity.extend(
            self.services.lock().unwrap_or_else(|e| e.into_inner()).values().map(|a| a.stats()),
        );
        capacity.push(self.handshakes.stats());
        let store = self.store.read().unwrap_or_else(|e| e.into_inner()).as_ref().map(|h| {
            let s = h.stats();
            StoreQueue {
                capacity: s.capacity,
                queued: s.queued,
                running_ms: s.running_ms,
                max_wait_ms: s.max_wait_ms,
                skipped: s.skipped,
                refused: s.refused,
            }
        });
        let config = self.config.read().unwrap_or_else(|e| e.into_inner()).clone();
        StatusReport {
            version: env!("CARGO_PKG_VERSION").to_string(),
            build: crate::BUILD.to_string(),
            pid: std::process::id(),
            started_at: self.started_at,
            uptime_seconds: self.started.elapsed().as_secs(),
            config_path: self.config_path.clone(),
            config: config.effective,
            proposed: config.proposed,
            ready: self.ready(),
            reloaded_at: config.reloaded_at,
            pending_restart: config.pending_restart,
            config_generation: config.generation,
            forward_generation: *self.forward_generation.read().unwrap_or_else(|e| e.into_inner()),
            listeners,
            links: self.links.read().unwrap_or_else(|e| e.into_inner()).clone(),
            partners: {
                let in_session = self.forward_sessions.read().unwrap_or_else(|e| e.into_inner());
                self.partners
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .values()
                    .map(|p| PartnerInfo {
                        in_session: in_session.as_ref().is_some_and(|s| s.contains(&p.call)),
                        ..p.clone()
                    })
                    .collect()
            },
            partners_refreshed_at: self
                .partners_refresh
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .0,
            partners_error: self
                .partners_refresh
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .1
                .clone(),
            sessions: self
                .sessions
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect(),
            capacity,
            store,
            stopped_workers: self.stopped_workers.read().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }
}

/// Removes its session from the registry when dropped.
#[derive(Debug)]
pub struct SessionGuard {
    registry: std::sync::Arc<Registry>,
    id: u64,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.registry.sessions.write().unwrap_or_else(|e| e.into_inner()).remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Registry {
        let config: Config = toml::from_str("[station]\ncallsign = 'Q1ABC'").unwrap();
        Registry::new("test".into(), &config)
    }

    /// F85: ready needs the store worker running; a busy store doesn't make
    /// the check wait.
    #[test]
    fn ready_needs_the_store() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let r = registry();
        let store =
            ferrite_store::StoreHandle::spawn(ferrite_store::Store::open_in_memory().unwrap());
        r.set_store(store.clone());
        r.startup_done();
        assert!(r.ready());
        // A slow job: the check doesn't wait for it.
        let slow = store.clone();
        let busy = rt.spawn(async move {
            slow.read(|_| std::thread::sleep(std::time::Duration::from_millis(500))).await
        });
        let t = Instant::now();
        assert!(r.ready());
        assert!(t.elapsed() < std::time::Duration::from_millis(100));
        rt.block_on(busy).unwrap().unwrap();
        store.shutdown();
        for _ in 0..100 {
            if !store.is_alive() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!r.ready(), "the store worker has ended");
    }
}
