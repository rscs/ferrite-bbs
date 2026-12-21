//! What the daemon is running right now: listeners, links, and sessions.
//!
//! Every service registers its listeners here when it starts, or when it fails to.
//! `status` and (later) `/health` read from it, so nothing is listening without
//! being visible (review lesson: listeners were invisible in JNOS).

use std::sync::RwLock;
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
    Listening,
    Failed { error: String },
}

/// The status report returned by the admin `status` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub version: String,
    pub pid: u32,
    pub started_at: jiff::Timestamp,
    pub uptime_seconds: u64,
    pub config_path: String,
    /// The configuration in effect, after defaults and path resolution. Secrets
    /// are not part of it.
    pub config: serde_json::Value,
    pub listeners: Vec<ListenerInfo>,
    /// AX.25 links to NET/ROM neighbors.
    pub links: Vec<LinkInfo>,
    /// Forwarding partners.
    #[serde(default)]
    pub partners: Vec<PartnerInfo>,
    /// Connections in progress.
    pub sessions: Vec<SessionInfo>,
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
}

/// Ways to prod running services from the admin socket.
#[derive(Debug, Default)]
struct Controls {
    kick: Option<tokio::sync::mpsc::Sender<Option<String>>>,
    broadcast: Option<tokio::sync::mpsc::Sender<()>>,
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

#[derive(Debug)]
pub struct Registry {
    started_at: jiff::Timestamp,
    started: Instant,
    config_path: String,
    config: serde_json::Value,
    listeners: RwLock<Vec<ListenerInfo>>,
    sessions: RwLock<std::collections::BTreeMap<u64, SessionInfo>>,
    next_session: std::sync::atomic::AtomicU64,
    links: RwLock<Vec<LinkInfo>>,
    partners: RwLock<std::collections::BTreeMap<String, PartnerInfo>>,
    controls: std::sync::Mutex<Controls>,
    isolated: bool,
}

impl Registry {
    pub fn new(config_path: String, config: &Config) -> Self {
        Self {
            started_at: jiff::Timestamp::now(),
            started: Instant::now(),
            config_path,
            config: serde_json::to_value(config).unwrap_or(serde_json::Value::Null),
            listeners: RwLock::new(Vec::new()),
            sessions: RwLock::new(std::collections::BTreeMap::new()),
            next_session: std::sync::atomic::AtomicU64::new(1),
            links: RwLock::new(Vec::new()),
            partners: RwLock::new(std::collections::BTreeMap::new()),
            controls: std::sync::Mutex::new(Controls::default()),
            isolated: config.station.isolated,
        }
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
            let known = self
                .partners
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&p.to_ascii_uppercase());
            if !known {
                return Err(format!("no forwarding partner {}", p.to_ascii_uppercase()));
            }
        }
        let tx = self.controls.lock().unwrap_or_else(|e| e.into_inner()).kick.clone();
        let tx = tx.ok_or("forwarding isn't running")?;
        tx.try_send(partner).map_err(|_| "the scheduler is busy; try again".to_string())
    }

    /// Asks the NET/ROM node to send NODES now.
    pub fn broadcast(&self) -> Result<(), &'static str> {
        let tx = self.controls.lock().unwrap_or_else(|e| e.into_inner()).broadcast.clone();
        tx.ok_or("no NET/ROM node is running")?
            .try_send(())
            .map_err(|_| "the node is busy; try again")
    }

    pub fn status(&self) -> StatusReport {
        let listeners = self.listeners.read().unwrap_or_else(|e| e.into_inner()).clone();
        StatusReport {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            started_at: self.started_at,
            uptime_seconds: self.started.elapsed().as_secs(),
            config_path: self.config_path.clone(),
            config: self.config.clone(),
            listeners,
            links: self.links.read().unwrap_or_else(|e| e.into_inner()).clone(),
            partners: self
                .partners
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect(),
            sessions: self
                .sessions
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect(),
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
