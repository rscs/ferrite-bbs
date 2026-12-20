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
    /// Forwarding and network links. None exist until milestone M6.
    pub links: Vec<serde_json::Value>,
    /// User sessions. None exist until milestone M4.
    pub sessions: Vec<serde_json::Value>,
}

#[derive(Debug)]
pub struct Registry {
    started_at: jiff::Timestamp,
    started: Instant,
    config_path: String,
    config: serde_json::Value,
    listeners: RwLock<Vec<ListenerInfo>>,
}

impl Registry {
    pub fn new(config_path: String, config: &Config) -> Self {
        Self {
            started_at: jiff::Timestamp::now(),
            started: Instant::now(),
            config_path,
            config: serde_json::to_value(config).unwrap_or(serde_json::Value::Null),
            listeners: RwLock::new(Vec::new()),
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
            links: Vec::new(),
            sessions: Vec::new(),
        }
    }
}
