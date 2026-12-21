//! Reloading the configuration without a restart: SIGHUP (`systemctl
//! reload`) or `ferrite-bbs reload`.
//!
//! The new files are checked first, as `check-config` does; if anything is
//! wrong, the running configuration stays and the error is reported. Then:
//! - live: `routes.toml`, the forwarding logins in the secrets file,
//!   `[forward]`, `[expire]`, `[mailbox]`, `[access]`, and every listener's
//!   `permit` list. Work already under way finishes with what it started
//!   with; the next message, round, or connection gets the new settings.
//! - everything else (listeners, ports, AXIP, NET/ROM, convers, APRS, TLS
//!   files, paths, logging) needs a restart: the reload says which, and leaves
//!   them as they are.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferrite_config::{Cidr, Config, ForwardLogin, Secrets};
use ferrite_core::Live;
use ferrite_routing::Routes;

/// Which access list a listener uses: its own, if set.
pub type PermitOf = fn(&Config) -> Option<Vec<Cidr>>;

/// A listener's access list as it stands in `config`.
pub fn permit(config: &Config, of: PermitOf) -> Vec<Cidr> {
    of(config).unwrap_or_else(|| config.access.permit.clone())
}

/// `[forward] hold_older_than_days` as the forwarder wants it.
pub fn hold_older_than(config: &Config) -> Option<Duration> {
    (config.forward.hold_older_than_days > 0)
        .then(|| Duration::from_secs(config.forward.hold_older_than_days * 86_400))
}

pub fn forward_interval(config: &Config) -> Duration {
    Duration::from_secs(config.forward.interval_minutes.max(1) * 60)
}

/// Sections whose only live part is `permit`.
const LISTENERS: &[&str] =
    &["telnet", "smtp", "pop3", "imap", "nntp", "web", "ssh", "irc", "finger"];
/// Sections that apply in full.
const LIVE: &[&str] = &["forward", "expire", "mailbox", "access"];

/// The live parts of the running configuration, and how to replace them.
pub struct Reloader {
    pub path: PathBuf,
    pub routes: Live<Routes>,
    pub mailbox: Live<ferrite_config::Mailbox>,
    pub hold_older_than: Live<Option<Duration>>,
    pub interval: Live<Duration>,
    pub logins: Live<BTreeMap<String, ForwardLogin>>,
    pub expire: Live<ferrite_config::Expire>,
    pub permits: Vec<(Live<Vec<Cidr>>, PermitOf)>,
    pub registry: Arc<crate::registry::Registry>,
    /// The files as last loaded.
    current: Mutex<(Config, Secrets)>,
    /// Changes waiting for a restart, reported until there is one.
    pending: Mutex<BTreeSet<String>>,
}

impl std::fmt::Debug for Reloader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reloader").field("path", &self.path).finish_non_exhaustive()
    }
}

#[allow(clippy::too_many_arguments)]
impl Reloader {
    pub fn new(
        path: PathBuf,
        config: Config,
        secrets: Secrets,
        routes: Live<Routes>,
        mailbox: Live<ferrite_config::Mailbox>,
        hold_older_than: Live<Option<Duration>>,
        interval: Live<Duration>,
        logins: Live<BTreeMap<String, ForwardLogin>>,
        expire: Live<ferrite_config::Expire>,
        permits: Vec<(Live<Vec<Cidr>>, PermitOf)>,
        registry: Arc<crate::registry::Registry>,
    ) -> Self {
        Self {
            path,
            routes,
            mailbox,
            hold_older_than,
            interval,
            logins,
            expire,
            permits,
            registry,
            current: Mutex::new((config, secrets)),
            pending: Mutex::new(BTreeSet::new()),
        }
    }

    /// Loads and checks the files, applies what can be applied live, and
    /// says what it did. On an error nothing changes.
    pub fn reload(&self) -> Result<String, String> {
        let loaded = ferrite_config::load(&self.path).map_err(|e| format!("{e:#}"))?;
        let routes_path = &loaded.config.paths.routes_file;
        let routes = if routes_path.exists() {
            Routes::load(routes_path).map_err(|e| format!("{e:#}"))?
        } else {
            Routes::default()
        };

        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let (applied, restart) = diff(&current.0, &current.1, &loaded.config, &loaded.secrets);

        // Live now.
        let new = &loaded.config;
        let n = routes.partner.len();
        let summary =
            format!("{} ({n} partner{})", routes_path.display(), if n == 1 { "" } else { "s" });
        self.routes.set(routes);
        self.mailbox.set(new.mailbox.clone());
        self.hold_older_than.set(hold_older_than(new));
        self.interval.set(forward_interval(new));
        self.logins.set(loaded.secrets.forward.clone());
        self.expire.set(new.expire.clone());
        for (live, of) in &self.permits {
            live.set(permit(new, *of));
        }
        *current = (loaded.config.clone(), loaded.secrets.clone());
        drop(current);

        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.extend(restart);
        let pending: Vec<String> = pending.iter().cloned().collect();
        self.registry.reloaded(&loaded.config, pending.clone());

        let mut msg = format!("reloaded {}: routing rules {summary}", self.path.display());
        if !applied.is_empty() {
            let _ = write!(msg, "; applied {}", applied.join(", "));
        }
        if !pending.is_empty() {
            let _ = write!(msg, "; needs a restart: {}", pending.join(", "));
        }
        for w in &loaded.warnings {
            let _ = write!(msg, "\nwarning: {w}");
        }
        Ok(msg)
    }
}

/// What changed between two loads: (applied live, needs a restart), as
/// section names.
fn diff(
    old: &Config,
    old_s: &Secrets,
    new: &Config,
    new_s: &Secrets,
) -> (Vec<String>, Vec<String>) {
    let (mut applied, mut restart) = (Vec::new(), Vec::new());
    let (a, b) = (to_map(old), to_map(new));
    let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    for k in keys {
        let (x, y) = (a.get(k), b.get(k));
        if x == y {
            continue;
        }
        let name = if k == "axip" { "[[axip]]".to_string() } else { format!("[{k}]") };
        if LIVE.contains(&k.as_str()) {
            applied.push(name);
        } else if LISTENERS.contains(&k.as_str()) {
            let (mut x, mut y) = (x.cloned(), y.cloned());
            for v in [&mut x, &mut y].into_iter().flatten() {
                if let Some(o) = v.as_object_mut() {
                    o.remove("permit");
                }
            }
            if x == y {
                applied.push(format!("{name} permit"));
            } else {
                restart.push(name);
            }
        } else {
            restart.push(name);
        }
    }
    let logins = |s: &Secrets| -> Vec<(String, String, Option<String>)> {
        s.forward.iter().map(|(k, v)| (k.clone(), v.login.clone(), v.password.clone())).collect()
    };
    if logins(old_s) != logins(new_s) {
        applied.push("forwarding logins".into());
    }
    if old_s.aprs_passcode != new_s.aprs_passcode {
        restart.push("the APRS passcode".into());
    }
    (applied, restart)
}

fn to_map(c: &Config) -> serde_json::Map<String, serde_json::Value> {
    match serde_json::to_value(c) {
        Ok(serde_json::Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(extra: &str) -> Config {
        toml::from_str(&format!("[station]\ncallsign = \"Q1ABC\"\n{extra}")).unwrap()
    }

    #[test]
    fn sections_are_sorted_into_live_and_restart() {
        let s = Secrets::default();
        let old = cfg("[telnet]\nlisten = [\"0.0.0.0:2300\"]\n");
        let new = cfg("[telnet]\nlisten = [\"0.0.0.0:2300\"]\npermit = [\"192.0.2.0/24\"]\n\
             [forward]\ninterval_minutes = 10\n[convers]\nlink = \"hub.example.org:3600\"\n");
        let (applied, restart) = diff(&old, &s, &new, &s);
        assert_eq!(applied, ["[forward]", "[telnet] permit"]);
        assert_eq!(restart, ["[convers]"]);

        let moved = cfg("[telnet]\nlisten = [\"0.0.0.0:2323\"]\n");
        assert_eq!(diff(&old, &s, &moved, &s).1, ["[telnet]"], "a new port needs a restart");
        assert_eq!(diff(&old, &s, &old, &s), (vec![], vec![]));
    }
}
