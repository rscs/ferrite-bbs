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
//!
//! `status` shows the configuration in effect: what the daemon started with,
//! with the live parts as last reloaded. Until a restart, what waits for it
//! is listed against the startup values, so putting a setting back clears
//! it, and the files' version is shown beside it (F56, F57).
//!
//! The routing rules come from the file the daemon started with. If that file
//! was there and has gone, the reload fails and the rules in use stay: a file
//! being replaced mustn't leave the station with none (F58). An empty file
//! clears them.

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

fn session_limit(config: &Config) -> Duration {
    Duration::from_secs(config.forward.max_session_minutes.max(1) * 60)
}

/// What a forwarding round needs, published together: the partners (with
/// their connect lines), the logins for them, and the interval. A round
/// takes one snapshot and uses it throughout, so it can't pair a partner's
/// new host with its old password (F112). `generation` counts reloads.
#[derive(Debug, Clone)]
pub struct ForwardSettings {
    pub generation: u64,
    pub partners: Vec<ferrite_routing::Partner>,
    pub logins: BTreeMap<String, ForwardLogin>,
    pub interval: Duration,
    /// Partners called at once, at most.
    pub max_sessions: usize,
    /// How long one session may take, in all.
    pub session_limit: Duration,
    /// `[forward] source`: where telnet and TCP calls come from.
    pub source: Option<std::net::IpAddr>,
}

impl ForwardSettings {
    /// The settings at startup (generation 0).
    pub fn initial(config: &Config, secrets: &Secrets, routes: &Routes) -> Self {
        Self {
            generation: 0,
            partners: routes.partner.clone(),
            logins: secrets.forward.clone(),
            interval: forward_interval(config),
            max_sessions: config.forward.max_sessions.max(1),
            session_limit: session_limit(config),
            source: config.forward.source,
        }
    }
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
    /// Partners, logins, and interval, together (F112).
    pub forward: Live<ForwardSettings>,
    pub expire: Live<ferrite_config::Expire>,
    pub permits: Vec<(Live<Vec<Cidr>>, PermitOf)>,
    pub registry: Arc<crate::registry::Registry>,
    /// The configuration the daemon started with: what's in effect for
    /// everything that needs a restart.
    startup: (Config, Secrets),
    /// The files as last loaded.
    current: Mutex<(Config, Secrets)>,
    /// Whether the routing rules in use came from the file (and not the
    /// built-in defaults, for want of one).
    routes_from_file: Mutex<bool>,
    /// Held from loading the files to publishing them, so two reloads can't
    /// interleave and an older load can't replace a newer one (F112).
    reloading: Mutex<()>,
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
        forward: Live<ForwardSettings>,
        expire: Live<ferrite_config::Expire>,
        permits: Vec<(Live<Vec<Cidr>>, PermitOf)>,
        registry: Arc<crate::registry::Registry>,
    ) -> Self {
        Self {
            path,
            routes,
            mailbox,
            hold_older_than,
            forward,
            expire,
            permits,
            registry,
            routes_from_file: Mutex::new(config.paths.routes_file.exists()),
            reloading: Mutex::new(()),
            startup: (config.clone(), secrets.clone()),
            current: Mutex::new((config, secrets)),
        }
    }

    /// Loads and checks the files, applies what can be applied live, and
    /// says what it did. On an error nothing changes.
    pub fn reload(&self) -> Result<String, String> {
        let _one_at_a_time = self.reloading.lock().unwrap_or_else(|e| e.into_inner());
        let loaded = ferrite_config::load(&self.path).map_err(|e| format!("{e:#}"))?;
        let (startup, startup_secrets) = &self.startup;
        // Paths need a restart, so the rules come from the startup path.
        let routes_path = &startup.paths.routes_file;
        let mut from_file = self.routes_from_file.lock().unwrap_or_else(|e| e.into_inner());
        let routes = if routes_path.exists() {
            Some(Routes::load(routes_path).map_err(|e| format!("{e:#}"))?)
        } else if *from_file {
            return Err(format!(
                "{} is missing; the routing rules in use stay (an empty file clears them)",
                routes_path.display()
            ));
        } else {
            None
        };

        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        // What this reload changes, and what differs from startup in a way
        // only a restart applies (recomputed each time, so a revert clears).
        let (applied, _) = diff(&current.0, &current.1, &loaded.config, &loaded.secrets);
        let (_, restart) = diff(startup, startup_secrets, &loaded.config, &loaded.secrets);

        // Live now.
        let new = &loaded.config;
        let summary = match routes {
            Some(routes) => {
                let n = routes.partner.len();
                self.routes.set(routes);
                *from_file = true;
                format!("{} ({n} partner{})", routes_path.display(), if n == 1 { "" } else { "s" })
            }
            None => format!("{} (not found; built-in defaults)", routes_path.display()),
        };
        drop(from_file);
        self.mailbox.set(new.mailbox.clone());
        self.hold_older_than.set(hold_older_than(new));
        // Forwarding's partners, logins, and interval as one snapshot.
        let generation = self.forward.get().generation + 1;
        self.forward.set(ForwardSettings {
            generation,
            partners: self.routes.get().partner.clone(),
            logins: loaded.secrets.forward.clone(),
            interval: forward_interval(new),
            max_sessions: new.forward.max_sessions.max(1),
            session_limit: session_limit(new),
            source: new.forward.source,
        });
        self.expire.set(new.expire.clone());
        for (live, of) in &self.permits {
            live.set(permit(new, *of));
        }
        *current = (loaded.config.clone(), loaded.secrets.clone());
        drop(current);

        let pending = restart;
        let proposed =
            (!pending.is_empty()).then(|| serde_json::Value::Object(to_map(&loaded.config)));
        self.registry.reloaded(
            effective(startup, &loaded.config),
            proposed,
            pending.clone(),
            generation,
        );
        self.registry.reconcile_partners(&self.routes.get().partner);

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
            if x.and_then(|v| v.get("permit")) != y.and_then(|v| v.get("permit")) {
                applied.push(format!("{name} permit"));
            }
            let (mut x, mut y) = (x.cloned(), y.cloned());
            for v in [&mut x, &mut y].into_iter().flatten() {
                if let Some(o) = v.as_object_mut() {
                    o.remove("permit");
                }
            }
            if x != y {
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

/// The configuration in effect after reloading `loaded`: `startup`, with the
/// live sections and every listener's `permit` taken from `loaded`.
fn effective(startup: &Config, loaded: &Config) -> serde_json::Value {
    let (mut out, new) = (to_map(startup), to_map(loaded));
    for k in LIVE {
        match new.get(*k) {
            Some(v) => out.insert((*k).to_string(), v.clone()),
            None => out.remove(*k),
        };
    }
    for k in LISTENERS {
        let permit = new.get(*k).and_then(|v| v.get("permit")).cloned();
        if let Some(o) = out.get_mut(*k).and_then(|v| v.as_object_mut()) {
            match permit {
                Some(p) => o.insert("permit".into(), p),
                None => o.remove("permit"),
            };
        }
    }
    serde_json::Value::Object(out)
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

    /// F112: a round's partners and logins come from one reload, whole. A
    /// round that took its snapshot before a reload keeps the old pair; the
    /// next has the new one. Reloads at once are serialized, and status
    /// shows the generation the snapshot has.
    #[test]
    fn forwarding_settings_change_together() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bbs.toml");
        std::fs::write(
            &path,
            "[station]\ncallsign = 'Q1ABC'\nisolated = true\n[paths]\ndata_dir = '.'\n\
             secrets_file = 'secrets.toml'\n",
        )
        .unwrap();
        let write = |host: &str, pass: &str| {
            std::fs::write(
                dir.path().join("routes.toml"),
                format!("[[partner]]\ncall = 'Q2XYZ'\nconnect = 'telnet {host}:23'\n"),
            )
            .unwrap();
            std::fs::write(
                dir.path().join("secrets.toml"),
                format!("[forward.Q2XYZ]\nlogin = 'q1abc'\npassword = '{pass}'\n"),
            )
            .unwrap();
        };
        write("old.example.org", "old-pass");
        let loaded = ferrite_config::load(&path).unwrap();
        let routes = Routes::load(&loaded.config.paths.routes_file).unwrap();
        let forward = Live::new(ForwardSettings::initial(&loaded.config, &loaded.secrets, &routes));
        let registry = Arc::new(crate::registry::Registry::new("t".into(), &loaded.config));
        let reloader = Arc::new(Reloader::new(
            path.clone(),
            loaded.config.clone(),
            loaded.secrets.clone(),
            Live::new(routes),
            Live::new(loaded.config.mailbox.clone()),
            Live::new(None),
            forward.clone(),
            Live::new(loaded.config.expire.clone()),
            Vec::new(),
            registry.clone(),
        ));
        let pair = |f: &ForwardSettings| {
            (f.partners[0].connect.clone().unwrap(), f.logins["Q2XYZ"].password.clone().unwrap())
        };
        let round = forward.get();
        write("new.example.org", "new-pass");
        reloader.reload().unwrap();
        assert_eq!(pair(&round), ("telnet old.example.org:23".into(), "old-pass".into()), "whole");
        let next = forward.get();
        assert_eq!(next.generation, 1);
        assert_eq!(pair(&next), ("telnet new.example.org:23".into(), "new-pass".into()));

        let threads: Vec<_> = (0..8)
            .map(|_| {
                let r = reloader.clone();
                std::thread::spawn(move || r.reload().unwrap())
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(forward.get().generation, 9, "each reload counted once, in order");
        assert_eq!(registry.status().config_generation, 9, "status agrees");
        assert_eq!(pair(&forward.get()), ("telnet new.example.org:23".into(), "new-pass".into()));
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
