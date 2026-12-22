//! The ferrite-bbs daemon: startup, the admin endpoint, logging, and signal
//! handling. The binary in `main.rs` is a thin command-line front end over this.

/// This build: the package version, the git revision it was built from,
/// the compiler, and the target (F137). `--version` and `status` show it.
pub const BUILD: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("FERRITE_BUILD_REV"),
    ", ",
    env!("FERRITE_BUILD_RUSTC"),
    ", ",
    env!("FERRITE_BUILD_TARGET"),
    ")"
);

pub mod admin;
pub mod finger;
pub mod forward;
pub mod jnos_config;
pub mod listen;
pub mod logging;
pub mod node;
pub mod registry;
pub mod reload;
pub mod route_cmd;
pub mod telnet;
pub mod user_cmd;

use std::sync::Arc;

use anyhow::Context;
use ferrite_config::Loaded;
use ferrite_core::Live;
use tokio::sync::watch;

use crate::registry::Registry;

/// Runs the daemon until it receives Ctrl-C or SIGTERM.
/// Lets the registry (the admin `reload` request, SIGHUP) reload through
/// `reloader`. The hook holds the reloader weakly: the reloader holds the
/// registry, and a strong reference back would keep both alive for ever
/// (F101). The daemon keeps the reloader for as long as it runs.
pub fn install_reload(registry: &Arc<Registry>, reloader: &Arc<reload::Reloader>) {
    let r = Arc::downgrade(reloader);
    registry.set_reload(Arc::new(move || {
        let result = match r.upgrade() {
            Some(r) => r.reload(),
            None => Err("the daemon is stopping".to_string()),
        };
        match &result {
            Ok(m) => tracing::info!("{m}"),
            Err(e) => tracing::warn!("config not reloaded: {e}"),
        }
        result
    }));
}

/// How long shutdown waits for connections and workers to finish.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(10);

/// Runs the daemon until SIGTERM or Ctrl-C.
pub async fn run(loaded: Loaded) -> anyhow::Result<()> {
    run_until(loaded, shutdown_signal(), DRAIN).await
}

/// Runs the daemon until `shutdown` resolves. Shutdown then stops new
/// connections and signals every worker, waits up to `drain` for connections
/// and workers to finish, and lets the store finish what it was given (F62).
pub async fn run_until(
    loaded: Loaded,
    shutdown: impl std::future::Future<Output = ()>,
    drain: std::time::Duration,
) -> anyhow::Result<()> {
    let config = &loaded.config;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        station = %config.station.callsign,
        config = %loaded.path.display(),
        "ferrite-bbs starting"
    );
    for w in &loaded.warnings {
        tracing::warn!("{w}");
    }
    let isolated = config.station.isolated;
    if isolated {
        tracing::warn!(
            "isolated: nothing goes out (no forwarding calls, internet mail, APRS-IS, \
             convers link, AXIP/NET/ROM, or mailbox gateways); queues still fill"
        );
    }

    // TLS files first: a certificate that can't be read stops startup before
    // anything is opened or started (F60).
    let tls = match &config.tls {
        Some(t) => {
            let loaded = ferrite_tls::Tls::load(&t.cert, &t.key)
                .with_context(|| format!("loading the TLS certificate {}", t.cert.display()))?;
            tracing::info!(cert = %t.cert.display(), "tls: certificate loaded");
            Some(loaded)
        }
        None => None,
    };

    std::fs::create_dir_all(&config.paths.data_dir)
        .with_context(|| format!("creating data directory {}", config.paths.data_dir.display()))?;

    let registry = Arc::new(Registry::new(loaded.path.display().to_string(), config));
    let (stop_tx, stop_rx) = watch::channel(false);
    // Workers that shutdown waits for.
    let mut workers = tokio::task::JoinSet::new();

    // The store, on its own thread.
    let db = config.paths.database();
    let store =
        ferrite_store::Store::open(&db).with_context(|| format!("opening {}", db.display()))?;
    tracing::info!(database = %db.display(), "store open");
    let store = ferrite_store::StoreHandle::spawn(store);

    // Routing rules.
    let routes_path = &config.paths.routes_file;
    let routes = if routes_path.exists() {
        let r = ferrite_routing::Routes::load(routes_path)?;
        tracing::info!(routes = %routes_path.display(), partners = r.partner.len(), "routing rules loaded");
        r
    } else {
        tracing::warn!(routes = %routes_path.display(), "no routing rules file; using built-in defaults");
        ferrite_routing::Routes::default()
    };
    let station = ferrite_routing::Station {
        callsign: config.station.callsign.clone(),
        hosts: config.station.hostname.iter().map(|h| h.to_lowercase()).collect(),
    };
    // Convers chat: one hub for CONV, IRC, and the host link.
    let chat = ferrite_convers::Hub::new(ferrite_convers::Options {
        host: config
            .convers
            .host
            .clone()
            .unwrap_or_else(|| config.station.callsign.base().to_ascii_lowercase()),
        linked: config.convers.link.is_some(),
        default_channel: config.convers.default_channel,
        max_channels: 20,
    });
    if let Some(addr) = config.convers.link.as_ref().filter(|_| !isolated) {
        workers.spawn(ferrite_convers::link::run(
            chat.clone(),
            ferrite_convers::link::Settings::new(addr.clone()),
            stop_rx.clone(),
        ));
    }
    let mailbox = Arc::new(
        ferrite_mailbox::Context::new(
            store,
            Arc::new(routes),
            station,
            config.station.hierarchy.clone(),
            config.mailbox.clone(),
        )
        .with_chat(chat.clone())
        .isolated(isolated),
    );
    registry.set_routes(mailbox.routes.clone());
    registry.set_store(mailbox.store.clone());

    let forwarder = Arc::new(ferrite_fwd::Forwarder {
        store: mailbox.store.clone(),
        routes: mailbox.routes.clone(),
        station: mailbox.station.clone(),
        hierarchy: config
            .station
            .hierarchy
            .clone()
            .unwrap_or_else(|| config.station.callsign.base().to_string()),
        hold_older_than: Live::new(reload::hold_older_than(config)),
    });
    let node = if isolated {
        None
    } else {
        node::start(
            &config.netrom,
            &config.axip,
            mailbox.clone(),
            forwarder.clone(),
            registry.clone(),
            stop_rx.clone(),
        )
        .await
    };
    let (kick_tx, kick_rx) = tokio::sync::mpsc::channel(4);
    registry.set_kick(kick_tx);
    let sched = forward::Scheduler {
        fwd: forwarder.clone(),
        node,
        settings: Live::new(reload::ForwardSettings::initial(
            config,
            &loaded.secrets,
            &forwarder.routes.get(),
        )),
        registry: registry.clone(),
        isolated,
    };
    let forward_settings = sched.settings.clone();
    workers.spawn(forward::scheduler(sched, kick_rx, stop_rx.clone()));
    let expire = Live::new(config.expire.clone());
    workers.spawn(forward::expiry(mailbox.store.clone(), expire.clone(), stop_rx.clone()));

    if config.aprs.server.is_some() && !isolated {
        let call =
            config.aprs.callsign.clone().unwrap_or_else(|| config.station.callsign.to_string());
        // Like JNOS: without a configured passcode, compute it from the call.
        let passcode =
            loaded.secrets.aprs_passcode.unwrap_or_else(|| ferrite_aprs::passcode(&call));
        workers.spawn(ferrite_aprs::run(config.aprs.clone(), call, passcode, stop_rx.clone()));
    }

    // White Pages: forget stale entries daily, whether or not this station
    // sends updates (F52).
    let (sends, expires) = wp_tasks(&config.wp);
    if expires {
        let (cx, age, mut stop) = (mailbox.clone(), config.wp.age_days, stop_rx.clone());
        workers.spawn(async move {
            let mut wait = std::time::Duration::from_secs(10 * 60);
            loop {
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    _ = stop.changed() => return,
                }
                wait = std::time::Duration::from_secs(86_400);
                let age = std::time::Duration::from_secs(age * 86_400);
                match cx.store.call(move |s| ferrite_mailbox::wp::expire(s, age)).await {
                    Ok(Ok(n)) if n > 0 => tracing::info!(forgotten = n, "white pages: expired"),
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => tracing::warn!(error = %e, "white pages: expiry failed"),
                    Err(_) => return,
                }
            }
        });
    }
    // Updates to partners, every update_hours; the first a few minutes after
    // startup. Destinations that couldn't be sent to are tried once more half
    // an hour later; the others wait for the next round (F51).
    if sends {
        let (cx, wpc, mut stop) = (mailbox.clone(), config.wp.clone(), stop_rx.clone());
        workers.spawn(async move {
            let mut wait = std::time::Duration::from_secs(10 * 60);
            let mut retry: Option<Vec<String>> = None;
            loop {
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    _ = stop.changed() => return,
                }
                let (routes, station, hier) =
                    (cx.routes.get(), cx.station.clone(), cx.hierarchy.clone());
                let retrying = retry.is_some();
                let dests = retry.take().unwrap_or_else(|| wpc.destinations.clone());
                let result = cx
                    .store
                    .call(move |s| {
                        ferrite_mailbox::wp::send_updates(
                            s,
                            &routes,
                            &station,
                            hier.as_deref(),
                            &dests,
                        )
                    })
                    .await;
                wait = std::time::Duration::from_secs(wpc.update_hours * 3600);
                match result {
                    Ok(Ok(out)) => {
                        tracing::info!(sent = out.sent, "white pages: updates queued");
                        for (dest, why) in &out.failed {
                            tracing::warn!(%dest, error = %why, "white pages: update not sent");
                        }
                        if !out.failed.is_empty() && !retrying {
                            retry = Some(out.failed.into_iter().map(|(d, _)| d).collect());
                            wait = std::time::Duration::from_secs(30 * 60);
                        }
                    }
                    Ok(Err(e)) => tracing::warn!(error = %e, "white pages: update failed"),
                    Err(_) => return,
                }
            }
        });
    }

    let hostname = config
        .station
        .hostname
        .clone()
        .unwrap_or_else(|| config.station.callsign.base().to_ascii_lowercase());
    // Each listener's access list, live: a reload replaces them all.
    let mut permits: Vec<(Live<Vec<ferrite_config::Cidr>>, reload::PermitOf)> = Vec::new();
    let mut permit_for = |of: reload::PermitOf| {
        let live = Live::new(reload::permit(config, of));
        permits.push((live.clone(), of));
        live
    };

    for addr in &config.telnet.listen {
        let cx = mailbox.clone();
        let fwd = forwarder.clone();
        tokio::spawn(listen::serve(
            "telnet",
            *addr,
            permit_for(|c| c.telnet.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| telnet::session(stream, peer, cx.clone(), fwd.clone()),
        ));
    }

    // TLS for every service that offers it (loaded at the start), reloaded
    // when the files change.
    if let Some(t) = &tls {
        workers.spawn(t.clone().watch(std::time::Duration::from_secs(300), stop_rx.clone()));
    }

    let smtp = Arc::new(ferrite_smtp::Server {
        plaintext_auth: config.smtp.plaintext_auth,
        mailbox: mailbox.clone(),
        hostname: hostname.clone(),
        relay: config.smtp.relay.clone(),
        max_size: config.smtp.max_size,
        tls: tls.clone(),
    });
    for addr in &config.smtp.listen {
        let server = smtp.clone();
        tokio::spawn(listen::serve(
            "smtp",
            *addr,
            permit_for(|c| c.smtp.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let server = server.clone();
                async move {
                    if let Err(e) = server.session(stream, peer).await {
                        tracing::debug!(%peer, error = %e, "smtp session ended with an error");
                    }
                }
            },
        ));
    }
    for addr in &config.smtp.listen_tls {
        let (server, tls) =
            (smtp.clone(), tls.clone().expect("config load checks listen_tls has [tls]"));
        tokio::spawn(listen::serve(
            "smtps",
            *addr,
            permit_for(|c| c.smtp.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let (server, tls) = (server.clone(), tls.clone());
                async move {
                    match tls.accept(stream).await {
                        Ok(s) => {
                            if let Err(e) = server.session_tls(s, peer).await {
                                tracing::debug!(%peer, error = %e, "smtps session ended with an error");
                            }
                        }
                        Err(e) => tracing::debug!(%peer, error = %e, "smtps: TLS handshake failed"),
                    }
                }
            },
        ));
    }
    // Outgoing internet mail, every minute.
    let client = ferrite_smtp::Client {
        store: mailbox.store.clone(),
        hostname: hostname.clone(),
        smarthost: config.smtp.smarthost.clone(),
        give_up: std::time::Duration::from_secs(config.smtp.give_up_hours * 3600),
        unrecorded: Default::default(),
    };
    if !isolated {
        workers.spawn(client.run(std::time::Duration::from_secs(60), stop_rx.clone()));
    }

    for addr in &config.finger.listen {
        let cx = mailbox.clone();
        tokio::spawn(listen::serve(
            "finger",
            *addr,
            permit_for(|c| c.finger.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, _peer| finger::session(stream, cx.clone()),
        ));
    }

    // The web interface. axum runs its own accept loop; the access list is
    // enforced inside it.
    let web_addrs = config.web.listen.iter().map(|a| (*a, None));
    let web_tls = config.web.listen_tls.iter().map(|a| (*a, tls.clone()));
    for (addr, tls) in web_addrs.chain(web_tls).collect::<Vec<_>>() {
        let reg = registry.clone();
        let web_permit = permit_for(|c| c.web.permit.clone());
        let web = ferrite_web::Web::new(mailbox.clone(), Vec::new(), move || {
            let s = reg.status();
            // Alive isn't ready: "ok" only when every listener is up (F61).
            let failed = s
                .listeners
                .iter()
                .any(|l| matches!(l.state, registry::ListenerState::Failed { .. }));
            let store = if reg.store_alive() { "ok" } else { "stopped" };
            serde_json::json!({
                "status": if s.ready { "ok" } else if failed || store != "ok" { "degraded" } else { "starting" },
                "ready": s.ready,
                "store": store,
                "version": s.version,
                "uptime_seconds": s.uptime_seconds,
                "listeners": s.listeners,
                "sessions": s.sessions.len(),
            })
        })
        .with_permit(web_permit)
        .with_places(registry.admission("web"), registry.handshakes());
        let registry = registry.clone();
        let record = {
            let (registry, https) = (registry.clone(), tls.is_some());
            move |state| {
                registry.set_listener(registry::ListenerInfo {
                    name: "web".into(),
                    transport: if https { "https" } else { "http" }.into(),
                    address: addr.to_string(),
                    state,
                })
            }
        };
        record(registry::ListenerState::Starting);
        let stop = stop_rx.clone();
        tokio::spawn(async move {
            match tokio::net::TcpListener::bind(addr).await {
                Ok(l) => {
                    tracing::info!(service = "web", %addr, "listening");
                    record(registry::ListenerState::Listening);
                    // Served until the daemon stops; how it ended is recorded
                    // either way (F113).
                    let info = registry::ListenerInfo {
                        name: "web".into(),
                        transport: if tls.is_some() { "https" } else { "http" }.into(),
                        address: addr.to_string(),
                        state: registry::ListenerState::Listening,
                    };
                    let until = listen::stopped(stop.clone());
                    let serving = async move {
                        match tls {
                            Some(tls) => web.serve_tls_until(l, tls, until).await,
                            None => web.serve_until(l, until).await,
                        }
                    };
                    listen::supervise(registry.clone(), info, serving, stop).await;
                }
                Err(e) => {
                    tracing::error!(service = "web", %addr, error = %e, "listener failed to start");
                    record(registry::ListenerState::Failed { error: e.to_string() });
                }
            }
        });
    }

    let imap = Arc::new(ferrite_imap::Server {
        plaintext_auth: config.imap.plaintext_auth,
        store: mailbox.store.clone(),
        hostname: hostname.clone(),
        tls: tls.clone(),
        poll: std::time::Duration::from_secs(10),
    });
    for addr in &config.imap.listen {
        let server = imap.clone();
        tokio::spawn(listen::serve(
            "imap",
            *addr,
            permit_for(|c| c.imap.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let server = server.clone();
                async move {
                    if let Err(e) = server.session(stream, peer).await {
                        tracing::debug!(%peer, error = %e, "imap session ended with an error");
                    }
                }
            },
        ));
    }
    for addr in &config.imap.listen_tls {
        let (server, tls) =
            (imap.clone(), tls.clone().expect("config load checks listen_tls has [tls]"));
        tokio::spawn(listen::serve(
            "imaps",
            *addr,
            permit_for(|c| c.imap.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let (server, tls) = (server.clone(), tls.clone());
                async move {
                    match tls.accept(stream).await {
                        Ok(s) => {
                            if let Err(e) = server.session_tls(s, peer).await {
                                tracing::debug!(%peer, error = %e, "imaps session ended with an error");
                            }
                        }
                        Err(e) => tracing::debug!(%peer, error = %e, "imaps: TLS handshake failed"),
                    }
                }
            },
        ));
    }

    let nntp = Arc::new(ferrite_nntp::Server {
        plaintext_auth: config.nntp.plaintext_auth,
        mailbox: mailbox.clone(),
        hostname: hostname.clone(),
        tls: tls.clone(),
        max_size: config.smtp.max_size,
    });
    for addr in &config.nntp.listen {
        let server = nntp.clone();
        tokio::spawn(listen::serve(
            "nntp",
            *addr,
            permit_for(|c| c.nntp.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let server = server.clone();
                async move {
                    if let Err(e) = server.session(stream, peer).await {
                        tracing::debug!(%peer, error = %e, "nntp session ended with an error");
                    }
                }
            },
        ));
    }
    for addr in &config.nntp.listen_tls {
        let (server, tls) =
            (nntp.clone(), tls.clone().expect("config load checks listen_tls has [tls]"));
        tokio::spawn(listen::serve(
            "nntps",
            *addr,
            permit_for(|c| c.nntp.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let (server, tls) = (server.clone(), tls.clone());
                async move {
                    match tls.accept(stream).await {
                        Ok(s) => {
                            if let Err(e) = server.session_tls(s, peer).await {
                                tracing::debug!(%peer, error = %e, "nntps session ended with an error");
                            }
                        }
                        Err(e) => tracing::debug!(%peer, error = %e, "nntps: TLS handshake failed"),
                    }
                }
            },
        ));
    }

    let irc = Arc::new(ferrite_irc::Server {
        tls_offered: tls.is_some(),
        plaintext_auth: config.irc.plaintext_auth,
        hub: chat.clone(),
        store: mailbox.store.clone(),
        hostname: hostname.clone(),
    });
    for addr in &config.irc.listen {
        let server = irc.clone();
        tokio::spawn(listen::serve(
            "irc",
            *addr,
            permit_for(|c| c.irc.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let server = server.clone();
                async move {
                    if let Err(e) = server.session(stream, peer).await {
                        tracing::debug!(%peer, error = %e, "irc session ended with an error");
                    }
                }
            },
        ));
    }
    for addr in &config.irc.listen_tls {
        let (server, tls) =
            (irc.clone(), tls.clone().expect("config load checks listen_tls has [tls]"));
        tokio::spawn(listen::serve(
            "ircs",
            *addr,
            permit_for(|c| c.irc.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let (server, tls) = (server.clone(), tls.clone());
                async move {
                    match tls.accept(stream).await {
                        Ok(s) => {
                            if let Err(e) = server.session_tls(s, peer).await {
                                tracing::debug!(%peer, error = %e, "ircs session ended with an error");
                            }
                        }
                        Err(e) => tracing::debug!(%peer, error = %e, "ircs: TLS handshake failed"),
                    }
                }
            },
        ));
    }

    if !config.ssh.listen.is_empty() {
        let path = config
            .ssh
            .host_key
            .clone()
            .unwrap_or_else(|| config.paths.data_dir.join("ssh_host_ed25519_key"));
        let key = ferrite_ssh::host_key(&path)
            .with_context(|| format!("loading the SSH host key {}", path.display()))?;
        let ssh = Arc::new(ferrite_ssh::Server::new(mailbox.clone(), key));
        for addr in &config.ssh.listen {
            let server = ssh.clone();
            tokio::spawn(listen::serve(
                "ssh",
                *addr,
                permit_for(|c| c.ssh.permit.clone()),
                registry.clone(),
                stop_rx.clone(),
                move |stream, peer| {
                    let server = server.clone();
                    async move {
                        if let Err(e) = server.session(stream, peer).await {
                            tracing::debug!(%peer, error = %e, "ssh connection ended with an error");
                        }
                    }
                },
            ));
        }
    }

    let pop3 = Arc::new(ferrite_pop3::Server {
        store: mailbox.store.clone(),
        hostname,
        tls: tls.clone(),
        plaintext_auth: config.pop3.plaintext_auth,
        leases: Default::default(),
    });
    for addr in &config.pop3.listen {
        let server = pop3.clone();
        tokio::spawn(listen::serve(
            "pop3",
            *addr,
            permit_for(|c| c.pop3.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let server = server.clone();
                async move {
                    if let Err(e) = server.session(stream, peer).await {
                        tracing::debug!(%peer, error = %e, "pop3 session ended with an error");
                    }
                }
            },
        ));
    }
    for addr in &config.pop3.listen_tls {
        let (server, tls) =
            (pop3.clone(), tls.clone().expect("config load checks listen_tls has [tls]"));
        tokio::spawn(listen::serve(
            "pop3s",
            *addr,
            permit_for(|c| c.pop3.permit.clone()),
            registry.clone(),
            stop_rx.clone(),
            move |stream, peer| {
                let (server, tls) = (server.clone(), tls.clone());
                async move {
                    match tls.accept(stream).await {
                        Ok(s) => {
                            if let Err(e) = server.session_tls(s, peer).await {
                                tracing::debug!(%peer, error = %e, "pop3s session ended with an error");
                            }
                        }
                        Err(e) => tracing::debug!(%peer, error = %e, "pop3s: TLS handshake failed"),
                    }
                }
            },
        ));
    }

    // Reloading: SIGHUP (systemctl reload) or the admin `reload` request.
    let reloader = Arc::new(reload::Reloader::new(
        loaded.path.clone(),
        config.clone(),
        loaded.secrets.clone(),
        mailbox.routes.clone(),
        mailbox.config.clone(),
        forwarder.hold_older_than.clone(),
        forward_settings,
        expire,
        permits,
        registry.clone(),
    ));
    install_reload(&registry, &reloader);
    #[cfg(unix)]
    {
        let (registry, mut stop) = (registry.clone(), stop_rx.clone());
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let Ok(mut hup) = signal(SignalKind::hangup()) else {
                tracing::warn!("can't listen for SIGHUP; reload with `ferrite-bbs reload`");
                return;
            };
            loop {
                tokio::select! {
                    _ = hup.recv() => {
                        tracing::info!("SIGHUP: reloading the configuration");
                        let _ = registry.reload();
                    }
                    _ = stop.wait_for(|s| *s) => return,
                }
            }
        });
    }

    let endpoint = loaded.admin_socket();
    registry.set_listener(registry::ListenerInfo {
        name: "admin".into(),
        transport: "local".into(),
        address: endpoint.display().to_string(),
        state: registry::ListenerState::Starting,
    });
    let mut admin = tokio::spawn({
        let registry = registry.clone();
        async move { admin::serve(&endpoint, registry, stop_rx).await }
    });
    registry.startup_done();

    let store = mailbox.store.clone();
    let mut shutdown = std::pin::pin!(shutdown);
    let fatal = tokio::select! {
        () = &mut shutdown => None,
        result = &mut admin => {
            // The admin task ends before shutdown only when it couldn't start.
            // Another daemon owning the endpoint is fatal; anything else has
            // already been logged and recorded, and the daemon keeps running.
            match result.context("admin task panicked").and_then(|r| r) {
                Err(e) => Some(e),
                Ok(()) => {
                    shutdown.await;
                    None
                }
            }
        }
    };
    tracing::info!("shutting down");
    // Stop taking connections, and tell every worker, on every path (F62).
    let _ = stop_tx.send(true);
    if !admin.is_finished()
        && let Ok(Err(e)) = (&mut admin).await
    {
        tracing::warn!(error = %e, "admin endpoint stopped with an error");
    }
    drain_work(&registry, &mut workers, drain).await;
    // What the store was given before this finishes first; then it closes.
    if tokio::time::timeout(drain, store.read(|_| ())).await.is_err() {
        tracing::warn!("the store didn't finish in time");
    }
    store.shutdown();
    tracing::info!("ferrite-bbs stopped");
    match fatal {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Waits for connections in progress and the workers to finish, up to
/// `drain`; then says what's left, which ends with the process.
async fn drain_work(
    registry: &Registry,
    workers: &mut tokio::task::JoinSet<()>,
    drain: std::time::Duration,
) {
    let deadline = tokio::time::Instant::now() + drain;
    while workers.join_next_with_deadline(deadline).await.is_some() {}
    while registry.open_sessions() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (left, sessions) = (workers.len(), registry.open_sessions());
    if left > 0 || sessions > 0 {
        tracing::warn!(workers = left, sessions, "shutdown: not finished in time; ending them");
    }
    workers.abort_all();
}

/// [`tokio::task::JoinSet::join_next`], until `deadline`.
trait JoinUntil {
    async fn join_next_with_deadline(&mut self, deadline: tokio::time::Instant) -> Option<()>;
}

impl JoinUntil for tokio::task::JoinSet<()> {
    async fn join_next_with_deadline(&mut self, deadline: tokio::time::Instant) -> Option<()> {
        match tokio::time::timeout_at(deadline, self.join_next()).await {
            Ok(Some(_)) => Some(()),
            _ => None,
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "can't listen for SIGTERM; Ctrl-C only");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Which White Pages tasks run: (send updates, expire entries). Expiry
/// doesn't depend on sending (F52); `age_days = 0` keeps entries forever.
fn wp_tasks(wp: &ferrite_config::WhitePages) -> (bool, bool) {
    (!wp.destinations.is_empty() && wp.update_hours > 0, wp.age_days > 0)
}

#[cfg(test)]
mod wp_task_tests {
    use super::*;

    /// F101: the reload hook doesn't keep the registry and reloader alive:
    /// set up and torn down again and again, both go.
    #[test]
    fn the_reload_hook_doesnt_keep_the_daemon_alive() {
        let config: ferrite_config::Config = toml::from_str(
            "[station]
callsign = 'Q1ABC'",
        )
        .unwrap();
        for _ in 0..3 {
            let registry = Arc::new(Registry::new("test".into(), &config));
            let reloader = Arc::new(reload::Reloader::new(
                std::path::PathBuf::from("none.toml"),
                config.clone(),
                Default::default(),
                Live::new(Default::default()),
                Live::new(config.mailbox.clone()),
                Live::new(None),
                Live::new(reload::ForwardSettings::initial(
                    &config,
                    &Default::default(),
                    &Default::default(),
                )),
                Live::new(config.expire.clone()),
                Vec::new(),
                registry.clone(),
            ));
            install_reload(&registry, &reloader);
            let (r, g) = (Arc::downgrade(&registry), Arc::downgrade(&reloader));
            drop(reloader);
            assert!(registry.reload().is_err(), "the daemon is stopping: no reload");
            drop(registry);
            assert!(r.upgrade().is_none() && g.upgrade().is_none(), "both freed");
        }
    }

    #[test]
    fn white_pages_expiry_runs_without_updates() {
        let wp = |destinations: Vec<String>, update_hours, age_days| ferrite_config::WhitePages {
            destinations,
            update_hours,
            age_days,
        };
        assert_eq!(wp_tasks(&wp(vec![], 24, 180)), (false, true), "no destinations");
        assert_eq!(wp_tasks(&wp(vec!["Q2XYZ".into()], 0, 180)), (false, true), "no updates");
        assert_eq!(wp_tasks(&wp(vec!["Q2XYZ".into()], 24, 180)), (true, true));
        assert_eq!(wp_tasks(&wp(vec!["Q2XYZ".into()], 24, 0)), (true, false), "kept forever");
    }
}
