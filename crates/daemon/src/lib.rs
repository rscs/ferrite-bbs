//! The ferrite-bbs daemon: startup, the admin endpoint, logging, and signal
//! handling. The binary in `main.rs` is a thin command-line front end over this.

pub mod admin;
pub mod logging;
pub mod registry;
pub mod route_cmd;

use std::sync::Arc;

use anyhow::Context;
use ferrite_config::Loaded;
use tokio::sync::watch;

use crate::registry::Registry;

/// Runs the daemon until it receives Ctrl-C or SIGTERM.
pub async fn run(loaded: Loaded) -> anyhow::Result<()> {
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

    std::fs::create_dir_all(&config.paths.data_dir)
        .with_context(|| format!("creating data directory {}", config.paths.data_dir.display()))?;

    let registry = Arc::new(Registry::new(loaded.path.display().to_string(), config));
    let (stop_tx, stop_rx) = watch::channel(false);

    let endpoint = loaded.admin_socket();
    let mut admin = tokio::spawn({
        let registry = registry.clone();
        async move { admin::serve(&endpoint, registry, stop_rx).await }
    });

    tokio::select! {
        () = shutdown_signal() => {
            tracing::info!("shutdown requested");
            let _ = stop_tx.send(true);
            // Let the admin task remove its socket.
            if let Err(e) = (&mut admin).await.context("admin task panicked")? {
                tracing::warn!(error = %e, "admin endpoint stopped with an error");
            }
        }
        result = &mut admin => {
            // The admin task ends before shutdown only when it couldn't start.
            // Another daemon owning the endpoint is fatal; anything else has
            // already been logged and recorded, and the daemon keeps running.
            result.context("admin task panicked")??;
            shutdown_signal().await;
            tracing::info!("shutdown requested");
        }
    }
    tracing::info!("ferrite-bbs stopped");
    Ok(())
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
