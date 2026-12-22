//! A TCP listener shared by every service: bind, register in `status`, check
//! each connection's source network, and run the service's handler on it.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use ferrite_config::Cidr;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::registry::{ListenerInfo, ListenerState, Registry};

/// Serves `name` on `addr` until `stop` turns true. Each permitted connection is
/// shown in `status` while `handle` runs. The listener is in `status`, as
/// starting, as soon as this is called, so the daemon isn't ready until it
/// has bound (F61).
pub fn serve<F, Fut>(
    name: &'static str,
    addr: SocketAddr,
    permit: ferrite_core::Live<Vec<Cidr>>,
    registry: Arc<Registry>,
    stop: watch::Receiver<bool>,
    handle: F,
) -> impl Future<Output = ()> + Send + 'static
where
    F: Fn(TcpStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    registry.set_listener(ListenerInfo {
        name: name.into(),
        transport: "tcp".into(),
        address: addr.to_string(),
        state: ListenerState::Starting,
    });
    run(name, addr, permit, registry, stop, handle)
}

async fn run<F, Fut>(
    name: &'static str,
    addr: SocketAddr,
    permit: ferrite_core::Live<Vec<Cidr>>,
    registry: Arc<Registry>,
    mut stop: watch::Receiver<bool>,
    handle: F,
) where
    F: Fn(TcpStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let record = |state| {
        registry.set_listener(ListenerInfo {
            name: name.into(),
            transport: "tcp".into(),
            address: addr.to_string(),
            state,
        })
    };
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(service = name, %addr, error = %e, "listener failed to start");
            record(ListenerState::Failed { error: e.to_string() });
            return;
        }
    };
    tracing::info!(service = name, %addr, "listening");
    record(ListenerState::Listening);
    let handle = Arc::new(handle);
    // This service's places, shared by its addresses, inside the overall
    // limit (F124). Refusals are logged once in a while, not each time.
    let places = registry.admission(name);
    let mut full = ferrite_core::trouble::Trouble::new(std::time::Duration::from_secs(600));
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    if !ferrite_config::permits(&permit.get(), peer.ip()) {
                        tracing::info!(service = name, %peer, "connection refused by access list");
                        continue;
                    }
                    // A place before any work: held by the task, and given
                    // back however it ends.
                    let now = std::time::Instant::now();
                    let Some(ticket) = places.try_admit() else {
                        if let ferrite_core::trouble::Say::Failing { repeats, .. } = full.failed(now) {
                            tracing::warn!(
                                service = name,
                                %peer,
                                refused = repeats,
                                "connection refused: too many at once ([limits])"
                            );
                        }
                        continue;
                    };
                    if let ferrite_core::trouble::Say::Recovered { after } = full.ok(now) {
                        tracing::info!(service = name, after = ?after, "accepting connections again");
                    }
                    let _ = stream.set_nodelay(true);
                    let (handle, registry) = (handle.clone(), registry.clone());
                    tokio::spawn(async move {
                        let _ticket = ticket;
                        let _guard = registry.session(name, &peer.to_string());
                        handle(stream, peer).await;
                    });
                }
                Err(e) => tracing::warn!(service = name, error = %e, "accept failed"),
            },
            _ = stop.wait_for(|s| *s) => break,
        }
    }
}

/// A service with plain and implicit-TLS listeners (A33.1).
#[derive(Debug, Clone, Copy)]
pub struct Pair<'a> {
    /// The two names, e.g. `("imap", "imaps")`. They stay separate: status
    /// lists them apart, and admission limits are kept per name.
    pub names: (&'static str, &'static str),
    pub listen: &'a [SocketAddr],
    pub listen_tls: &'a [SocketAddr],
}

/// Starts every listener of `pair` with [`serve`]: `plain` runs a plain
/// connection, `secure` one whose TLS handshake has finished. Each listener
/// gets its own access list from `permit` (so reloads reach it), and errors
/// are logged under the listener's name. Greetings, STARTTLS, and commands
/// stay with the protocol's own session code.
#[allow(clippy::too_many_arguments)]
pub fn serve_pair<S, P, PF, T, TF>(
    pair: Pair<'_>,
    mut permit: impl FnMut() -> ferrite_core::Live<Vec<Cidr>>,
    tls: Option<Arc<ferrite_tls::Tls>>,
    registry: &Arc<Registry>,
    stop: &watch::Receiver<bool>,
    server: Arc<S>,
    plain: P,
    secure: T,
) where
    S: Send + Sync + 'static,
    P: Fn(Arc<S>, TcpStream, SocketAddr) -> PF + Copy + Send + Sync + 'static,
    PF: Future<Output = std::io::Result<()>> + Send + 'static,
    T: Fn(Arc<S>, ferrite_tls::BoxIo, SocketAddr) -> TF + Copy + Send + Sync + 'static,
    TF: Future<Output = std::io::Result<()>> + Send + 'static,
{
    let (name, tls_name) = pair.names;
    for addr in pair.listen {
        let server = server.clone();
        tokio::spawn(serve(
            name,
            *addr,
            permit(),
            registry.clone(),
            stop.clone(),
            move |stream, peer| {
                let server = server.clone();
                async move {
                    if let Err(e) = plain(server, stream, peer).await {
                        tracing::debug!(%peer, error = %e, service = name, "session ended with an error");
                    }
                }
            },
        ));
    }
    for addr in pair.listen_tls {
        let tls = tls.clone().expect("config load checks listen_tls has [tls]");
        let server = server.clone();
        tokio::spawn(serve(
            tls_name,
            *addr,
            permit(),
            registry.clone(),
            stop.clone(),
            move |stream, peer| {
                let (server, tls) = (server.clone(), tls.clone());
                async move {
                    match tls.accept(stream).await {
                        Ok(s) => {
                            if let Err(e) = secure(server, s, peer).await {
                                tracing::debug!(%peer, error = %e, service = tls_name, "session ended with an error");
                            }
                        }
                        Err(e) => {
                            tracing::debug!(%peer, error = %e, service = tls_name, "TLS handshake failed")
                        }
                    }
                }
            },
        ));
    }
}

/// Runs a listener's serving future (bound already, and recorded as
/// listening) and records how it ended: stopped, when `stop` asked for it;
/// failed otherwise, with the error, or "stopped unexpectedly" if it just
/// returned. So `status` and readiness never show a listener as up after its
/// server has gone (F113).
pub async fn supervise<Fut>(
    registry: Arc<Registry>,
    mut info: ListenerInfo,
    serving: Fut,
    stop: watch::Receiver<bool>,
) where
    Fut: Future<Output = std::io::Result<()>>,
{
    let result = serving.await;
    let asked = *stop.borrow();
    info.state = match (result, asked) {
        (Ok(()), true) => ListenerState::Stopped,
        (Ok(()), false) => {
            tracing::error!(service = %info.name, address = %info.address, "listener stopped unexpectedly");
            ListenerState::Failed { error: "stopped unexpectedly".into() }
        }
        (Err(e), _) => {
            tracing::error!(service = %info.name, address = %info.address, error = %e, "listener failed");
            ListenerState::Failed { error: e.to_string() }
        }
    };
    registry.set_listener(info);
}

/// Resolves once `stop` turns true.
pub async fn stopped(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Arc<Registry> {
        let config: ferrite_config::Config =
            toml::from_str("[station]\ncallsign = 'Q1ABC'").unwrap();
        let r = Arc::new(Registry::new("test".into(), &config));
        r.startup_done();
        r
    }

    fn info(state: ListenerState) -> ListenerInfo {
        ListenerInfo {
            name: "web".into(),
            transport: "http".into(),
            address: "127.0.0.1:1".into(),
            state,
        }
    }

    fn state(r: &Registry) -> ListenerState {
        r.status().listeners[0].state.clone()
    }

    /// F113: a server that bound and then failed, or just returned, is
    /// recorded as failed, and the daemon isn't ready; one stopped on request
    /// is recorded as stopped.
    #[tokio::test]
    async fn a_listener_is_recorded_as_it_ended() {
        let (_tx, stop) = watch::channel(false);
        let r = registry();
        r.set_listener(info(ListenerState::Listening));
        assert!(r.ready());
        supervise(
            r.clone(),
            info(ListenerState::Listening),
            async { Err(std::io::Error::other("boom")) },
            stop.clone(),
        )
        .await;
        assert_eq!(state(&r), ListenerState::Failed { error: "boom".into() });
        assert!(!r.ready());

        let r = registry();
        supervise(r.clone(), info(ListenerState::Listening), async { Ok(()) }, stop.clone()).await;
        assert_eq!(state(&r), ListenerState::Failed { error: "stopped unexpectedly".into() });

        let (tx, stop) = watch::channel(false);
        let r = registry();
        tx.send(true).unwrap();
        supervise(r.clone(), info(ListenerState::Listening), async { Ok(()) }, stop).await;
        assert_eq!(state(&r), ListenerState::Stopped);
    }
}
