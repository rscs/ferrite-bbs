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
/// shown in `status` while `handle` runs.
pub async fn serve<F, Fut>(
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
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    if !ferrite_config::permits(&permit.get(), peer.ip()) {
                        tracing::info!(service = name, %peer, "connection refused by access list");
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    let (handle, registry) = (handle.clone(), registry.clone());
                    tokio::spawn(async move {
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
