//! The telnet listener: accepts connections, checks the source network, and
//! runs a mailbox session on each.

use std::net::SocketAddr;
use std::sync::Arc;

use ferrite_config::Cidr;
use ferrite_mailbox::{Context, Ended, Identity, Terminal};
use ferrite_telnet::TelnetTerminal;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::registry::{ListenerInfo, ListenerState, Registry};

pub async fn serve(
    addr: SocketAddr,
    permit: Vec<Cidr>,
    cx: Arc<Context>,
    registry: Arc<Registry>,
    mut stop: watch::Receiver<bool>,
) {
    let record = |state| {
        registry.set_listener(ListenerInfo {
            name: "telnet".into(),
            transport: "tcp".into(),
            address: addr.to_string(),
            state,
        })
    };
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(%addr, error = %e, "telnet listener failed to start");
            record(ListenerState::Failed { error: e.to_string() });
            return;
        }
    };
    tracing::info!(%addr, "telnet listening");
    record(ListenerState::Listening);

    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    if !ferrite_config::permits(&permit, peer.ip()) {
                        tracing::info!(%peer, "telnet connection refused by access list");
                        continue;
                    }
                    tokio::spawn(session(stream, peer, cx.clone(), registry.clone()));
                }
                Err(e) => tracing::warn!(error = %e, "telnet accept failed"),
            },
            _ = stop.wait_for(|s| *s) => break,
        }
    }
}

async fn session(stream: TcpStream, peer: SocketAddr, cx: Arc<Context>, registry: Arc<Registry>) {
    let _guard = registry.session("telnet", &peer.to_string());
    let _ = stream.set_nodelay(true);
    let mut t = TelnetTerminal::new(stream, format!("telnet {peer}"));
    if t.start().await.is_err() {
        return;
    }
    match ferrite_mailbox::run(&mut t, &cx, Identity::Password).await {
        Ok(Ended::Forwarding { login, sid }) => {
            tracing::warn!(%peer, %login, %sid, "forwarding requested over telnet; not available yet (M6)");
            let _ = t.write_text("*** BBS forwarding over telnet isn't available yet.\n").await;
        }
        Ok(ended) => tracing::info!(%peer, ?ended, "telnet session ended"),
        Err(e) => tracing::debug!(%peer, error = %e, "telnet session ended with an error"),
    }
}
