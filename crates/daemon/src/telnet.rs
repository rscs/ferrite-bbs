//! The mailbox over telnet.

use std::net::SocketAddr;
use std::sync::Arc;

use ferrite_mailbox::{Context, Ended, Identity, Terminal};
use ferrite_telnet::TelnetTerminal;
use tokio::net::TcpStream;

pub async fn session(stream: TcpStream, peer: SocketAddr, cx: Arc<Context>) {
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
