//! The mailbox over telnet. A BBS partner that sends its SID is handed to the
//! forwarder on the same connection.

use std::net::SocketAddr;
use std::sync::Arc;

use ferrite_fwd::Forwarder;
use ferrite_mailbox::{Context, Ended, Identity};
use ferrite_telnet::TelnetTerminal;
use tokio::net::TcpStream;

pub async fn session(stream: TcpStream, peer: SocketAddr, cx: Arc<Context>, fwd: Arc<Forwarder>) {
    let mut t = TelnetTerminal::new(stream, format!("telnet {peer}"));
    // Ask for the window size, for paging.
    if t.start().await.is_err() {
        return;
    }
    match ferrite_mailbox::run(&mut t, &cx, Identity::Password).await {
        Ok(Ended::Forwarding { login, sid }) => {
            crate::forward::answer(&mut t, &fwd, &login, &sid).await
        }
        Ok(ended) => tracing::info!(%peer, ?ended, "telnet session ended"),
        Err(e) => tracing::debug!(%peer, error = %e, "telnet session ended with an error"),
    }
}
