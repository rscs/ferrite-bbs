//! The local admin endpoint: a Unix domain socket, or a named pipe on Windows.
//!
//! The protocol is one JSON object per line. The client sends a request such as
//! `{"command":"status"}` and gets back one response line. A connection may carry
//! several requests. Access control is the socket's file permissions (0660) on
//! Unix. On Windows it is the pipe's default security, which allows only local
//! clients, and write access only to the owner and administrators.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;

use crate::registry::{ListenerInfo, ListenerState, Registry, StatusReport};

/// Longest request line accepted, in bytes.
const MAX_REQUEST: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum Request {
    Status,
    /// Forward now, to one partner or all.
    ForwardKick {
        partner: Option<String>,
    },
    /// Send NODES now.
    NodesBroadcast,
    /// Reload the configuration.
    Reload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Status(Box<StatusReport>),
    Ok { message: String },
    Error { message: String },
}

fn handle(request: &str, registry: &Registry) -> Response {
    match serde_json::from_str::<Request>(request) {
        Ok(Request::Status) => Response::Status(Box::new(registry.status())),
        Ok(Request::ForwardKick { partner }) => {
            let who = partner.clone().unwrap_or_else(|| "all partners".into());
            match registry.kick(partner) {
                Ok(()) => Response::Ok {
                    message: format!(
                        "asked the scheduler to forward to {who} now; `status` shows the result"
                    ),
                },
                Err(e) => Response::Error { message: e },
            }
        }
        Ok(Request::Reload) => match registry.reload() {
            Ok(message) => Response::Ok { message },
            Err(message) => Response::Error { message: format!("not reloaded: {message}") },
        },
        Ok(Request::NodesBroadcast) => match registry.broadcast() {
            Ok(()) => Response::Ok { message: "NODES broadcast sent".into() },
            Err(e) => Response::Error { message: e.into() },
        },
        Err(e) => Response::Error { message: format!("bad request: {e}") },
    }
}

/// Serves requests on one connection until the client closes it.
async fn serve_connection<S>(stream: S, registry: Arc<Registry>) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    let mut lines = BufReader::new(read);
    let mut line = String::new();
    loop {
        line.clear();
        let n = (&mut lines).take(MAX_REQUEST as u64 + 1).read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        if n > MAX_REQUEST {
            bail!("admin request longer than {MAX_REQUEST} bytes");
        }
        let response = handle(line.trim_end(), &registry);
        let mut out = serde_json::to_vec(&response)?;
        out.push(b'\n');
        write.write_all(&out).await?;
        write.flush().await?;
    }
}

fn spawn_connection<S>(stream: S, registry: Arc<Registry>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        if let Err(e) = serve_connection(stream, registry).await {
            tracing::debug!(error = %e, "admin connection ended with an error");
        }
    });
}

fn record(registry: &Registry, transport: &str, endpoint: &Path, state: ListenerState) {
    registry.set_listener(ListenerInfo {
        name: "admin".into(),
        transport: transport.into(),
        address: endpoint.display().to_string(),
        state,
    });
}

/// Binds the admin endpoint and serves it until `shutdown` turns true.
///
/// Returns an error without serving if another daemon already owns the endpoint.
/// Any other bind failure is recorded in the registry and logged, and the daemon
/// keeps running without an admin endpoint.
pub async fn serve(
    endpoint: &Path,
    registry: Arc<Registry>,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    imp::serve(endpoint, registry, shutdown).await
}

/// Sends one request to a running daemon and returns its response.
pub async fn request(endpoint: &Path, req: &Request) -> anyhow::Result<Response> {
    let stream = imp::connect(endpoint)
        .await
        .with_context(|| format!("can't reach the daemon at {}", endpoint.display()))?;
    let (read, mut write) = tokio::io::split(stream);
    let mut out = serde_json::to_vec(req)?;
    out.push(b'\n');
    write.write_all(&out).await?;
    write.flush().await?;
    let mut line = String::new();
    BufReader::new(read).read_line(&mut line).await?;
    if line.is_empty() {
        bail!("the daemon closed the connection without answering");
    }
    serde_json::from_str(&line).map_err(|e| anyhow::Error::new(Unreadable(e.to_string())))
}

/// The daemon answered, but this program couldn't read the answer: most
/// likely a different version (A36.2). Told apart from no answer at all.
#[derive(Debug)]
pub struct Unreadable(pub String);

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the daemon answered, but this ferrite-bbs couldn't read its reply ({}); \
             is it a different version?",
            self.0
        )
    }
}

impl std::error::Error for Unreadable {}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::{UnixListener, UnixStream};

    pub async fn connect(endpoint: &Path) -> std::io::Result<UnixStream> {
        UnixStream::connect(endpoint).await
    }

    pub async fn serve(
        endpoint: &Path,
        registry: Arc<Registry>,
        mut shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        if endpoint.exists() {
            if UnixStream::connect(endpoint).await.is_ok() {
                bail!("another ferrite-bbs is already running: {} answers", endpoint.display());
            }
            // Left behind by a daemon that didn't shut down cleanly.
            std::fs::remove_file(endpoint)
                .with_context(|| format!("removing stale socket {}", endpoint.display()))?;
        }
        if let Some(parent) = endpoint.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }

        let bound = UnixListener::bind(endpoint).and_then(|l| {
            std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o660))?;
            Ok(l)
        });
        let listener = match bound {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(endpoint = %endpoint.display(), error = %e, "admin socket failed to start");
                record(&registry, "unix", endpoint, ListenerState::Failed { error: e.to_string() });
                return Ok(());
            }
        };
        tracing::info!(endpoint = %endpoint.display(), "admin socket listening");
        record(&registry, "unix", endpoint, ListenerState::Listening);

        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => spawn_connection(stream, registry.clone()),
                    Err(e) => tracing::warn!(error = %e, "admin accept failed"),
                },
                _ = shutdown.wait_for(|stop| *stop) => break,
            }
        }
        let _ = std::fs::remove_file(endpoint);
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::time::Duration;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, ServerOptions};

    /// Windows error code when every instance of a pipe is busy.
    const ERROR_PIPE_BUSY: i32 = 231;
    /// Windows error code when a first pipe instance already exists.
    const ERROR_ACCESS_DENIED: i32 = 5;

    pub async fn connect(endpoint: &Path) -> std::io::Result<NamedPipeClient> {
        let mut tries = 0;
        loop {
            match ClientOptions::new().open(endpoint) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 20 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                other => return other,
            }
        }
    }

    pub async fn serve(
        endpoint: &Path,
        registry: Arc<Registry>,
        mut shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let first = ServerOptions::new().first_pipe_instance(true).create(endpoint);
        let mut server = match first {
            Ok(s) => s,
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                bail!("another ferrite-bbs is already running: {} exists", endpoint.display());
            }
            Err(e) => {
                tracing::error!(endpoint = %endpoint.display(), error = %e, "admin pipe failed to start");
                record(&registry, "pipe", endpoint, ListenerState::Failed { error: e.to_string() });
                return Ok(());
            }
        };
        tracing::info!(endpoint = %endpoint.display(), "admin pipe listening");
        record(&registry, "pipe", endpoint, ListenerState::Listening);

        loop {
            tokio::select! {
                connected = server.connect() => {
                    if let Err(e) = connected {
                        tracing::warn!(error = %e, "admin pipe connect failed");
                        continue;
                    }
                    // Create the next instance before handing this one off, so a
                    // client never finds the pipe missing.
                    let next = ServerOptions::new().create(endpoint)?;
                    let conn = std::mem::replace(&mut server, next);
                    spawn_connection(conn, registry.clone());
                }
                _ = shutdown.wait_for(|stop| *stop) => break,
            }
        }
        Ok(())
    }
}
