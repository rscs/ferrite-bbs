//! The BBS prompt over SSH (RFC 4251-4254, via `russh` with `ring`).
//!
//! - Logins are BBS accounts: their password, or a public key the user has
//!   registered (`ferrite-bbs user key add`, or the web settings page).
//!   Ed25519 keys only: RSA support pulls in a crate with an open timing
//!   advisory.
//! - A shell request gets the mailbox, already logged in. With a pty, the
//!   server echoes and edits the line (backspace, Ctrl-U, Ctrl-C); without
//!   one (`ssh -T`), lines arrive as the client's terminal sends them.
//! - Commands (`ssh host something`), port forwarding, and subsystems are
//!   refused.
//! - The host key is an Ed25519 key, made on first start and kept in a file.

mod terminal;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ferrite_mailbox::{Context, Ended, Identity};
use ferrite_store::User;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{HashAlg, LineEnding};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

pub use terminal::SshTerminal;

pub struct Server {
    pub mailbox: Arc<Context>,
    config: Arc<russh::server::Config>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

impl Server {
    pub fn new(mailbox: Arc<Context>, host_key: PrivateKey) -> Self {
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::PublicKey);
        methods.push(MethodKind::Password);
        let config = russh::server::Config {
            server_id: russh::SshId::Standard(
                format!("SSH-2.0-ferrite_bbs_{}", env!("CARGO_PKG_VERSION")).into(),
            ),
            methods,
            keys: vec![host_key],
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::ZERO),
            max_auth_attempts: 6,
            inactivity_timeout: Some(Duration::from_secs(60 * 60)),
            keepalive_interval: Some(Duration::from_secs(60)),
            nodelay: true,
            ..Default::default()
        };
        Self { mailbox, config: Arc::new(config) }
    }

    /// Serves one connection to the end.
    pub async fn session<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
    ) -> io::Result<()> {
        let conn = Conn { server: self.clone(), peer, user: None, channels: HashMap::new() };
        let running = russh::server::run_stream(self.config.clone(), stream, conn)
            .await
            .map_err(io::Error::other)?;
        running.await.map_err(io::Error::other)
    }
}

/// One SSH connection.
struct Conn {
    server: Arc<Server>,
    peer: SocketAddr,
    user: Option<User>,
    channels: HashMap<ChannelId, Chan>,
}

#[derive(Default)]
struct Chan {
    pty: bool,
    /// Keystrokes for the running mailbox session.
    input: Option<mpsc::Sender<Vec<u8>>>,
}

impl Conn {
    async fn user(&self, login: &str) -> Option<User> {
        let login = login.trim().to_uppercase();
        let u =
            self.server.mailbox.store.call(move |s| s.user_by_login(&login)).await.ok()?.ok()?;
        u.filter(|u| !u.has_role("disabled"))
    }

    async fn has_key(&self, user: &User, key: &PublicKey) -> bool {
        let Ok(wanted) = key_line(key) else { return false };
        let id = user.id;
        match self.server.mailbox.store.call(move |s| s.ssh_keys(id)).await {
            Ok(Ok(keys)) => keys.contains(&wanted),
            _ => false,
        }
    }
}

impl russh::server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        match ferrite_mailbox::auth::verify(&self.server.mailbox.store, user, password).await {
            Some(u) => {
                tracing::info!(peer = %self.peer, login = %u.login, "ssh: password login");
                self.user = Some(u);
                Ok(Auth::Accept)
            }
            None => {
                tracing::info!(peer = %self.peer, login = user, "ssh: login failed");
                Ok(Auth::reject())
            }
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        // Turn away keys we don't know before the client signs with them.
        Ok(match self.user(user).await {
            Some(u) if self.has_key(&u, offer.public_key).await => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        match self.user(user).await {
            Some(u) if self.has_key(&u, key.public_key).await => {
                tracing::info!(peer = %self.peer, login = %u.login, "ssh: key login");
                self.user = Some(u);
                Ok(Auth::Accept)
            }
            _ => Ok(Auth::reject()),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.channels.len() >= 2 {
            drop(reply); // refused
            return Ok(());
        }
        self.channels.insert(channel.id(), Chan::default());
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _cols: u32,
        _rows: u32,
        _pix_w: u32,
        _pix_h: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.channels.get_mut(&channel) {
            Some(c) => {
                c.pty = true;
                session.channel_success(channel)
            }
            None => session.channel_failure(channel),
        }
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (Some(user), Some(chan)) = (self.user.clone(), self.channels.get_mut(&channel)) else {
            return session.channel_failure(channel);
        };
        if chan.input.is_some() {
            return session.channel_failure(channel);
        }
        let (tx, rx) = mpsc::channel(64);
        chan.input = Some(tx);
        let handle = session.handle();
        let term =
            SshTerminal::new(rx, handle.clone(), channel, chan.pty, format!("ssh {}", self.peer));
        let (cx, peer) = (self.server.mailbox.clone(), self.peer);
        tokio::spawn(async move {
            let mut term = term;
            match ferrite_mailbox::run(&mut term, &cx, Identity::Account(user)).await {
                Ok(Ended::Forwarding { login, .. }) => {
                    tracing::info!(%peer, login, "ssh: forwarding isn't offered over SSH");
                }
                Ok(ended) => tracing::info!(%peer, ?ended, "ssh session ended"),
                Err(e) => tracing::debug!(%peer, error = %e, "ssh session ended with an error"),
            }
            let _ = handle.exit_status_request(channel, 0).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
        });
        session.channel_success(channel)
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(
            channel,
            b"Commands aren't supported here: connect without one for the BBS.\r\n".to_vec(),
        )?;
        session.channel_failure(channel)?;
        session.close(channel)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(tx) = self.channels.get(&channel).and_then(|c| c.input.clone()) {
            // The session reads at its own pace; a full queue waits here,
            // which holds back the client through SSH flow control.
            let _ = tx.send(data.to_vec()).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(c) = self.channels.get_mut(&channel) {
            c.input = None;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }
}

/// A public key in the stored form: `algorithm base64`, no comment.
fn key_line(key: &PublicKey) -> Result<String, String> {
    let mut k = key.clone();
    k.set_comment("");
    k.to_openssh().map(|s| s.trim().to_string()).map_err(|e| e.to_string())
}

/// Checks a key the user pasted (`ssh-ed25519 AAAA... comment`) and returns
/// it in the stored form, with its SHA-256 fingerprint.
pub fn parse_key(line: &str) -> Result<(String, String), String> {
    let key = PublicKey::from_openssh(line.trim())
        .map_err(|e| format!("not an OpenSSH public key: {e}"))?;
    if key.algorithm() != russh::keys::Algorithm::Ed25519 {
        return Err(format!("{} keys aren't supported here: use an Ed25519 key", key.algorithm()));
    }
    Ok((key_line(&key)?, key.fingerprint(HashAlg::Sha256).to_string()))
}

/// The SHA-256 fingerprint of a stored key, for listings.
pub fn fingerprint(stored: &str) -> String {
    PublicKey::from_openssh(stored)
        .map(|k| k.fingerprint(HashAlg::Sha256).to_string())
        .unwrap_or_else(|_| "(unreadable key)".into())
}

/// Loads the host key, or makes one (Ed25519) and saves it, readable only by
/// the owner.
pub fn host_key(path: &Path) -> io::Result<PrivateKey> {
    match std::fs::read_to_string(path) {
        Ok(text) => PrivateKey::from_openssh(text).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|e| io::Error::other(e.to_string()))?;
            let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
            key.set_comment("ferrite-bbs host key");
            let text = key.to_openssh(LineEnding::LF).map_err(io::Error::other)?;
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            write_private(path, text.as_bytes())?;
            tracing::info!(path = %path.display(), fingerprint = %key.fingerprint(HashAlg::Sha256), "ssh: made a host key");
            Ok(key)
        }
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(data)
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        let dir = std::env::temp_dir().join(format!("ferrite-ssh-test-{}", std::process::id()));
        let path = dir.join("host_key");
        let _ = std::fs::remove_file(&path);
        let made = host_key(&path).unwrap();
        let again = host_key(&path).unwrap();
        assert_eq!(made.public_key(), again.public_key(), "kept and reloaded");
        let line = made.public_key().to_openssh().unwrap();
        let (stored, fp) = parse_key(&format!("{line} someone@example.org")).unwrap();
        assert!(stored.starts_with("ssh-ed25519 ") && !stored.contains("example.org"), "{stored}");
        assert!(fp.starts_with("SHA256:"));
        assert_eq!(fingerprint(&stored), fp);
        assert!(parse_key("ssh-ed25519 notbase64").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
