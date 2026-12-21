//! TLS for the station's services: SMTP (STARTTLS and implicit), IMAP, NNTP,
//! IRC, and HTTPS.
//!
//! The certificate chain and private key are PEM files named in the config,
//! typically kept up to date by certbot. [`Tls::watch`] checks the files'
//! contents (not just their times, which a copy can keep) and swaps in the
//! new certificate when they change and load. Existing connections keep the
//! one they started with.
//!
//! rustls with the `ring` provider; no OpenSSL.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};

pub use tokio_rustls::TlsAcceptor;
pub use tokio_rustls::server::TlsStream;

/// A stream a protocol can run over before and after TLS, so a session can
/// upgrade (STARTTLS) without its code being generic twice over.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A boxed [`Io`].
pub type BoxIo = Box<dyn Io>;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("{path}: {source}")]
    Read { path: String, source: io::Error },
    #[error("{path}: no certificates in the file")]
    NoCerts { path: String },
    #[error("{path}: {message}")]
    Pem { path: String, message: String },
    #[error("the certificate and key don't work together: {0}")]
    Config(#[from] rustls::Error),
}

#[derive(Debug)]
struct Loaded {
    config: Arc<ServerConfig>,
    /// SHA-256 of the two files as loaded, to see when they change.
    files: [Vec<u8>; 2],
    /// SHA-256 of the leaf certificate, for the log.
    fingerprint: String,
}

/// The current server certificate.
#[derive(Debug)]
pub struct Tls {
    cert: PathBuf,
    key: PathBuf,
    current: RwLock<Loaded>,
}

/// The crypto provider: `ring`.
///
/// rustls marks it deprecated because it lacks post-quantum key exchange; the
/// provider that has it (aws-lc-rs) includes OpenSSL-licensed code, which this
/// project's permissive-only dependency policy (`deny.toml`) excludes. Revisit
/// when a permissively licensed post-quantum provider is available.
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn digest(bytes: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().to_vec()
}

/// The files' digests now; unreadable files digest as nothing.
fn digests(cert: &Path, key: &Path) -> [Vec<u8>; 2] {
    [cert, key].map(|p| std::fs::read(p).map(|b| digest(&b)).unwrap_or_default())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The server config, and the leaf certificate's fingerprint.
fn build(cert: &Path, key: &Path) -> Result<(ServerConfig, String), TlsError> {
    let shown = |p: &Path| p.display().to_string();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| TlsError::Pem { path: shown(cert), message: e.to_string() })?
        .collect::<Result<_, _>>()
        .map_err(|e| TlsError::Pem { path: shown(cert), message: e.to_string() })?;
    if certs.is_empty() {
        return Err(TlsError::NoCerts { path: shown(cert) });
    }
    let fingerprint = hex(&digest(certs[0].as_ref()));
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| TlsError::Pem { path: shown(key), message: e.to_string() })?;
    let provider = provider();
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok((config, fingerprint))
}

impl Tls {
    /// Loads the certificate chain and key. Fails if either is missing or they
    /// don't match.
    pub fn load(cert: &Path, key: &Path) -> Result<Arc<Self>, TlsError> {
        for p in [cert, key] {
            std::fs::metadata(p)
                .map_err(|source| TlsError::Read { path: p.display().to_string(), source })?;
        }
        let files = digests(cert, key);
        let (config, fingerprint) = build(cert, key)?;
        Ok(Arc::new(Self {
            cert: cert.into(),
            key: key.into(),
            current: RwLock::new(Loaded { config: Arc::new(config), files, fingerprint }),
        }))
    }

    /// The SHA-256 fingerprint of the certificate in use (hex).
    pub fn fingerprint(&self) -> String {
        self.current.read().unwrap_or_else(|e| e.into_inner()).fingerprint.clone()
    }

    /// An acceptor for one new connection, with the current certificate.
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.current.read().unwrap_or_else(|e| e.into_inner()).config.clone())
    }

    /// Reloads if either file's contents have changed (F83). A bad or
    /// half-written new pair is reported and the old certificate stays in
    /// use; it's tried again on the next check. Returns whether it reloaded.
    pub fn reload_if_changed(&self) -> Result<bool, TlsError> {
        let now = digests(&self.cert, &self.key);
        if self.current.read().unwrap_or_else(|e| e.into_inner()).files == now {
            return Ok(false);
        }
        let (config, fingerprint) = build(&self.cert, &self.key)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) =
            Loaded { config: Arc::new(config), files: now, fingerprint };
        Ok(true)
    }

    /// Checks for new files every `every` until `stop`.
    pub async fn watch(
        self: Arc<Self>,
        every: Duration,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                r = stop.changed() => if r.is_err() || *stop.borrow() { return },
            }
            match self.reload_if_changed() {
                Ok(true) => tracing::info!(
                    cert = %self.cert.display(),
                    sha256 = %self.fingerprint(),
                    "tls: certificate reloaded"
                ),
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "tls: new certificate files don't load; keeping the old one")
                }
            }
        }
    }

    /// Completes a TLS handshake on `stream`.
    pub async fn accept<S: Io + 'static>(&self, stream: S) -> io::Result<BoxIo> {
        let s = tokio::time::timeout(Duration::from_secs(30), self.acceptor().accept(stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))??;
        Ok(Box::new(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A self-signed certificate for `localhost`, written as PEM files.
    fn self_signed(dir: &Path, name: &str) -> (PathBuf, PathBuf, CertificateDer<'static>) {
        let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let (cert, key) = (dir.join(format!("{name}.crt")), dir.join(format!("{name}.key")));
        std::fs::write(&cert, c.cert.pem()).unwrap();
        std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
        (cert, key, c.cert.der().clone())
    }

    /// A client that trusts exactly `root`.
    fn client(root: CertificateDer<'static>) -> tokio_rustls::TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).unwrap();
        let provider = provider();
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    }

    async fn exchange(tls: &Tls, root: CertificateDer<'static>) -> io::Result<String> {
        let (a, b) = tokio::io::duplex(16 * 1024);
        let server = async {
            let mut s = tls.accept(b).await?;
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await?;
            s.write_all(b"pong").await?;
            s.flush().await?;
            Ok::<_, io::Error>(buf)
        };
        let client = async {
            let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let mut c = client(root).connect(name, a).await?;
            c.write_all(b"ping!").await?;
            c.flush().await?;
            let mut buf = [0u8; 4];
            c.read_exact(&mut buf).await?;
            Ok::<_, io::Error>(buf)
        };
        let (s, c) = tokio::join!(server, client);
        let (s, c) = (s?, c?);
        Ok(format!("{}/{}", String::from_utf8_lossy(&s), String::from_utf8_lossy(&c)))
    }

    #[tokio::test]
    async fn handshake_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, root1) = self_signed(dir.path(), "a");
        let tls = Tls::load(&cert, &key).unwrap();
        assert_eq!(exchange(&tls, root1.clone()).await.unwrap(), "ping!/pong");
        assert!(!tls.reload_if_changed().unwrap(), "nothing changed");

        // Renewal: new files at the same paths. Make sure the timestamp moves.
        std::thread::sleep(Duration::from_millis(1100));
        let (c2, k2, root2) = self_signed(dir.path(), "b");
        std::fs::copy(&c2, &cert).unwrap();
        std::fs::copy(&k2, &key).unwrap();
        assert!(tls.reload_if_changed().unwrap());
        assert_eq!(exchange(&tls, root2).await.unwrap(), "ping!/pong");
        assert!(exchange(&tls, root1).await.is_err(), "the old certificate is gone");
    }

    #[test]
    fn bad_files_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, _) = self_signed(dir.path(), "a");
        let (_, other_key, _) = self_signed(dir.path(), "b");
        assert!(matches!(
            Tls::load(&dir.path().join("missing.crt"), &key),
            Err(TlsError::Read { .. })
        ));
        assert!(matches!(Tls::load(&cert, &other_key), Err(TlsError::Config(_))), "mismatched key");
        let empty = dir.path().join("empty.crt");
        std::fs::write(&empty, "").unwrap();
        assert!(matches!(Tls::load(&empty, &key), Err(TlsError::NoCerts { .. })));
        // A broken renewal keeps the old certificate.
        let tls = Tls::load(&cert, &key).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        std::fs::write(&cert, "garbage").unwrap();
        assert!(tls.reload_if_changed().is_err());
        let _ = tls.acceptor();
    }
}
