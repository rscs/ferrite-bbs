//! The ferrite-bbs configuration file: schema, validation, and loading.
//!
//! The file is TOML and is parsed strictly. An unknown key, a value of the wrong
//! type, or an invalid value (such as a malformed callsign) stops startup with the
//! file name, line, column, and reason. A trailing comment is a comment and never
//! becomes an extra argument, which was the JNOS failure behind review item 2.
//!
//! Secrets (passcodes, passwords) live in a separate file named by
//! `paths.secrets_file`, so the main file can be shared when asking for help.
//! Secrets are never serialized, so `status` never shows them.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use ferrite_core::Callsign;
use serde::{Deserialize, Serialize};

/// The main configuration file.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub station: Station,
    #[serde(default)]
    pub paths: Paths,
    #[serde(default)]
    pub log: Log,
    #[serde(default)]
    pub admin: Admin,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Station {
    /// The station's callsign, used as the BBS's own address.
    pub callsign: Callsign,
    /// The station's DNS name, if it has one (for SMTP and the web UI).
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Paths {
    /// Where the database and logs live. A relative path is relative to the
    /// directory containing the config file.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// The secrets file. Relative paths as for `data_dir`.
    pub secrets_file: Option<PathBuf>,
    /// The routing rules. Relative paths as for `data_dir`.
    #[serde(default = "default_routes_file")]
    pub routes_file: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            secrets_file: None,
            routes_file: default_routes_file(),
        }
    }
}

fn default_routes_file() -> PathBuf {
    PathBuf::from("routes.toml")
}

impl Paths {
    /// The message database.
    pub fn database(&self) -> PathBuf {
        self.data_dir.join("ferrite.db")
    }
}

fn default_data_dir() -> PathBuf {
    if cfg!(target_os = "linux") {
        PathBuf::from("/var/lib/ferrite-bbs")
    } else {
        PathBuf::from("data")
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Log {
    /// The default level for everything.
    #[serde(default)]
    pub level: LogLevel,
    #[serde(default)]
    pub format: LogFormat,
    /// Per-subsystem levels, for example `fwd = "debug"`. A subsystem name is the
    /// crate name without the `ferrite-` prefix.
    #[serde(default)]
    pub subsystems: BTreeMap<Subsystem, LogLevel>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable lines. Under systemd these go to the journal.
    #[default]
    Text,
    /// One JSON object per line.
    Json,
}

/// A subsystem name in `[log.subsystems]`: lower-case letters, digits, and `_`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Subsystem(String);

impl Subsystem {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The `tracing` target prefix for this subsystem's crate.
    pub fn target(&self) -> String {
        format!("ferrite_{}", self.0)
    }
}

impl<'de> Deserialize<'de> for Subsystem {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let valid = !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if valid {
            Ok(Self(s))
        } else {
            Err(serde::de::Error::custom(format!(
                "invalid subsystem name {s:?}: use lower-case letters, digits, and _"
            )))
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Admin {
    /// The local admin endpoint used by `status` and the other CLI commands. A
    /// Unix domain socket path, or a named pipe (`\\.\pipe\name`) on Windows.
    pub socket: Option<PathBuf>,
}

/// The secrets file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    /// The APRS-IS passcode for the station's callsign.
    pub aprs_passcode: Option<u16>,
}

/// A loaded configuration with paths resolved.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub config: Config,
    pub secrets: Secrets,
    /// The config file, as given.
    pub path: PathBuf,
    /// Problems that don't stop startup, such as a secrets file other users can
    /// read. The caller logs these.
    pub warnings: Vec<String>,
}

impl Loaded {
    /// The admin endpoint in effect: the configured one, or the platform default.
    pub fn admin_socket(&self) -> PathBuf {
        match &self.config.admin.socket {
            Some(p) => p.clone(),
            None => default_admin_socket(&self.config.paths.data_dir),
        }
    }
}

/// The default admin endpoint for this platform.
pub fn default_admin_socket(data_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"\\.\pipe\ferrite-bbs")
    } else if cfg!(target_os = "linux") {
        // systemd's RuntimeDirectory=ferrite-bbs creates this directory.
        PathBuf::from("/run/ferrite-bbs/admin.sock")
    } else {
        data_dir.join("admin.sock")
    }
}

/// The default config file location for this platform.
pub fn default_config_path() -> PathBuf {
    if cfg!(target_os = "linux") {
        PathBuf::from("/etc/ferrite-bbs/ferrite.toml")
    } else {
        PathBuf::from("ferrite.toml")
    }
}

/// Why a config couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: std::io::Error },
    /// A syntax or schema error, at a known place in the file.
    #[error("{}:{line}:{column}: {message}", path.display())]
    Parse { path: PathBuf, line: usize, column: usize, message: String },
    /// A syntax or schema error with no position.
    #[error("{}: {message}", path.display())]
    Invalid { path: PathBuf, message: String },
}

/// Reads, parses, and validates the config file at `path`, then the secrets file
/// it names, if any.
pub fn load(path: &Path) -> Result<Loaded, ConfigError> {
    let text = read(path)?;
    let mut config: Config = parse(path, &text)?;

    let base = path.parent().unwrap_or(Path::new(""));
    config.paths.data_dir = resolve(base, &config.paths.data_dir);
    config.paths.secrets_file = config.paths.secrets_file.as_deref().map(|p| resolve(base, p));
    config.paths.routes_file = resolve(base, &config.paths.routes_file);
    if let Some(socket) = &config.admin.socket
        && !is_pipe_name(socket)
    {
        config.admin.socket = Some(resolve(base, socket));
    }

    let mut warnings = Vec::new();
    let secrets = match &config.paths.secrets_file {
        None => Secrets::default(),
        Some(sp) => {
            let text = read(sp)?;
            if let Some(w) = permissions_warning(sp) {
                warnings.push(w);
            }
            parse(sp, &text)?
        }
    };

    Ok(Loaded { config, secrets, path: path.to_path_buf(), warnings })
}

fn read(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|source| ConfigError::Io { path: path.into(), source })
}

fn parse<T: serde::de::DeserializeOwned>(path: &Path, text: &str) -> Result<T, ConfigError> {
    toml::from_str(text).map_err(|e| {
        let message = e.message().trim_end().to_string();
        match e.span() {
            Some(span) => {
                let (line, column) = line_column(text, span.start);
                ConfigError::Parse { path: path.into(), line, column, message }
            }
            None => ConfigError::Invalid { path: path.into(), message },
        }
    })
}

/// 1-based line and column (in characters) of byte offset `offset` in `text`.
fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..offset.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let column = before[line_start..].chars().count() + 1;
    (line, column)
}

fn resolve(base: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
}

fn is_pipe_name(p: &Path) -> bool {
    p.to_string_lossy().starts_with(r"\\.\pipe\")
}

#[cfg(unix)]
fn permissions_warning(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode();
    (mode & 0o077 != 0).then(|| {
        format!(
            "{}: secrets file is readable by other users (mode {:o}); use chmod 600",
            path.display(),
            mode & 0o777
        )
    })
}

#[cfg(not(unix))]
fn permissions_warning(_path: &Path) -> Option<String> {
    None
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::File::create(&p).unwrap().write_all(text.as_bytes()).unwrap();
        p
    }

    fn parse_err(text: &str) -> ConfigError {
        let dir = tempfile::tempdir().unwrap();
        let p = write(dir.path(), "ferrite.toml", text);
        load(&p).unwrap_err()
    }

    #[test]
    fn minimal_file_gets_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let p = write(dir.path(), "ferrite.toml", "[station]\ncallsign = \"q1abc\"\n");
        let loaded = load(&p).unwrap();
        assert_eq!(loaded.config.station.callsign.to_string(), "Q1ABC");
        assert_eq!(loaded.config.log.level, LogLevel::Info);
        assert!(loaded.warnings.is_empty());
    }

    #[test]
    fn trailing_comment_is_only_a_comment() {
        let dir = tempfile::tempdir().unwrap();
        let text = "[station]\ncallsign = \"Q1ABC\"   # the station call\n";
        let loaded = load(&write(dir.path(), "ferrite.toml", text)).unwrap();
        assert_eq!(loaded.config.station.callsign.to_string(), "Q1ABC");
    }

    #[test]
    fn unknown_key_reports_file_and_line() {
        let err = parse_err("[station]\ncallsign = \"Q1ABC\"\ncalsign = \"X\"\n");
        let ConfigError::Parse { line, message, .. } = &err else { panic!("{err:?}") };
        assert_eq!(*line, 3);
        assert!(message.contains("calsign"), "{message}");
        assert!(err.to_string().contains("ferrite.toml:3:"), "{err}");
    }

    #[test]
    fn invalid_callsign_reports_its_line() {
        let err = parse_err("# station\n[station]\ncallsign = \"QNODE\"\n");
        let ConfigError::Parse { line, message, .. } = &err else { panic!("{err:?}") };
        assert_eq!(*line, 3);
        assert!(message.contains("invalid callsign"), "{message}");
    }

    #[test]
    fn bad_log_level_and_subsystem() {
        let err = parse_err("[station]\ncallsign = \"Q1ABC\"\n[log]\nlevel = \"loud\"\n");
        assert!(matches!(err, ConfigError::Parse { line: 4, .. }), "{err:?}");
        let err =
            parse_err("[station]\ncallsign = \"Q1ABC\"\n[log.subsystems]\n\"Fwd!\" = \"debug\"\n");
        assert!(err.to_string().contains("invalid subsystem name"), "{err}");
    }

    #[test]
    fn missing_station_is_an_error() {
        let err = parse_err("[log]\nlevel = \"debug\"\n");
        assert!(err.to_string().contains("station"), "{err}");
    }

    #[test]
    fn relative_paths_resolve_against_the_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "secrets.toml", "aprs_passcode = 12345\n");
        let text = "[station]\ncallsign = \"Q1ABC\"\n\
                    [paths]\ndata_dir = \"db\"\nsecrets_file = \"secrets.toml\"\n";
        let loaded = load(&write(dir.path(), "ferrite.toml", text)).unwrap();
        assert_eq!(loaded.config.paths.data_dir, dir.path().join("db"));
        assert_eq!(loaded.secrets.aprs_passcode, Some(12345));
    }

    #[test]
    fn secrets_errors_name_the_secrets_file() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "secrets.toml", "aprs_pascode = 1\n");
        let text = "[station]\ncallsign = \"Q1ABC\"\n[paths]\nsecrets_file = \"secrets.toml\"\n";
        let err = load(&write(dir.path(), "ferrite.toml", text)).unwrap_err();
        assert!(err.to_string().contains("secrets.toml:1:"), "{err}");
    }

    #[test]
    fn missing_file_is_an_io_error() {
        let err = load(Path::new("does-not-exist.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Io { .. }));
    }

    #[test]
    fn line_column_counts_characters() {
        let text = "a\nbé = 1\n";
        let offset = text.find('=').unwrap();
        assert_eq!(line_column(text, offset), (2, 4));
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_secrets_warn() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sp = write(dir.path(), "secrets.toml", "");
        std::fs::set_permissions(&sp, std::fs::Permissions::from_mode(0o644)).unwrap();
        let text = "[station]\ncallsign = \"Q1ABC\"\n[paths]\nsecrets_file = \"secrets.toml\"\n";
        let loaded = load(&write(dir.path(), "ferrite.toml", text)).unwrap();
        assert_eq!(loaded.warnings.len(), 1);
    }
}
