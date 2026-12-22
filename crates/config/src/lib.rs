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
    #[serde(default)]
    pub access: Access,
    #[serde(default)]
    pub mailbox: Mailbox,
    #[serde(default)]
    pub telnet: Telnet,
    #[serde(default)]
    pub smtp: Smtp,
    #[serde(default)]
    pub pop3: Pop3,
    #[serde(default)]
    pub forward: Forward,
    #[serde(default)]
    pub expire: Expire,
    /// The APRS-IS client. The passcode goes in the secrets file.
    #[serde(default)]
    pub aprs: Aprs,
    #[serde(default)]
    pub web: Listener,
    /// IMAP: `listen` (143, STARTTLS with [tls]) and `listen_tls` (993).
    #[serde(default)]
    pub imap: Listener,
    /// NNTP: `listen` (119, STARTTLS with [tls]) and `listen_tls` (563).
    #[serde(default)]
    pub nntp: Listener,
    #[serde(default)]
    pub ssh: Ssh,
    /// IRC: `listen` (6667) and `listen_tls` (6697). Channels are convers
    /// channels.
    #[serde(default)]
    pub irc: Listener,
    #[serde(default)]
    pub convers: Convers,
    #[serde(default)]
    pub finger: Listener,
    #[serde(default)]
    pub netrom: NetRom,
    /// AXIP/AXUDP ports, one per neighbor.
    #[serde(default)]
    pub axip: Vec<Axip>,
    #[serde(default)]
    pub wp: WhitePages,
    #[serde(default)]
    pub tls: Option<TlsFiles>,
    #[serde(default)]
    pub limits: Limits,
}

/// How many network connections are served at once (F124). A connection
/// beyond a limit is closed as soon as it's accepted. The admin socket isn't
/// counted, so the operator can always get in.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Every listener's connections together.
    #[serde(default = "default_connections")]
    pub connections: usize,
    /// One service's connections (all its addresses together): telnet,
    /// SMTP, POP3, IMAP, NNTP, IRC, SSH, finger, the web.
    #[serde(default = "default_per_service")]
    pub per_service: usize,
    /// HTTPS handshakes in progress at once, inside the web's connections.
    #[serde(default = "default_handshakes")]
    pub handshakes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: default_connections(),
            per_service: default_per_service(),
            handshakes: default_handshakes(),
        }
    }
}

fn default_connections() -> usize {
    512
}

fn default_per_service() -> usize {
    128
}

fn default_handshakes() -> usize {
    32
}

/// The server certificate for every TLS service: PEM files, typically kept up
/// to date by certbot. They're reloaded when they change.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    /// The certificate chain (e.g. certbot's fullchain.pem).
    pub cert: PathBuf,
    /// The private key (e.g. certbot's privkey.pem).
    pub key: PathBuf,
}

/// White Pages: learning users' home BBSs, and telling partners about ours.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WhitePages {
    /// BBSs to send our users' registrations to (JNOS `wp destinations`).
    #[serde(default)]
    pub destinations: Vec<String>,
    /// Hours between updates (JNOS `wp update`). 0 sends none.
    #[serde(default = "default_wp_update_hours")]
    pub update_hours: u64,
    /// Forget entries not refreshed in this many days (JNOS `wp age`), checked
    /// daily whether or not updates are sent. 0 keeps them.
    #[serde(default = "default_wp_age_days")]
    pub age_days: u64,
}

impl Default for WhitePages {
    fn default() -> Self {
        Self {
            destinations: Vec::new(),
            update_hours: default_wp_update_hours(),
            age_days: default_wp_age_days(),
        }
    }
}

fn default_wp_update_hours() -> u64 {
    12
}

fn default_wp_age_days() -> u64 {
    180
}

/// A plain listener: addresses, and an optional access list overriding
/// `[access] permit`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    #[serde(default)]
    pub listen: Vec<std::net::SocketAddr>,
    /// TLS listeners (needs [tls]), e.g. HTTPS on 443.
    #[serde(default)]
    pub listen_tls: Vec<std::net::SocketAddr>,
    #[serde(default)]
    pub permit: Option<Vec<Cidr>>,
    /// IMAP, NNTP, and IRC: accept passwords without TLS even when [tls] is
    /// set (without [tls] they're accepted anyway). For clients that can't do
    /// TLS, on a trusted network. Optional so that setting it where nothing
    /// reads it ([web], [finger]) can be warned about (A35.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_auth: Option<bool>,
}

impl Listener {
    /// `plaintext_auth`, false when it isn't set.
    pub fn plaintext_auth(&self) -> bool {
        self.plaintext_auth.unwrap_or(false)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Station {
    /// The station's callsign, used as the BBS's own address.
    pub callsign: Callsign,
    /// The station's DNS name, if it has one (for SMTP and the web UI).
    pub hostname: Option<String>,
    /// The station's full hierarchical address, e.g. `Q1ABC.#NYC.NY.USA.NOAM`,
    /// used in the From line of mail posted here and in forwarding.
    pub hierarchy: Option<String>,
    /// A test station: nothing goes out. No forwarding calls, internet mail,
    /// APRS-IS, convers link, or AXIP/NET/ROM. Queues still fill, so you can
    /// see what would have been sent. Everything that answers users works.
    #[serde(default)]
    pub isolated: bool,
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

/// Who may connect, by source network. Each listener uses this unless it has
/// its own `permit` list.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    #[serde(default = "default_permit")]
    pub permit: Vec<Cidr>,
}

impl Default for Access {
    fn default() -> Self {
        Self { permit: default_permit() }
    }
}

/// 44net (44.0.0.0/9 and 44.128.0.0/10) and the local host.
fn default_permit() -> Vec<Cidr> {
    ["44.0.0.0/9", "44.128.0.0/10", "127.0.0.0/8", "::1/128"]
        .iter()
        .map(|s| s.parse().expect("built-in network"))
        .collect()
}

impl Access {
    pub fn permits(&self, addr: std::net::IpAddr) -> bool {
        permits(&self.permit, addr)
    }
}

/// True if any network in `list` contains `addr`. An IPv4-mapped IPv6 address
/// is checked as IPv4.
pub fn permits(list: &[Cidr], addr: std::net::IpAddr) -> bool {
    let addr = match addr {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, std::net::IpAddr::V4),
        v4 => v4,
    };
    list.iter().any(|c| c.contains(addr))
}

/// A network in CIDR form: `44.0.0.0/9`, `::1/128`. A bare address means a
/// single host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: std::net::IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        use std::net::IpAddr::{V4, V6};
        match (self.addr, ip) {
            (V4(net), V4(ip)) => {
                let mask =
                    if self.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.prefix)) };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (V6(net), V6(ip)) => {
                let mask =
                    if self.prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(self.prefix)) };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl std::str::FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: std::net::IpAddr =
            addr.trim().parse().map_err(|_| format!("{s:?} isn't an IP network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("{s:?}: bad prefix length"))?,
            None => max,
        };
        Ok(Self { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Serialize for Cidr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// The mailbox (BBS) shared by every transport.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mailbox {
    /// Let callsigns without an account log in as guests, who can read but not
    /// send until a sysop grants more. Like JNOS's `univperm` with
    /// `mbox register on`.
    #[serde(default = "yes")]
    pub guest_login: bool,
    /// Text for the `I` (info) command.
    #[serde(default)]
    pub info: Option<String>,
    /// Commands that connect the user elsewhere, like JNOS's `mbox alias`.
    #[serde(default)]
    pub gateway: Vec<Gateway>,
}

impl Default for Mailbox {
    fn default() -> Self {
        Self { guest_login: true, info: None, gateway: Vec::new() }
    }
}

fn yes() -> bool {
    true
}

/// A gateway command: for example `WX` runs a finger query and `DX` opens a
/// telnet session.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    /// The command the user types, compared without regard to case.
    pub name: String,
    pub kind: GatewayKind,
    /// For finger, `user@host`; for telnet, `host` or `host:port`.
    pub target: String,
    /// Shown in help.
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GatewayKind {
    Finger,
    Telnet,
}

/// The telnet listener for the mailbox.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Telnet {
    /// Addresses to listen on, e.g. `["0.0.0.0:2300", "[::]:2300"]`. Empty means
    /// no telnet listener.
    #[serde(default)]
    pub listen: Vec<std::net::SocketAddr>,
    /// The same mailbox over plain TCP: no telnet negotiation or escaping,
    /// so it's binary-clean and a forwarding partner calling over the
    /// internet can run B1 (as to LinBPQ's FBB port). A partner sends its
    /// login and password as lines, without waiting for prompts.
    #[serde(default)]
    pub listen_raw: Vec<std::net::SocketAddr>,
    /// Overrides `[access] permit` for these listeners, both kinds.
    #[serde(default)]
    pub permit: Option<Vec<Cidr>>,
}

/// The SMTP server and client.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Smtp {
    /// Addresses to listen on, e.g. `["0.0.0.0:25", "0.0.0.0:2525"]`.
    #[serde(default)]
    pub listen: Vec<std::net::SocketAddr>,
    /// Overrides `[access] permit` for connecting at all.
    #[serde(default)]
    pub permit: Option<Vec<Cidr>>,
    /// Clients allowed to relay to other domains. Everyone else may only send
    /// to this station.
    #[serde(default = "default_relay")]
    pub relay: Vec<Cidr>,
    /// The largest message accepted, in bytes.
    #[serde(default = "default_max_size")]
    pub max_size: usize,
    /// Implicit-TLS listeners (port 465): TLS from the first byte. Needs [tls].
    /// The plain listeners offer STARTTLS when [tls] is set.
    #[serde(default)]
    pub listen_tls: Vec<std::net::SocketAddr>,
    /// Send all outgoing mail through this host (`host:port`) instead of
    /// looking up MX records.
    #[serde(default)]
    pub smarthost: Option<String>,
    /// How long to keep retrying a message before returning it, in hours.
    #[serde(default = "default_give_up_hours")]
    pub give_up_hours: u64,
    /// Accept AUTH without TLS even when [tls] is set (without [tls] it's
    /// accepted anyway). For clients that can't do TLS, on a trusted network.
    #[serde(default)]
    pub plaintext_auth: bool,
    /// Outgoing mail (MX hosts or the smarthost) come from this address (one of this host's),
    /// whatever the routing table would pick. Default: the kernel chooses.
    #[serde(default)]
    pub source: Option<std::net::IpAddr>,
}

impl Default for Smtp {
    fn default() -> Self {
        Self {
            listen: Vec::new(),
            permit: None,
            listen_tls: Vec::new(),
            relay: default_relay(),
            max_size: default_max_size(),
            smarthost: None,
            give_up_hours: default_give_up_hours(),
            plaintext_auth: false,
            source: None,
        }
    }
}

/// 44net only, as at the author's station.
fn default_relay() -> Vec<Cidr> {
    ["44.0.0.0/9", "44.128.0.0/10"].iter().map(|s| s.parse().expect("built-in network")).collect()
}

fn default_max_size() -> usize {
    2 * 1024 * 1024
}

fn default_give_up_hours() -> u64 {
    5 * 24
}

/// The POP3 server.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3 {
    /// Addresses to listen on, e.g. `["0.0.0.0:1100"]`. STLS upgrades a
    /// connection when [tls] is set.
    #[serde(default)]
    pub listen: Vec<std::net::SocketAddr>,
    /// Implicit-TLS addresses (port 995); needs [tls].
    #[serde(default)]
    pub listen_tls: Vec<std::net::SocketAddr>,
    /// Accept passwords without TLS even when [tls] is set (without [tls]
    /// they're accepted anyway). Local clients on the same host need this
    /// too. For clients that can't
    /// do TLS, on a trusted network (e.g. 44Net).
    #[serde(default)]
    pub plaintext_auth: bool,
    /// Overrides `[access] permit` for this listener.
    #[serde(default)]
    pub permit: Option<Vec<Cidr>>,
}

/// The `[aprs]` config section.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Aprs {
    /// `host:port` of an APRS-IS server. Empty disables the client.
    #[serde(default)]
    pub server: Option<String>,
    /// The login callsign with SSID, e.g. `Q1ABC-4`. Defaults to the station's.
    #[serde(default)]
    pub callsign: Option<String>,
    /// Server-side filter, e.g. `r/41.05/-73.80/50`.
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub beacon: AprsBeacon,
    /// Where to log received packets. Rotated at `log_max_bytes`.
    #[serde(default)]
    pub log: Option<PathBuf>,
    #[serde(default = "default_aprs_log_max")]
    pub log_max_bytes: u64,
    /// The connection to the APRS-IS server comes from this address (one of this host's),
    /// whatever the routing table would pick. Default: the kernel chooses.
    #[serde(default)]
    pub source: Option<std::net::IpAddr>,
}

fn default_aprs_log_max() -> u64 {
    5 * 1024 * 1024
}

/// Position and status beacons.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AprsBeacon {
    /// Minutes between beacons. 0 turns beacons off.
    #[serde(default = "default_aprs_interval")]
    pub interval_minutes: u64,
    /// Latitude and longitude in decimal degrees (north and east positive).
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
    /// Position ambiguity, 0 to 4: how many trailing digits to blank.
    #[serde(default)]
    pub ambiguity: u8,
    /// Symbol table (`/` or `\`) and symbol code. `/B` is a BBS.
    #[serde(default = "default_aprs_symbol")]
    pub symbol: String,
    /// Text after the position.
    #[serde(default)]
    pub comment: Option<String>,
    /// A ready-made position, e.g. `4103.  N/07348.  WB`, used instead of
    /// latitude/longitude (JNOS's `aprs bc pos` form).
    #[serde(default)]
    pub position: Option<String>,
    /// A status report, sent with each beacon.
    #[serde(default)]
    pub status: Option<String>,
}

impl Default for AprsBeacon {
    fn default() -> Self {
        Self {
            interval_minutes: default_aprs_interval(),
            latitude: None,
            longitude: None,
            ambiguity: 0,
            symbol: default_aprs_symbol(),
            comment: None,
            position: None,
            status: None,
        }
    }
}

fn default_aprs_interval() -> u64 {
    10
}

fn default_aprs_symbol() -> String {
    "/B".into()
}

/// Convers chat: `CONV` at the BBS prompt, IRC, and the host link.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Convers {
    /// This station's name on the convers network. Default: the callsign
    /// in lower case, without SSID.
    #[serde(default)]
    pub host: Option<String>,
    /// The convers hub to link to, `host:port`. Without it, chat is local
    /// to this station. With it, only callsign accounts can send.
    #[serde(default)]
    pub link: Option<String>,
    /// The channel `CONV` joins when none is given.
    #[serde(default)]
    pub default_channel: u16,
    /// The link to the hub comes from this address (one of this host's),
    /// whatever the routing table would pick. Default: the kernel chooses.
    #[serde(default)]
    pub source: Option<std::net::IpAddr>,
}

/// The BBS over SSH.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    /// Addresses to listen on, e.g. `["0.0.0.0:2222"]`.
    #[serde(default)]
    pub listen: Vec<std::net::SocketAddr>,
    /// Overrides `[access] permit` for this listener.
    #[serde(default)]
    pub permit: Option<Vec<Cidr>>,
    /// The host key file, made on first start. Default:
    /// `ssh_host_ed25519_key` in the data directory.
    #[serde(default)]
    pub host_key: Option<PathBuf>,
}

/// Forwarding schedule and checks. Partners themselves are in `routes.toml`;
/// their logins are in the secrets file.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    /// How often to call partners that have mail queued, in minutes.
    #[serde(default = "default_forward_interval")]
    pub interval_minutes: u64,
    /// Hold arriving bulletins older than this many days (JNOS `holdold`).
    /// Set to 0 to accept everything, e.g. for a first bulk sync.
    #[serde(default = "default_hold_days")]
    pub hold_older_than_days: u64,
    /// At most this many partners are called at once. Each partner's call is
    /// its own, so a slow or silent one holds up nobody else.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    /// A session still going after this many minutes is ended (and tried
    /// again on the next round), besides the five minutes allowed for each
    /// line. Allow for the largest messages over the slowest link.
    #[serde(default = "default_max_session_minutes")]
    pub max_session_minutes: u64,
    /// Calls to partners by telnet or TCP come from this address (one of this host's),
    /// whatever the routing table would pick. Default: the kernel chooses.
    #[serde(default)]
    pub source: Option<std::net::IpAddr>,
}

impl Default for Forward {
    fn default() -> Self {
        Self {
            interval_minutes: default_forward_interval(),
            hold_older_than_days: default_hold_days(),
            max_sessions: default_max_sessions(),
            max_session_minutes: default_max_session_minutes(),
            source: None,
        }
    }
}

fn default_max_sessions() -> usize {
    4
}

fn default_max_session_minutes() -> u64 {
    60
}

fn default_forward_interval() -> u64 {
    30
}

fn default_hold_days() -> u64 {
    30
}

/// Expiry: the daily job that retires old bulletins (JNOS `expire`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Expire {
    /// Kill bulletins older than this many days. 0 turns expiry off.
    #[serde(default = "default_bulletin_days")]
    pub bulletin_days: u64,
    /// When to run each day, `HH:MM` UTC.
    #[serde(default = "default_expire_at")]
    pub at: String,
    /// Killed messages are kept (bytes and all) until a purge removes them.
    /// With this set, each daily run also purges those killed everywhere
    /// more than this many days ago that nothing else needs (F138). 0, the
    /// default, keeps them forever; `ferrite-bbs storage` shows what that
    /// costs and purges by hand.
    #[serde(default)]
    pub purge_after_days: u64,
}

impl Default for Expire {
    fn default() -> Self {
        Self {
            bulletin_days: default_bulletin_days(),
            at: default_expire_at(),
            purge_after_days: 0,
        }
    }
}

impl Expire {
    /// `at` as (hour, minute), or `None` if it isn't `HH:MM` with an hour
    /// 0 to 23 and a minute 0 to 59. Loading refuses a config where it isn't.
    pub fn time(&self) -> Option<(i8, i8)> {
        let (h, m) = self.at.trim().split_once(':')?;
        let digits = |s: &str, len: std::ops::RangeInclusive<usize>| {
            len.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
        };
        if !digits(h, 1..=2) || !digits(m, 2..=2) {
            return None;
        }
        let (h, m): (i8, i8) = (h.parse().ok()?, m.parse().ok()?);
        ((0..24).contains(&h) && (0..60).contains(&m)).then_some((h, m))
    }
}

fn default_bulletin_days() -> u64 {
    30
}

fn default_expire_at() -> String {
    "02:15".into()
}

/// The login a partner station gave this station, for calling it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardLogin {
    pub login: String,
    pub password: Option<String>,
}

/// The NET/ROM node.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetRom {
    /// The node's callsign with SSID, e.g. `Q1ABC-7`. No call, no node.
    pub call: Option<String>,
    /// The node's alias, up to six characters.
    #[serde(default)]
    pub alias: String,
    /// Quality given to neighbors on AXIP ports (JNOS `netrom interface`).
    #[serde(default = "default_port_quality")]
    pub port_quality: u8,
    /// Ignore routes below this quality (JNOS `netrom minquality`).
    #[serde(default = "default_min_quality")]
    pub min_quality: u8,
    /// Minutes between NODES broadcasts.
    #[serde(default = "default_nodes_minutes")]
    pub broadcast_minutes: u64,
    /// L4 window.
    #[serde(default = "default_nr_window")]
    pub window: u8,
    /// Time-to-live on packets we originate (JNOS `netrom ttl`).
    #[serde(default = "default_nr_ttl")]
    pub ttl: u8,
    /// Broadcasts a route survives unheard (JNOS `netrom obsoinit`).
    #[serde(default = "default_obsolescence")]
    pub obsolescence: u8,
    /// Don't advertise routes whose count has fallen below this (JNOS
    /// `netrom obsominbc`). 0 advertises everything.
    #[serde(default)]
    pub min_obsolescence_broadcast: u8,
    /// L4 retransmission timeout, seconds (JNOS `netrom irtt`, in ms).
    #[serde(default = "default_nr_timeout")]
    pub timeout_seconds: u64,
    /// L4 retries before giving up (JNOS `netrom retries`).
    #[serde(default = "default_nr_retries")]
    pub retries: u32,
}

fn default_nr_ttl() -> u8 {
    16
}

fn default_obsolescence() -> u8 {
    6
}

fn default_nr_timeout() -> u64 {
    30
}

fn default_nr_retries() -> u32 {
    5
}

fn default_port_quality() -> u8 {
    203
}

fn default_min_quality() -> u8 {
    160
}

fn default_nodes_minutes() -> u64 {
    30
}

fn default_nr_window() -> u8 {
    4
}

/// An AXIP or AXUDP port to one neighbor.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Axip {
    pub name: String,
    pub kind: AxipKind,
    /// The peer: an IP address for `ip`, `host:port` for `udp`.
    pub peer: String,
    /// For `udp`: the local address to bind.
    #[serde(default)]
    pub bind: Option<std::net::SocketAddr>,
    /// For `ip`: the local address AXIP is sent from and received on. Set it
    /// to the address the partner's AXIP port points at; with source-based
    /// policy routing, it also selects the path (e.g. a WireGuard tunnel).
    #[serde(default)]
    pub source: Option<std::net::IpAddr>,
    /// The neighbor node's callsign with SSID.
    pub neighbor: String,
    #[serde(default)]
    pub neighbor_alias: Option<String>,
    /// AX.25 window (`maxframe`) and packet length.
    #[serde(default = "default_maxframe")]
    pub maxframe: u8,
    #[serde(default = "default_paclen")]
    pub paclen: usize,
    /// AX.25 retransmission timer to start with, milliseconds (JNOS `ax25
    /// irtt`). It adapts to the measured round trip, between 1 and 30 s.
    #[serde(default = "default_t1_ms")]
    pub t1_ms: u64,
    /// AX.25 retries before the link is given up (JNOS `ax25 retries`).
    #[serde(default = "default_ax25_retries")]
    pub retries: u32,
    /// How long an acknowledgement may wait to cover more frames,
    /// milliseconds (AX.25 T2). 0 acknowledges every frame at once.
    #[serde(default = "default_t2_ms")]
    pub t2_ms: u64,
    /// Idle link check, seconds (AX.25 T3): with nothing outstanding, the
    /// neighbor is polled this often, so a vanished one is noticed.
    #[serde(default = "default_t3_s")]
    pub t3_s: u64,
}

fn default_t2_ms() -> u64 {
    100
}

fn default_t3_s() -> u64 {
    180
}

fn default_t1_ms() -> u64 {
    4000
}

fn default_ax25_retries() -> u32 {
    10
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AxipKind {
    /// IP protocol 93 (needs CAP_NET_RAW).
    Ip,
    /// UDP (AXUDP), e.g. through `axip-bridge`.
    Udp,
}

fn default_maxframe() -> u8 {
    4
}

/// The largest NET/ROM packet ferrite sends: a 20-byte header and 236 bytes.
pub const NETROM_PACKET: usize = 256;

fn default_paclen() -> usize {
    256
}

/// The secrets file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    /// The APRS-IS passcode for the station's callsign.
    /// -1 logs in receive-only: no beacons (APRS-IS's convention). Leave it
    /// out to have it computed from the call.
    pub aprs_passcode: Option<i32>,
    /// Logins for calling forwarding partners, by partner callsign:
    /// `[forward.Q2XYZ]` with `login` and `password`.
    #[serde(default)]
    pub forward: BTreeMap<String, ForwardLogin>,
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
    config.aprs.log = config.aprs.log.as_deref().map(|p| resolve(base, p));
    config.ssh.host_key = config.ssh.host_key.as_deref().map(|p| resolve(base, p));
    if let Some(t) = &mut config.tls {
        t.cert = resolve(base, &t.cert);
        t.key = resolve(base, &t.key);
    }
    if let Some(socket) = &config.admin.socket
        && !is_pipe_name(socket)
    {
        config.admin.socket = Some(resolve(base, socket));
    }

    let invalid =
        |message: &str| ConfigError::Invalid { path: path.into(), message: message.into() };
    if !config.finger.listen_tls.is_empty() {
        return Err(invalid("finger has no TLS form; remove finger.listen_tls"));
    }
    let wants_tls = !config.smtp.listen_tls.is_empty()
        || !config.web.listen_tls.is_empty()
        || !config.imap.listen_tls.is_empty()
        || !config.nntp.listen_tls.is_empty()
        || !config.irc.listen_tls.is_empty()
        || !config.pop3.listen_tls.is_empty();
    if config.tls.is_none() && wants_tls {
        return Err(invalid("listen_tls is set, but there's no [tls] cert and key"));
    }
    if config.expire.time().is_none() {
        return Err(invalid(&format!(
            "expire.at is a time of day, HH:MM UTC (e.g. \"02:15\"), not {:?}",
            config.expire.at
        )));
    }
    if config.convers.default_channel > 32767 {
        return Err(invalid("convers.default_channel is a channel number, 0 to 32767"));
    }
    if let Some(h) = &config.convers.host
        && (h.is_empty()
            || h.len() > 30
            || !h.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    {
        return Err(invalid("convers.host is one word: letters, digits, - and _"));
    }
    if let Some(l) = &config.convers.link
        && !l.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok())
    {
        return Err(invalid("convers.link is host:port, e.g. \"hub.example.org:3600\""));
    }
    // Node and neighbor calls, read as startup reads them: a call it can't
    // parse is an error here, not a node that silently doesn't start (F75).
    if let Some(call) = &config.netrom.call
        && ferrite_ax25::Address::parse(call).is_none()
    {
        return Err(invalid(&format!(
            "netrom.call {call:?} isn't an AX.25 call: up to six letters and digits, \
             then -SSID 0 to 15 (e.g. \"Q1ABC-7\")"
        )));
    }
    let mut neighbors: Vec<(ferrite_ax25::Address, &str)> = Vec::new();
    // Ports on one local address share a socket, and its frames go to a port
    // by their sender: two ports to the same peer there couldn't be told apart.
    let mut peers: Vec<(String, &str)> = Vec::new();
    for port in &config.axip {
        let local = match port.kind {
            AxipKind::Ip => format!("ip {:?}", port.source),
            AxipKind::Udp => format!("udp {:?}", port.bind),
        };
        let key = format!("{local} {}", port.peer.trim().to_ascii_lowercase());
        if let Some((_, other)) = peers.iter().find(|(k, _)| *k == key) {
            return Err(invalid(&format!(
                "[[axip]] {} and {other} both have peer {}; one port per peer",
                port.name, port.peer
            )));
        }
        peers.push((key, &port.name));
    }
    for port in &config.axip {
        let Some(n) = ferrite_ax25::Address::parse(&port.neighbor) else {
            return Err(invalid(&format!(
                "[[axip]] {}: neighbor {:?} isn't an AX.25 call",
                port.name, port.neighbor
            )));
        };
        // One port per neighbor: links and transmission are kept by neighbor
        // (F74).
        if let Some((_, other)) = neighbors.iter().find(|(m, _)| *m == n) {
            return Err(invalid(&format!(
                "[[axip]] {} and {other} both reach neighbor {n}; one port per neighbor",
                port.name
            )));
        }
        neighbors.push((n, &port.name));
    }
    // A NET/ROM packet (a 20-byte header and up to 236 bytes of data) must fit
    // in one AX.25 frame: a smaller paclen would split it, and the far end
    // decodes each piece as a packet of its own (F25).
    if config.netrom.call.is_some()
        && let Some(port) = config.axip.iter().find(|p| p.paclen < NETROM_PACKET)
    {
        return Err(invalid(&format!(
            "[[axip]] {}: paclen {} is too small for NET/ROM; it must be at least {NETROM_PACKET}",
            port.name, port.paclen
        )));
    }

    let mut warnings = Vec::new();
    // Settings their section accepts but its service never reads (A35.2):
    // said, whatever their value, rather than silently ignored.
    for (name, section, why) in [
        ("web", &config.web, "the web takes passwords on its login page; use [tls] for HTTPS"),
        ("finger", &config.finger, "finger has no logins"),
    ] {
        if let Some(v) = section.plaintext_auth {
            warnings.push(format!("[{name}] plaintext_auth = {v} does nothing: {why}"));
        }
    }
    let secrets = match &config.paths.secrets_file {
        None => Secrets::default(),
        Some(sp) => {
            let text = read(sp)?;
            if let Some(w) = permissions_warning(sp) {
                warnings.push(w);
            }
            let secrets: Secrets = parse(sp, &text)?;
            if secrets.aprs_passcode.is_some_and(|p| !(-1..=32767).contains(&p)) {
                return Err(ConfigError::Invalid {
                    path: sp.clone(),
                    message: "aprs_passcode is 0 to 32767, or -1 for receive-only".into(),
                });
            }
            secrets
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

    /// A35.2: `plaintext_auth` where nothing reads it is warned about,
    /// whether true or false; where it's read, it isn't; left out, it's
    /// false.
    #[test]
    fn plaintext_auth_where_it_does_nothing_is_warned() {
        let dir = tempfile::tempdir().unwrap();
        for section in ["web", "finger"] {
            for v in [true, false] {
                let text =
                    format!("[station]\ncallsign = 'Q1ABC'\n[{section}]\nplaintext_auth = {v}\n");
                let loaded = load(&write(dir.path(), "ferrite.toml", &text)).unwrap();
                assert_eq!(loaded.warnings.len(), 1, "{section} {v}: {:?}", loaded.warnings);
                assert!(
                    loaded.warnings[0]
                        .contains(&format!("[{section}] plaintext_auth = {v} does nothing")),
                    "{:?}",
                    loaded.warnings
                );
            }
        }
        for section in ["imap", "nntp", "irc"] {
            let text =
                format!("[station]\ncallsign = 'Q1ABC'\n[{section}]\nplaintext_auth = true\n");
            let loaded = load(&write(dir.path(), "ferrite.toml", &text)).unwrap();
            assert!(loaded.warnings.is_empty(), "{section}: {:?}", loaded.warnings);
        }
        let loaded =
            load(&write(dir.path(), "ferrite.toml", "[station]\ncallsign = 'Q1ABC'\n")).unwrap();
        assert!(!loaded.config.imap.plaintext_auth() && !loaded.config.irc.plaintext_auth());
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

    /// F25: with NET/ROM, every AX.25 port's paclen must hold a whole
    /// NET/ROM packet.
    #[test]
    fn netrom_needs_a_paclen_that_holds_its_packets() {
        let port = |paclen: usize| {
            format!(
                "[station]\ncallsign = \"Q1ABC\"\n[netrom]\ncall = \"Q1ABC-7\"\nalias = \"QNODE\"\n\
                 [[axip]]\nname = \"TO-Q2XYZ\"\nkind = \"udp\"\npeer = \"192.0.2.1:10093\"\n\
                 neighbor = \"Q2XYZ-7\"\npaclen = {paclen}\n"
            )
        };
        let err = parse_err(&port(128));
        assert!(err.to_string().contains("paclen 128 is too small for NET/ROM"), "{err}");
        let dir = tempfile::tempdir().unwrap();
        assert!(load(&write(dir.path(), "ferrite.toml", &port(256))).is_ok());
    }

    /// Ports on one local address share a socket: many peers there are fine,
    /// two ports to the same peer aren't.
    #[test]
    fn one_port_per_peer_on_a_socket() {
        let ports = |second_peer: &str| {
            format!(
                "[station]\ncallsign = \"Q1ABC\"\n\
                 [[axip]]\nname = \"A\"\nkind = \"ip\"\npeer = \"192.0.2.1\"\nsource = \"192.0.2.9\"\nneighbor = \"Q2XYZ-7\"\n\
                 [[axip]]\nname = \"B\"\nkind = \"ip\"\npeer = \"{second_peer}\"\nsource = \"192.0.2.9\"\nneighbor = \"Q3DEF-7\"\n"
            )
        };
        let dir = tempfile::tempdir().unwrap();
        assert!(load(&write(dir.path(), "ferrite.toml", &ports("192.0.2.2"))).is_ok());
        let err = parse_err(&ports("192.0.2.1"));
        assert!(err.to_string().contains("A both have peer 192.0.2.1"), "{err}");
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

#[cfg(test)]
mod access_tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn default_permit_is_44net_and_localhost() {
        let a = Access::default();
        assert!(a.permits(ip("44.68.41.2")));
        assert!(a.permits(ip("44.127.255.255")));
        assert!(a.permits(ip("44.128.0.1")));
        assert!(!a.permits(ip("44.192.0.1")), "44.192/10 isn't in the default list");
        assert!(!a.permits(ip("8.8.8.8")));
        assert!(a.permits(ip("127.0.0.1")));
        assert!(a.permits(ip("::1")));
        assert!(a.permits(ip("::ffff:44.68.41.2")), "IPv4-mapped IPv6 is checked as IPv4");
    }

    #[test]
    fn cidr_parsing() {
        assert_eq!("10.1.2.3".parse::<Cidr>().unwrap().prefix, 32);
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("nonsense/8".parse::<Cidr>().is_err());
        assert!("0.0.0.0/0".parse::<Cidr>().unwrap().contains(ip("203.0.113.9")));
        assert!("2001:db8::/32".parse::<Cidr>().unwrap().contains(ip("2001:db8:1::5")));
    }

    #[test]
    fn sections_parse() {
        let c: Config = toml::from_str(
            "[station]\ncallsign = \"Q1ABC\"\nhierarchy = \"Q1ABC.#NYC.NY.USA.NOAM\"\n\
             [telnet]\nlisten = [\"0.0.0.0:2300\"]\n\
             [access]\npermit = [\"44.0.0.0/9\"]\n\
             [[mailbox.gateway]]\nname = \"WX\"\nkind = \"finger\"\n\
             target = \"nyc@weather.example.org\"\n",
        )
        .unwrap();
        assert_eq!(c.telnet.listen.len(), 1);
        assert_eq!(c.mailbox.gateway[0].kind, GatewayKind::Finger);
        assert!(c.mailbox.guest_login);
        let err = toml::from_str::<Config>(
            "[station]\ncallsign = \"Q1ABC\"\n[access]\npermit = [\"44.0.0.0/99\"]\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("bad prefix"), "{err}");
    }
}
