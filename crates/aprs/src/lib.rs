//! APRS-IS client: logs in with a server-side filter, sends position and status
//! beacons, logs what it hears, and reconnects with backoff.
//!
//! Formats from the APRS Protocol Reference 1.0.1 (position reports, status
//! reports, position ambiguity) and the APRS-IS documentation (login line,
//! `TCPIP*` path, `#` server comments).

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// The `[aprs]` config section.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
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
    pub beacon: Beacon,
    /// Where to log received packets. Rotated at `log_max_bytes`.
    #[serde(default)]
    pub log: Option<PathBuf>,
    #[serde(default = "default_log_max")]
    pub log_max_bytes: u64,
}

fn default_log_max() -> u64 {
    5 * 1024 * 1024
}

/// Position and status beacons.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Beacon {
    /// Minutes between beacons. 0 turns beacons off.
    #[serde(default = "default_interval")]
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
    #[serde(default = "default_symbol")]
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

impl Default for Beacon {
    fn default() -> Self {
        Self {
            interval_minutes: default_interval(),
            latitude: None,
            longitude: None,
            ambiguity: 0,
            symbol: default_symbol(),
            comment: None,
            position: None,
            status: None,
        }
    }
}

fn default_interval() -> u64 {
    10
}

fn default_symbol() -> String {
    "/B".into()
}

/// The software's tocall: APZ is the range for experimental software.
pub const TOCALL: &str = "APZFER";

/// `DDMM.mmN` and `DDDMM.mmW`, with `ambiguity` trailing digits blanked
/// (APRS Protocol Reference, chapter 6).
pub fn format_position(lat: f64, lon: f64, ambiguity: u8) -> Option<(String, String)> {
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return None;
    }
    let part = |v: f64, deg_digits: usize| {
        let a = v.abs();
        let mut deg = a.trunc() as u32;
        let mut min = ((a - a.trunc()) * 60.0 * 100.0).round() / 100.0;
        if min >= 60.0 {
            deg += 1;
            min = 0.0;
        }
        format!("{deg:0deg_digits$}{min:05.2}")
    };
    let mut la = part(lat, 2);
    let mut lo = part(lon, 3);
    // Blank digits from the right, keeping the decimal point:
    // 4103.45 -> "4103.4 " -> "4103.  " -> "410 .  " -> "41  .  ".
    for s in [&mut la, &mut lo] {
        blank_digits(s, ambiguity.min(4));
    }
    la.push(if lat >= 0.0 { 'N' } else { 'S' });
    lo.push(if lon >= 0.0 { 'E' } else { 'W' });
    Some((la, lo))
}

/// Replaces the last `n` digits of `s` with spaces, leaving the `.` in place.
fn blank_digits(s: &mut String, n: u8) {
    let mut chars: Vec<char> = s.chars().collect();
    let mut left = n;
    for c in chars.iter_mut().rev() {
        if left == 0 {
            break;
        }
        if c.is_ascii_digit() {
            *c = ' ';
            left -= 1;
        }
    }
    *s = chars.into_iter().collect();
}

/// The position report's information field, or `None` if there's no position.
pub fn position_report(b: &Beacon) -> Option<String> {
    let comment = b.comment.as_deref().unwrap_or("");
    if let Some(raw) = &b.position {
        return Some(format!("!{raw}{comment}"));
    }
    let (lat, lon) = format_position(b.latitude?, b.longitude?, b.ambiguity)?;
    let mut sym = b.symbol.chars();
    let (table, code) = (sym.next().unwrap_or('/'), sym.next().unwrap_or('B'));
    Some(format!("!{lat}{table}{lon}{code}{comment}"))
}

/// A complete packet from `call` with the APRS-IS path.
pub fn packet(call: &str, info: &str) -> String {
    format!("{call}>{TOCALL},TCPIP*:{info}")
}

/// The APRS-IS passcode for a callsign: the standard hash of the base call
/// (SSID dropped, upper case), as APRS software computes it when none is
/// configured. The server's `# logresp` says whether it was accepted.
pub fn passcode(call: &str) -> i32 {
    let base = call.split('-').next().unwrap_or(call).to_ascii_uppercase();
    let mut hash: u16 = 0x73e2;
    for pair in base.as_bytes().chunks(2) {
        hash ^= u16::from(pair[0]) << 8;
        if let Some(&b) = pair.get(1) {
            hash ^= u16::from(b);
        }
    }
    i32::from(hash & 0x7fff)
}

/// The login line.
pub fn login_line(call: &str, passcode: i32, filter: Option<&str>) -> String {
    let mut l =
        format!("user {call} pass {passcode} vers ferrite-bbs {}", env!("CARGO_PKG_VERSION"));
    if let Some(f) = filter.filter(|f| !f.trim().is_empty()) {
        l.push_str(&format!(" filter {f}"));
    }
    l
}

/// Resolves once `stop` turns true. The borrow guard is dropped inside, so
/// callers stay `Send`.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

/// Runs the client until `stop`. `passcode` -1 logs in receive-only.
pub async fn run(cfg: Config, call: String, passcode: i32, mut stop: watch::Receiver<bool>) {
    let Some(server) = cfg.server.clone() else { return };
    let mut backoff = Duration::from_secs(5);
    loop {
        let session = connect_and_serve(&cfg, &server, &call, passcode, stop.clone());
        tokio::select! {
            result = session => match result {
                Ok(()) => tracing::info!(%server, "aprs-is: connection closed"),
                Err(e) => tracing::warn!(%server, error = %e, "aprs-is: connection failed"),
            },
            () = stopped(&mut stop) => return,
        }
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            () = stopped(&mut stop) => return,
        }
        backoff = (backoff * 2).min(Duration::from_secs(5 * 60));
    }
}

async fn connect_and_serve(
    cfg: &Config,
    server: &str,
    call: &str,
    passcode: i32,
    mut stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let stream =
        tokio::time::timeout(Duration::from_secs(30), TcpStream::connect(server)).await.map_err(
            |_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"),
        )??;
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    w.write_all(format!("{}\r\n", login_line(call, passcode, cfg.filter.as_deref())).as_bytes())
        .await?;
    tracing::info!(%server, %call, "aprs-is: logged in");

    let interval = Duration::from_secs(cfg.beacon.interval_minutes * 60);
    let beacons_on = cfg.beacon.interval_minutes > 0 && passcode >= 0;
    let mut next_beacon = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut line = Vec::new();
    loop {
        tokio::select! {
            n = r.read_until(b'\n', &mut line) => {
                if n? == 0 {
                    return Ok(());
                }
                let text = String::from_utf8_lossy(&line).trim_end().to_string();
                line.clear();
                if let Some(c) = text.strip_prefix('#') {
                    if c.contains("logresp") {
                        tracing::info!(reply = %c.trim(), "aprs-is: login reply");
                    }
                } else if !text.is_empty() {
                    log_packet(cfg, &text).await;
                }
            }
            () = tokio::time::sleep_until(next_beacon), if beacons_on => {
                if let Some(info) = position_report(&cfg.beacon) {
                    w.write_all(format!("{}\r\n", packet(call, &info)).as_bytes()).await?;
                }
                if let Some(status) = &cfg.beacon.status {
                    w.write_all(format!("{}\r\n", packet(call, &format!(">{status}"))).as_bytes()).await?;
                }
                tracing::debug!(%call, "aprs-is: beacon sent");
                next_beacon = tokio::time::Instant::now() + interval;
            }
            () = stopped(&mut stop) => return Ok(()),
        }
    }
}

/// Appends a packet to the log, rotating to `<log>.1` past the size limit.
async fn log_packet(cfg: &Config, text: &str) {
    let Some(path) = &cfg.log else { return };
    if let Ok(meta) = tokio::fs::metadata(path).await
        && meta.len() > cfg.log_max_bytes
    {
        let mut old = path.clone().into_os_string();
        old.push(".1");
        let _ = tokio::fs::rename(path, &old).await;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = tokio::fs::OpenOptions::new().create(true).append(true).open(path).await {
        let _ = f.write_all(format!("{stamp} {text}\n").as_bytes()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_and_ambiguity() {
        let (la, lo) = format_position(41.0575, -73.80, 0).unwrap();
        assert_eq!((la.as_str(), lo.as_str()), ("4103.45N", "07348.00W"));
        let (la, lo) = format_position(41.0575, -73.80, 2).unwrap();
        assert_eq!((la.as_str(), lo.as_str()), ("4103.  N", "07348.  W"));
        let (la, _) = format_position(41.0575, -73.80, 4).unwrap();
        assert_eq!(la, "41  .  N");
        let (la, lo) = format_position(-33.5, 151.25, 0).unwrap();
        assert_eq!((la.as_str(), lo.as_str()), ("3330.00S", "15115.00E"));
        assert_eq!(format_position(91.0, 0.0, 0), None);
        // Rounding up to 60 minutes carries into the degrees.
        assert_eq!(format_position(40.99999, 0.0, 0).unwrap().0, "4100.00N");
    }

    #[test]
    fn passcode_hash() {
        // The widely published example: N0CALL logs in with 13023.
        assert_eq!(passcode("N0CALL"), 13023);
        assert_eq!(passcode("n0call-4"), 13023, "SSID and case don't matter");
    }

    #[test]
    fn reports_and_login() {
        let mut b = Beacon {
            latitude: Some(41.0575),
            longitude: Some(-73.80),
            ambiguity: 2,
            ..Default::default()
        };
        b.comment = Some(" Q1ABC BBS".into());
        assert_eq!(position_report(&b).unwrap(), "!4103.  N/07348.  WB Q1ABC BBS");
        // The JNOS-style ready-made position is used as given.
        let b = Beacon { position: Some("4103.  N/07348.  WB".into()), ..Default::default() };
        assert_eq!(position_report(&b).unwrap(), "!4103.  N/07348.  WB");
        assert_eq!(position_report(&Beacon::default()), None);
        assert_eq!(packet("Q1ABC-4", ">BBS"), "Q1ABC-4>APZFER,TCPIP*:>BBS");
        assert!(login_line("Q1ABC-4", -1, Some("r/41/-73/50")).ends_with(" filter r/41/-73/50"));
        assert!(!login_line("Q1ABC-4", 1234, None).contains("filter"));
    }

    #[tokio::test]
    async fn logs_in_beacons_and_logs() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("aprs.log");
        let cfg = Config {
            server: Some(addr.to_string()),
            filter: Some("r/41/-73/50".into()),
            beacon: Beacon {
                interval_minutes: 10,
                position: Some("4103.  N/07348.  WB".into()),
                status: Some("Q1ABC BBS".into()),
                ..Default::default()
            },
            log: Some(log.clone()),
            ..Default::default()
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let client = tokio::spawn(run(cfg, "Q1ABC-4".into(), 12345, stop_rx));
        let (s, _) = listener.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let mut l = String::new();
        r.read_line(&mut l).await.unwrap();
        assert!(l.starts_with("user Q1ABC-4 pass 12345 vers ferrite-bbs"), "{l}");
        w.write_all(b"# logresp Q1ABC-4 verified, server TEST\r\nQ3DEF>APRS,TCPIP*:>hello\r\n")
            .await
            .unwrap();
        let mut beacons = Vec::new();
        for _ in 0..2 {
            let mut l = String::new();
            r.read_line(&mut l).await.unwrap();
            beacons.push(l.trim_end().to_string());
        }
        assert_eq!(
            beacons,
            vec!["Q1ABC-4>APZFER,TCPIP*:!4103.  N/07348.  WB", "Q1ABC-4>APZFER,TCPIP*:>Q1ABC BBS"]
        );
        stop_tx.send(true).unwrap();
        client.await.unwrap();
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(logged.contains("Q3DEF>APRS,TCPIP*:>hello"), "{logged}");
    }
}
