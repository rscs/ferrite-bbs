//! APRS-IS client: logs in with a server-side filter, sends position and status
//! beacons, logs what it hears, and reconnects with backoff.
//!
//! Formats from the APRS Protocol Reference 1.0.1 (position reports, status
//! reports, position ambiguity) and the APRS-IS documentation (login line,
//! `TCPIP*` path, `#` server comments).

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;

/// The `[aprs]` settings live in `ferrite-config` with the rest of the
/// configuration.
pub use ferrite_config::{Aprs as Config, AprsBeacon as Beacon};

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
    let mut log = PacketLog::new(cfg.log.clone(), cfg.log_max_bytes);
    loop {
        let session = connect_and_serve(&cfg, &server, &call, passcode, stop.clone(), &mut log);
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
    log: &mut PacketLog,
) -> std::io::Result<()> {
    let stream =
        tokio::time::timeout(Duration::from_secs(30), ferrite_net::connect(server, cfg.source))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out")
            })??;
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    w.write_all(format!("{}\r\n", login_line(call, passcode, cfg.filter.as_deref())).as_bytes())
        .await?;
    tracing::info!(%server, %call, "aprs-is: login sent");

    // Beacons go only once the server says this login is verified, on this
    // connection: an unverified login is receive-only (F68).
    let interval = Duration::from_secs(cfg.beacon.interval_minutes * 60);
    let wants_beacons = cfg.beacon.interval_minutes > 0 && passcode >= 0;
    let mut verified = false;
    let mut next_beacon = tokio::time::Instant::now();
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
                    match logresp(c, call) {
                        Some(true) => {
                            tracing::info!(reply = %c.trim(), "aprs-is: login verified");
                            if !verified {
                                verified = true;
                                next_beacon = tokio::time::Instant::now() + Duration::from_secs(5);
                            }
                        }
                        Some(false) => {
                            if wants_beacons {
                                tracing::warn!(
                                    reply = %c.trim(),
                                    "aprs-is: login not verified (check the passcode); \
                                     receive-only, no beacons"
                                );
                            } else {
                                tracing::info!(reply = %c.trim(), "aprs-is: receive-only login");
                            }
                            verified = false;
                        }
                        None => {}
                    }
                } else if !text.is_empty() {
                    log.write(&text).await;
                }
            }
            () = tokio::time::sleep_until(next_beacon), if wants_beacons && verified => {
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

/// A server comment that answers a login (`logresp CALL verified, server X`
/// or `... unverified, ...`) for `call`: whether it was verified. `None` for
/// anything else, or a reply about another call.
fn logresp(comment: &str, call: &str) -> Option<bool> {
    let mut w = comment.split_whitespace();
    if !w.next()?.eq_ignore_ascii_case("logresp") || !w.next()?.eq_ignore_ascii_case(call) {
        return None;
    }
    match w.next()?.trim_end_matches(',').to_ascii_lowercase().as_str() {
        "verified" => Some(true),
        _ => Some(false),
    }
}

/// The packet log: appends, rotating to `<log>.1` past the size limit. A
/// failure is reported (operation and path, never the packet), at most
/// every ten minutes while it lasts, and its end is reported with how many
/// packets went unlogged. Reception goes on regardless (F106).
#[derive(Debug)]
pub struct PacketLog {
    path: Option<std::path::PathBuf>,
    max_bytes: u64,
    trouble: ferrite_core::trouble::Trouble,
    /// Rotation failing doesn't lose packets (the log just grows), so it's
    /// reported apart from writing.
    rotation: ferrite_core::trouble::Trouble,
    /// Packets that couldn't be logged, since the start.
    pub dropped: u64,
    dropped_now: u64,
}

impl PacketLog {
    pub fn new(path: Option<std::path::PathBuf>, max_bytes: u64) -> Self {
        Self {
            path,
            max_bytes,
            trouble: ferrite_core::trouble::Trouble::new(Duration::from_secs(600)),
            rotation: ferrite_core::trouble::Trouble::new(Duration::from_secs(600)),
            dropped: 0,
            dropped_now: 0,
        }
    }

    /// Whether writing to the log is failing now.
    pub fn failing(&self) -> bool {
        self.trouble.failing()
    }

    /// Logs a packet heard.
    pub async fn write(&mut self, text: &str) {
        let Some(path) = self.path.clone() else { return };
        let now = std::time::Instant::now();
        match self.rotate(&path).await {
            Ok(()) => {
                if let ferrite_core::trouble::Say::Recovered { after } = self.rotation.ok(now) {
                    tracing::info!(path = %path.display(), after = ?after, "aprs-is: the packet log rotates again");
                }
            }
            Err(e) => {
                if let ferrite_core::trouble::Say::Failing { since, repeats } =
                    self.rotation.failed(now)
                {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        failing_for = ?since,
                        repeats,
                        "aprs-is: the packet log can't be rotated; it keeps growing"
                    );
                }
            }
        }
        match self.append(&path, text).await {
            Ok(()) => {
                if let ferrite_core::trouble::Say::Recovered { after } = self.trouble.ok(now) {
                    tracing::info!(
                        path = %path.display(),
                        unlogged = std::mem::take(&mut self.dropped_now),
                        after = ?after,
                        "aprs-is: the packet log works again"
                    );
                }
            }
            Err((op, e)) => {
                self.dropped += 1;
                self.dropped_now += 1;
                if let ferrite_core::trouble::Say::Failing { since, repeats } =
                    self.trouble.failed(now)
                {
                    tracing::warn!(
                        path = %path.display(),
                        operation = op,
                        error = %e,
                        failing_for = ?since,
                        repeats,
                        "aprs-is: packets aren't being logged"
                    );
                }
            }
        }
    }

    async fn append(
        &self,
        path: &std::path::Path,
        text: &str,
    ) -> Result<(), (&'static str, std::io::Error)> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut f = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await
            .map_err(|e| ("opening", e))?;
        f.write_all(format!("{stamp} {text}\n").as_bytes()).await.map_err(|e| ("writing", e))?;
        // Tokio can finish a file write in the background. Observe its result
        // before reporting recovery or checking the size for rotation.
        f.flush().await.map_err(|e| ("flushing", e))
    }

    /// Moves the log to `<log>.1` once it's past the size limit.
    async fn rotate(&self, path: &std::path::Path) -> std::io::Result<()> {
        match tokio::fs::metadata(path).await {
            Ok(meta) if meta.len() > self.max_bytes => {
                let mut old = path.to_path_buf().into_os_string();
                old.push(".1");
                tokio::fs::rename(path, &old).await
            }
            _ => Ok(()),
        }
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

    /// F106: a log that can't be written counts what it loses and works again
    /// once it can; one that can't rotate keeps every packet.
    #[tokio::test]
    async fn the_packet_log_reports_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("aprs.log");
        let mut log = PacketLog::new(Some(path.clone()), 64);
        log.write("Q2XYZ>APRS:>one").await;
        log.write("Q2XYZ>APRS:>two").await;
        assert_eq!(log.dropped, 2, "no directory yet");
        assert!(log.failing());
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        log.write("Q2XYZ>APRS:>three").await;
        assert!(!log.failing(), "works again");
        assert!(std::fs::read_to_string(&path).unwrap().contains(">three"));

        // The rotated name is taken by a directory: rotation fails, logging
        // goes on.
        std::fs::create_dir(dir.path().join("sub").join("aprs.log.1")).unwrap();
        for i in 0..5 {
            log.write(&format!("Q2XYZ>APRS:>more {i} and some length to pass the limit")).await;
        }
        assert_eq!(log.dropped, 2, "nothing lost to a failed rotation");
        assert!(std::fs::read_to_string(&path).unwrap().contains(">more 4"));
    }

    #[test]
    fn login_replies() {
        assert_eq!(logresp(" logresp Q1ABC verified, server T2TEST", "Q1ABC"), Some(true));
        assert_eq!(logresp(" logresp q1abc unverified, server T2TEST", "Q1ABC"), Some(false));
        assert_eq!(logresp(" logresp Q2XYZ verified, server T2TEST", "Q1ABC"), None, "not us");
        assert_eq!(logresp(" aprsc 2.1 server", "Q1ABC"), None);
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
