//! R: lines, the routing trail each forwarding station adds at the top of a
//! message body: `R:250815/1854z @:Q2XYZ.#RICH.NY.USA.NOAM $:DXQK_Q2XYZ`.
//!
//! The newest line is first; the last one is the originating station's.

/// One parsed R: line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RLine {
    /// When this station handled it, epoch seconds.
    pub time: Option<i64>,
    /// The station, from `@:CALL.HIER` (the call part, upper case).
    pub station: Option<String>,
    /// The station's whole hierarchical address, `CALL.HIER`.
    pub host: Option<String>,
}

/// Parses the run of R: lines at the start of `body` (blank lines before and
/// between them are skipped).
pub fn parse(body: &[u8]) -> Vec<RLine> {
    let mut out = Vec::new();
    for line in body.split(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let Some(rest) = line.strip_prefix("R:").or_else(|| line.strip_prefix("r:")) else { break };
        let mut words = rest.split_whitespace();
        let time = words.next().and_then(parse_stamp);
        let host = rest
            .split_whitespace()
            .find_map(|w| w.strip_prefix("@:").or_else(|| w.strip_prefix('@')))
            .map(str::to_ascii_uppercase);
        let station = host.as_ref().map(|h| h.split('.').next().unwrap_or(h).to_string());
        out.push(RLine { time, station, host });
    }
    out
}

/// `yymmdd/hhmmz` (or `yymmdd/hhmm`), UTC.
fn parse_stamp(s: &str) -> Option<i64> {
    let s = s.trim_end_matches(['z', 'Z']);
    let (date, time) = s.split_once('/')?;
    if date.len() != 6
        || time.len() != 4
        || !date.bytes().chain(time.bytes()).all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let n = |s: &str| s.parse::<i16>().ok();
    let yy = n(&date[..2])?;
    let year = if yy < 70 { 2000 + yy } else { 1900 + yy };
    let d = jiff::civil::Date::new(year, n(&date[2..4])? as i8, n(&date[4..6])? as i8).ok()?;
    let t = jiff::civil::Time::new(n(&time[..2])? as i8, n(&time[2..])? as i8, 0, 0).ok()?;
    jiff::tz::Offset::UTC.to_timestamp(d.to_datetime(t)).ok().map(|ts| ts.as_second())
}

/// This station's R: line for a message passing through now.
pub fn make(hierarchy: &str, bid: Option<&str>, now: jiff::Timestamp) -> String {
    let mut line =
        format!("R:{} @:{}", now.strftime("%y%m%d/%H%Mz"), hierarchy.to_ascii_uppercase());
    if let Some(b) = bid {
        line.push_str(&format!(" $:{b}"));
    }
    line
}

/// True if `call` (base, upper case) handled the message already.
pub fn has_visited(lines: &[RLine], call: &str) -> bool {
    lines.iter().any(|l| l.station.as_deref() == Some(call))
}

/// The origination time: the last (oldest) R: line's.
pub fn origin_time(lines: &[RLine]) -> Option<i64> {
    lines.iter().rev().find_map(|l| l.time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_trail() {
        let body = b"\r\nR:261219/1451z @:Q2XYZ.#RICH.NY.USA.NOAM $:DXQK_Q2XYZ\r\n\
            R:250815/1854z @:Q4GHI.#NYC.NY.USA.NOAM\r\n\r\nHello\r\nR:not a trail line\r\n";
        let lines = parse(body);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].station.as_deref(), Some("Q2XYZ"));
        assert!(has_visited(&lines, "Q4GHI"));
        assert!(!has_visited(&lines, "Q1ABC"));
        let origin = jiff::Timestamp::from_second(origin_time(&lines).unwrap()).unwrap();
        assert_eq!(origin.to_string(), "2025-08-15T18:54:00Z");
    }

    #[test]
    fn makes_a_line() {
        let now: jiff::Timestamp = "2026-12-20T20:05:00Z".parse().unwrap();
        assert_eq!(
            make("q1abc.#nyc.ny.usa.noam", Some("1_Q1ABC"), now),
            "R:261220/2005z @:Q1ABC.#NYC.NY.USA.NOAM $:1_Q1ABC"
        );
        let lines = parse(make("Q1ABC", None, now).as_bytes());
        assert_eq!(lines[0].station.as_deref(), Some("Q1ABC"));
        assert_eq!(lines[0].time, Some(now.as_second()));
    }
}
