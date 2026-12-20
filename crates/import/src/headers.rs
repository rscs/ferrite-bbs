//! Reading the RFC 822-style header block of a stored message.
//!
//! Only what the store indexes is parsed. The bytes themselves are never changed.
//! Header text may be in any 8-bit encoding (the JNOS spool mixes UTF-8, Latin-1,
//! and PC code pages), so values are decoded as UTF-8 when valid and as Latin-1
//! otherwise. That decoding is only for the index and for display.

use jiff::Timestamp;
use jiff::civil::{Date, DateTime, Time};
use jiff::tz::Offset;

/// Header fields in order, with continuation lines unfolded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    fields: Vec<(String, String)>,
}

impl Headers {
    /// Parses the header block at the start of `raw`, which ends at the first
    /// empty line.
    pub fn parse(raw: &[u8]) -> Self {
        let mut fields: Vec<(String, String)> = Vec::new();
        for line in raw.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                break;
            }
            if line[0] == b' ' || line[0] == b'\t' {
                if let Some((_, value)) = fields.last_mut() {
                    value.push(' ');
                    value.push_str(decode(line).trim());
                }
                continue;
            }
            let text = decode(line);
            if let Some((name, value)) = text.split_once(':') {
                fields.push((name.trim().to_string(), value.trim().to_string()));
            }
        }
        Self { fields }
    }

    /// The first field named `name`, compared without regard to case.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// UTF-8 if valid, otherwise Latin-1 (every byte maps to one character).
pub fn decode(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

/// The BID in a JNOS `Message-Id`, which has the form `<BID@host.bbs>`.
/// An ordinary internet Message-Id (any other host) yields `None`.
pub fn bid_from_message_id(id: &str) -> Option<&str> {
    let inner = id.trim().strip_prefix('<')?.strip_suffix('>')?;
    let (local, host) = inner.split_once('@')?;
    host.to_ascii_lowercase().ends_with(".bbs").then_some(local)
}

/// Parses an RFC 822/2822 date, including the obsolete forms seen in packet mail:
/// a two-digit year (`15 Aug 25 18:54:00 GMT`), no seconds, and US zone names.
pub fn parse_date(s: &str) -> Option<Timestamp> {
    let s = s.trim();
    // Drop an optional leading day name: "Sat, 19 Dec 2026 ..." or "Sat 19 Dec ...".
    let s = match s.split_once(',') {
        Some((day, rest)) if day.len() == 3 => rest.trim(),
        _ => s,
    };
    let mut parts = s.split_whitespace();
    let mut first = parts.next()?;
    if first.len() == 3 && first.chars().all(|c| c.is_ascii_alphabetic()) && month(first).is_none()
    {
        first = parts.next()?;
    }
    let day: i8 = first.parse().ok()?;
    let mon = month(parts.next()?)?;
    let year = parts.next()?;
    let mut year: i16 = year.parse().ok()?;
    if year < 100 {
        // RFC 2822 section 4.3: 00-49 are 2000-2049, 50-99 are 1950-1999.
        year += if year < 50 { 2000 } else { 1900 };
    }
    let time = parts.next()?;
    let mut hms = time.split(':');
    let h: i8 = hms.next()?.parse().ok()?;
    let m: i8 = hms.next()?.parse().ok()?;
    let sec: i8 = match hms.next() {
        Some(x) => x.parse().ok()?,
        None => 0,
    };
    let offset = zone(parts.next().unwrap_or("GMT"))?;
    let dt = DateTime::from_parts(Date::new(year, mon, day).ok()?, Time::new(h, m, sec, 0).ok()?);
    offset.to_timestamp(dt).ok()
}

fn month(s: &str) -> Option<i8> {
    const MONTHS: [&str; 12] =
        ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let lower = s.to_ascii_lowercase();
    MONTHS.iter().position(|m| *m == lower).map(|i| i as i8 + 1)
}

fn zone(z: &str) -> Option<Offset> {
    let hours: i8 = match z.to_ascii_uppercase().as_str() {
        "GMT" | "UT" | "UTC" | "Z" => 0,
        "EST" => -5,
        "EDT" | "AST" => -4,
        "CST" => -6,
        "CDT" => -5,
        "MST" => -7,
        "MDT" => -6,
        "PST" => -8,
        "PDT" => -7,
        _ => {
            let (sign, digits) = match z.as_bytes().first()? {
                b'+' => (1, &z[1..]),
                b'-' => (-1, &z[1..]),
                _ => return None,
            };
            if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let hh: i32 = digits[..2].parse().ok()?;
            let mm: i32 = digits[2..].parse().ok()?;
            return Offset::from_seconds(sign * (hh * 3600 + mm * 60)).ok();
        }
    };
    Some(Offset::constant(hours))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headers_with_continuations_and_8bit_text() {
        let raw =
            b"Received: from q2xyz.example.org\r\n\tid AA35 ; Sat, 19 Dec 2026 14:51:19 EST\r\n\
            Subject: caf\xe9\r\nX-BBS-Msg-Type: B\r\n\r\nSubject: not a header\r\n";
        let h = Headers::parse(raw);
        assert_eq!(
            h.get("received"),
            Some("from q2xyz.example.org id AA35 ; Sat, 19 Dec 2026 14:51:19 EST")
        );
        assert_eq!(h.get("Subject"), Some("café"));
        assert_eq!(h.get("x-bbs-msg-type"), Some("B"));
    }

    #[test]
    fn bid_only_from_bbs_message_ids() {
        assert_eq!(bid_from_message_id("<DXQK_Q2XYZ@q2xyz.bbs>"), Some("DXQK_Q2XYZ"));
        assert_eq!(bid_from_message_id("<11@q1abc.example.org>"), None);
        assert_eq!(bid_from_message_id("DXQK_Q2XYZ@q2xyz.bbs"), None);
    }

    #[test]
    fn parses_packet_dates() {
        let t = |s| parse_date(s).map(|t| t.to_string());
        assert_eq!(t("15 Aug 25 18:54:00 GMT").as_deref(), Some("2025-08-15T18:54:00Z"));
        assert_eq!(t("Sat, 19 Dec 2026 14:51:19 EST").as_deref(), Some("2026-12-19T19:51:19Z"));
        assert_eq!(t("19 Dec 2026 14:51 -0500").as_deref(), Some("2026-12-19T19:51:00Z"));
        assert_eq!(t("1 Jan 99 00:00:00 GMT").as_deref(), Some("1999-01-01T00:00:00Z"));
        assert_eq!(t("Tue 15 Dec 2026 15:11:28 +0130").as_deref(), Some("2026-12-15T13:41:28Z"));
        assert_eq!(t("yesterday"), None);
        assert_eq!(t("31 Feb 2026 00:00:00 GMT"), None);
    }
}
