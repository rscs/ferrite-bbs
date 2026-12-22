//! One-time codes for sysop commands over radio. A sysop who connected by
//! callsign alone (AX.25 or NET/ROM, where the callsign is all there is)
//! gets an ordinary session; `SYSOP` and a code from an authenticator app
//! unlock sysop commands for that session. Nothing reusable goes over the
//! air: each code is good for one 30-second step, once.
//!
//! - Codes: TOTP (RFC 6238) over HOTP (RFC 4226): HMAC-SHA1, 30-second
//!   steps from the Unix epoch, 6 digits. A code from the step before or
//!   after also counts, for clock drift.
//! - Setup shows the secret as base32 (RFC 4648) and as an `otpauth://`
//!   URI in a QR code, the form authenticator apps read (the Key Uri
//!   Format). It's offered only where the secret can't be read on the way:
//!   the web settings page and the BBS prompt over SSH.
//! - After [`ferrite_store::MAX_FAILURES`] wrong codes in a row, codes are
//!   refused for [`ferrite_store::LOCKOUT_SECONDS`].

use std::fmt::Write as _;

use ferrite_store::{StoreError, StoreGone, StoreHandle};

/// Seconds per time step.
pub const STEP: i64 = 30;
const DIGITS: u32 = 6;
/// Bytes of secret: 160 bits, the HMAC-SHA1 output size RFC 4226 recommends.
pub const SECRET_LEN: usize = 20;

/// A new random secret.
pub fn new_secret() -> std::io::Result<Vec<u8>> {
    let mut s = vec![0u8; SECRET_LEN];
    getrandom::fill(&mut s).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(s)
}

/// The time step `now` (Unix seconds) falls in.
pub fn step_at(now: i64) -> i64 {
    now.div_euclid(STEP)
}

/// HOTP (RFC 4226 section 5.3): the code for counter `counter`.
pub fn hotp(secret: &[u8], counter: u64) -> u32 {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let h = ring::hmac::sign(&key, &counter.to_be_bytes());
    let h = h.as_ref();
    let o = usize::from(h[h.len() - 1] & 0x0f);
    let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    bin % 10u32.pow(DIGITS)
}

/// The step, within one either side of `now`'s, whose code `code` is: six
/// digits, spaces ignored. `None` if it's none of them.
pub fn matching_step(secret: &[u8], code: &str, now: i64) -> Option<i64> {
    let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() != DIGITS as usize || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let wanted: u32 = digits.parse().ok()?;
    let now = step_at(now);
    // Oldest first, so a code matching two steps (one in a million) counts
    // as the earlier, and can't be accepted twice.
    (now - 1..=now + 1).find(|&s| s >= 0 && hotp(secret, s as u64) == wanted)
}

/// The secret as base32 (RFC 4648, no padding), as apps take it typed in.
pub fn base32(secret: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0);
    for &b in secret {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buf >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buf << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Base32 in groups of four, easier to type.
pub fn grouped(b32: &str) -> String {
    b32.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The `otpauth://` URI an authenticator app reads from the QR code: the
/// account `login` at the station `station`.
pub fn uri(secret: &[u8], login: &str, station: &str) -> String {
    let issuer = pct(&format!("ferrite-bbs {station}"));
    format!(
        "otpauth://totp/{issuer}:{}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP}",
        pct(login),
        base32(secret)
    )
}

/// Percent-encoding for the URI: everything but unreserved characters.
fn pct(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The QR code's modules (true is dark), with its width.
fn modules(text: &str) -> Option<(usize, Vec<bool>)> {
    let qr = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some((qr.width(), qr.to_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect()))
}

/// The QR code as an SVG image, dark on light with a quiet zone, for the web.
pub fn qr_svg(text: &str) -> Option<String> {
    let (w, m) = modules(text)?;
    let quiet = 4;
    let size = w + 2 * quiet;
    let mut path = String::new();
    for (i, _) in m.iter().enumerate().filter(|(_, d)| **d) {
        let _ = write!(path, "M{} {}h1v1h-1z", i % w + quiet, i / w + quiet);
    }
    Some(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" width=\"{px}\" \
         height=\"{px}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code\">\
         <rect width=\"{size}\" height=\"{size}\" fill=\"#fff\"/><path fill=\"#000\" d=\"{path}\"/></svg>",
        px = size * 5
    ))
}

/// The QR code in block characters, two rows of modules to a line, for a
/// terminal. Light modules are drawn and dark ones left blank, which reads
/// right on the usual light-on-dark terminal.
pub fn qr_text(text: &str) -> Option<String> {
    let (w, m) = modules(text)?;
    let quiet = 2;
    let size = w + 2 * quiet;
    let light = |x: usize, y: usize| {
        if x < quiet || y < quiet || x >= w + quiet || y >= w + quiet {
            return true;
        }
        !m[(y - quiet) * w + (x - quiet)]
    };
    let mut out = String::new();
    for y in (0..size).step_by(2) {
        for x in 0..size {
            let top = light(x, y);
            let bottom = y + 1 >= size || light(x, y + 1);
            out.push(match (top, bottom) {
                (true, true) => '\u{2588}',
                (true, false) => '\u{2580}',
                (false, true) => '\u{2584}',
                (false, false) => ' ',
            });
        }
        out.push('\n');
    }
    Some(out)
}

/// What came of a code offered to unlock sysop commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    Accepted,
    /// Wrong, or one already used.
    Refused,
    /// Too many wrong codes: refused until then (Unix seconds).
    Locked(i64),
    /// The account has no codes set up.
    NotSetUp,
}

/// Checks `code` for the account `user_id` at `now`, and records the
/// outcome: an accepted step can't be used again, and wrong codes count
/// toward a lockout. A code already used is wrong, and counts too: it may
/// be someone replaying one they heard.
pub async fn check(
    store: &StoreHandle,
    user_id: i64,
    code: &str,
    now: i64,
) -> Result<Checked, Failed> {
    let code = code.to_string();
    store
        .call(move |s| {
            s.transaction(|tx| {
                let Some(t) = tx.totp(user_id)? else { return Ok(Checked::NotSetUp) };
                let Some(secret) = t.secret else { return Ok(Checked::NotSetUp) };
                if let Some(until) = t.locked_until.filter(|&u| u > now) {
                    return Ok(Checked::Locked(until));
                }
                match matching_step(&secret, &code, now) {
                    Some(step) if step > t.last_step => {
                        tx.totp_accepted(user_id, step)?;
                        Ok(Checked::Accepted)
                    }
                    _ => Ok(match tx.totp_refused(user_id, now)? {
                        Some(until) => Checked::Locked(until),
                        None => Checked::Refused,
                    }),
                }
            })
        })
        .await
        .map_err(|_| Failed)?
        .map_err(|_| Failed)
}

/// Starts setting up codes for `user_id`: a new secret, pending until a
/// code from it is confirmed. A secret already in use goes on working
/// until then.
pub async fn begin(store: &StoreHandle, user_id: i64) -> Result<Vec<u8>, Failed> {
    let secret = new_secret().map_err(|_| Failed)?;
    let s = secret.clone();
    store
        .call(move |st| st.transaction(|tx| tx.totp_begin(user_id, &s)))
        .await
        .map_err(|_| Failed)?
        .map_err(|_| Failed)?;
    Ok(secret)
}

/// What came of a code offered to finish a setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmed {
    Done,
    Wrong,
    NothingPending,
}

/// Finishes a setup: `code` must come from the pending secret.
pub async fn confirm(
    store: &StoreHandle,
    user_id: i64,
    code: &str,
    now: i64,
) -> Result<Confirmed, Failed> {
    let code = code.to_string();
    store
        .call(move |s| {
            s.transaction(|tx| -> Result<Confirmed, StoreError> {
                let Some(pending) = tx.totp(user_id)?.and_then(|t| t.pending) else {
                    return Ok(Confirmed::NothingPending);
                };
                match matching_step(&pending, &code, now) {
                    Some(step) => {
                        tx.totp_confirm(user_id, step, now)?;
                        Ok(Confirmed::Done)
                    }
                    None => Ok(Confirmed::Wrong),
                }
            })
        })
        .await
        .map_err(|_| Failed)?
        .map_err(|_| Failed)
}

/// The store couldn't be reached, or failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failed;

impl From<StoreGone> for Failed {
    fn from(_: StoreGone) -> Self {
        Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4226 appendix D: the secret "12345678901234567890", counters 0-9.
    #[test]
    fn hotp_matches_rfc_4226() {
        let want = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
        for (counter, &code) in want.iter().enumerate() {
            assert_eq!(hotp(b"12345678901234567890", counter as u64), code, "counter {counter}");
        }
    }

    /// RFC 6238 appendix B (SHA-1 rows), as six digits: the last six of the
    /// published eight.
    #[test]
    fn totp_matches_rfc_6238() {
        for (time, code) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            assert_eq!(
                matching_step(b"12345678901234567890", code, time),
                Some(step_at(time)),
                "at {time}"
            );
        }
    }

    #[test]
    fn a_step_either_side_counts_and_no_further() {
        let s = b"12345678901234567890";
        let code = format!("{:06}", hotp(s, step_at(1_000_000) as u64));
        assert_eq!(matching_step(s, &code, 1_000_000 - STEP), Some(step_at(1_000_000)));
        assert_eq!(matching_step(s, &code, 1_000_000 + STEP), Some(step_at(1_000_000)));
        assert_eq!(matching_step(s, &code, 1_000_000 + 2 * STEP), None);
        assert_eq!(
            matching_step(s, &format!("{} {}", &code[..3], &code[3..]), 1_000_000),
            Some(step_at(1_000_000))
        );
        for bad in ["", "12345", "1234567", "12a456"] {
            assert_eq!(matching_step(s, bad, 1_000_000), None, "{bad:?}");
        }
    }

    /// RFC 4648 section 10's test vectors, without the padding.
    #[test]
    fn base32_matches_rfc_4648() {
        for (input, want) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(input.as_bytes()), want, "{input:?}");
        }
        assert_eq!(grouped("MZXW6YTBOI"), "MZXW 6YTB OI");
    }

    #[test]
    fn the_uri_and_qr_codes() {
        let u = uri(b"12345678901234567890", "Q1ABC", "Q1ABC");
        assert_eq!(
            u,
            "otpauth://totp/ferrite-bbs%20Q1ABC:Q1ABC?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\
             &issuer=ferrite-bbs%20Q1ABC&algorithm=SHA1&digits=6&period=30"
        );
        let svg = qr_svg(&u).unwrap();
        assert!(svg.starts_with("<svg") && svg.contains("<path fill=\"#000\" d=\"M"), "{svg}");
        let text = qr_text(&u).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let width = lines[0].chars().count();
        assert!(lines.iter().all(|l| l.chars().count() == width) && width <= 80, "{text}");
        assert!(lines[0].chars().all(|c| c == '\u{2588}'), "a quiet zone on top: {text}");
    }
}
