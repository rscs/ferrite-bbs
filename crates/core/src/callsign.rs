//! Amateur radio callsigns with an optional SSID.
//!
//! The limits come from the AX.25 address field (AX.25 v2.2, section 3.12): a base
//! callsign of at most six characters, and a secondary station identifier (SSID)
//! from 0 to 15. Callsigns are case-insensitive and are stored in upper case.

use std::fmt;
use std::str::FromStr;

/// Maximum length of the base callsign, set by the AX.25 address field.
pub const MAX_BASE_LEN: usize = 6;
/// Highest SSID that fits in the AX.25 address field.
pub const MAX_SSID: u8 = 15;

/// A callsign such as `Q1ABC` or `Q2XYZ-7`.
///
/// The base is 1 to 6 ASCII letters and digits, containing at least one of each.
/// SSID 0 is written without a suffix, so `Q1ABC-0` and `Q1ABC` are equal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Callsign {
    base: String,
    ssid: u8,
}

/// Why a string is not a valid callsign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallsignError {
    Empty,
    TooLong,
    InvalidChar(char),
    /// A real callsign always has at least one letter and one digit.
    NotACallsign,
    BadSsid,
}

impl fmt::Display for CallsignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "callsign is empty"),
            Self::TooLong => write!(f, "callsign is longer than {MAX_BASE_LEN} characters"),
            Self::InvalidChar(c) => write!(f, "callsign contains invalid character {c:?}"),
            Self::NotACallsign => {
                write!(f, "callsign must contain at least one letter and one digit")
            }
            Self::BadSsid => write!(f, "SSID must be a number from 0 to {MAX_SSID}"),
        }
    }
}

impl std::error::Error for CallsignError {}

impl Callsign {
    /// Builds a callsign from a base and an SSID, validating both.
    pub fn new(base: &str, ssid: u8) -> Result<Self, CallsignError> {
        let base = validate_base(base)?;
        if ssid > MAX_SSID {
            return Err(CallsignError::BadSsid);
        }
        Ok(Self { base, ssid })
    }

    /// The base callsign without the SSID, in upper case.
    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn ssid(&self) -> u8 {
        self.ssid
    }

    /// The same station with SSID 0.
    pub fn without_ssid(&self) -> Self {
        Self { base: self.base.clone(), ssid: 0 }
    }

    /// True if `s` parses as a callsign. Used by the address classifier.
    pub fn looks_like(s: &str) -> bool {
        s.parse::<Self>().is_ok()
    }
}

fn validate_base(base: &str) -> Result<String, CallsignError> {
    if base.is_empty() {
        return Err(CallsignError::Empty);
    }
    if base.len() > MAX_BASE_LEN {
        return Err(CallsignError::TooLong);
    }
    if let Some(c) = base.chars().find(|c| !c.is_ascii_alphanumeric()) {
        return Err(CallsignError::InvalidChar(c));
    }
    let has_letter = base.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = base.chars().any(|c| c.is_ascii_digit());
    if !(has_letter && has_digit) {
        return Err(CallsignError::NotACallsign);
    }
    Ok(base.to_ascii_uppercase())
}

impl FromStr for Callsign {
    type Err = CallsignError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        match s.split_once('-') {
            None => Self::new(s, 0),
            Some((base, ssid)) => {
                // Only plain decimal digits: reject "+3", " 3", "03x" and the like.
                if ssid.is_empty() || ssid.len() > 2 || !ssid.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CallsignError::BadSsid);
                }
                let ssid: u8 = ssid.parse().map_err(|_| CallsignError::BadSsid)?;
                Self::new(base, ssid)
            }
        }
    }
}

impl fmt::Display for Callsign {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ssid == 0 {
            f.write_str(&self.base)
        } else {
            write!(f, "{}-{}", self.base, self.ssid)
        }
    }
}

impl serde::Serialize for Callsign {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Callsign {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(|e: CallsignError| {
            serde::de::Error::custom(format!("invalid callsign {s:?}: {e}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes() {
        let c: Callsign = "q2xyz-7".parse().unwrap();
        assert_eq!(c.base(), "Q2XYZ");
        assert_eq!(c.ssid(), 7);
        assert_eq!(c.to_string(), "Q2XYZ-7");
    }

    #[test]
    fn ssid_zero_is_the_bare_call() {
        let a: Callsign = "Q1ABC-0".parse().unwrap();
        let b: Callsign = "q1abc".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.to_string(), "Q1ABC");
    }

    #[test]
    fn accepts_fake_test_calls() {
        for s in ["Q0ABC", "q9zzz", "Q5JKL-15", "Q7XYZ-1"] {
            assert!(Callsign::looks_like(s), "{s}");
        }
    }

    #[test]
    fn rejects_non_callsigns() {
        assert_eq!("".parse::<Callsign>(), Err(CallsignError::Empty));
        assert_eq!("Q1ABCXX".parse::<Callsign>(), Err(CallsignError::TooLong));
        assert_eq!("QNODE".parse::<Callsign>(), Err(CallsignError::NotACallsign));
        assert_eq!("12345".parse::<Callsign>(), Err(CallsignError::NotACallsign));
        assert_eq!("N2.TS".parse::<Callsign>(), Err(CallsignError::InvalidChar('.')));
        for s in ["Q1ABC-16", "Q1ABC-", "Q1ABC-+3", "Q1ABC-007", "Q1ABC-1-2"] {
            assert!(s.parse::<Callsign>().is_err(), "{s}");
        }
    }
}
