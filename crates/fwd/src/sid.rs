//! System identifiers: `[NAME-VERSION-FLAGS]`, sent at the start of a
//! forwarding session to say what each side supports (F6FBB forwarding
//! documentation).

use std::fmt;

/// A parsed SID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid {
    pub software: String,
    pub version: String,
    /// The feature letters, e.g. `B1FHIM$`.
    pub flags: String,
}

impl Sid {
    /// Parses `[JNOS-2.0-B1FHIM$]`. Requires the brackets and at least
    /// `NAME-FLAGS`; the flags are the part after the last `-`.
    pub fn parse(line: &str) -> Option<Self> {
        let inner = line.trim().strip_prefix('[')?.strip_suffix(']')?;
        let (head, flags) = inner.rsplit_once('-')?;
        let (software, version) = head.split_once('-').unwrap_or((head, ""));
        if software.is_empty() || flags.chars().any(char::is_whitespace) {
            return None;
        }
        Some(Self { software: software.into(), version: version.into(), flags: flags.into() })
    }

    pub fn has(&self, flag: char) -> bool {
        self.flags.contains(flag)
    }

    /// Hierarchical addresses.
    pub fn hierarchical(&self) -> bool {
        self.has('H')
    }

    /// BIDs on bulletins (`$`).
    pub fn bids(&self) -> bool {
        self.has('$')
    }

    /// FBB-style batched proposals (`F`).
    pub fn fbb(&self) -> bool {
        self.has('F')
    }

    /// FBB B1 compressed forwarding: `B1` and `F`.
    pub fn b1(&self) -> bool {
        self.flags.contains("B1") && self.fbb()
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}-{}-{}]", self.software, self.version, self.flags)
    }
}

/// This station's forwarding SID. It offers only what's implemented: MBL/RLI
/// ASCII forwarding with hierarchical addresses (H), message IDs (M), and BIDs
/// ($). Without F or B, an FBB or JNOS peer falls back to ASCII forwarding.
pub fn ours() -> Sid {
    Sid { software: "FERRITE".into(), version: "0.1".into(), flags: "HM$".into() }
}

/// The SID for a connection: on a binary-clean one (NET/ROM), also FBB B1
/// compressed forwarding (B1F).
pub fn ours_for(binary: bool) -> Sid {
    let mut s = ours();
    if binary {
        s.flags = "B1FHM$".into();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_sids() {
        let s = Sid::parse("[JNOS-2.0-B1FHIM$]").unwrap();
        assert_eq!(
            (s.software.as_str(), s.version.as_str(), s.flags.as_str()),
            ("JNOS", "2.0", "B1FHIM$")
        );
        assert!(s.fbb() && s.bids() && s.hierarchical());
        let s = Sid::parse("[FBB-7.00i-ABFHMX$]").unwrap();
        assert_eq!(s.version, "7.00i");
        let s = Sid::parse("[RLI-$]").unwrap();
        assert_eq!((s.software.as_str(), s.version.as_str()), ("RLI", ""));
        assert_eq!(Sid::parse("not a sid"), None);
        assert_eq!(Sid::parse("[]"), None);
        assert_eq!(ours().to_string(), "[FERRITE-0.1-HM$]");
        assert!(!ours().fbb());
        let s = Sid::parse("[FBB-7.00i-ABFHMX$]").unwrap();
        assert!(s.fbb() && !s.b1(), "F without B1");
        assert!(Sid::parse("[JNOS-2.0r-rc-B1FHIM$]").unwrap().b1());
        assert!(!Sid::parse("[X-1-B2HM$]").unwrap().b1());
        // The mailbox prints these at login; they must agree.
        assert_eq!(ours_for(false).to_string(), ferrite_mailbox::SID);
        assert_eq!(ours_for(true).to_string(), ferrite_mailbox::SID_B1);
        assert!(ours_for(true).b1());
    }
}
