//! Message types and bulletin identifiers.

use std::fmt;
use std::str::FromStr;

/// The message type letter used in `SP`/`SB`/`ST` and in forwarding proposals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    /// `P`: personal mail to one station.
    Personal,
    /// `B`: a bulletin, distributed to an area and flooded to partners.
    Bulletin,
    /// `T`: NTS traffic (a radiogram), routed by ZIP code.
    Traffic,
}

impl MessageType {
    pub fn letter(self) -> char {
        match self {
            Self::Personal => 'P',
            Self::Bulletin => 'B',
            Self::Traffic => 'T',
        }
    }

    pub fn from_letter(c: char) -> Option<Self> {
        match c.to_ascii_uppercase() {
            'P' => Some(Self::Personal),
            'B' => Some(Self::Bulletin),
            'T' => Some(Self::Traffic),
            _ => None,
        }
    }
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.letter())
    }
}

/// Maximum BID length. The FBB forwarding protocol limits a BID (and a MID) to
/// 12 characters.
pub const MAX_BID_LEN: usize = 12;

/// A bulletin ID (BID), or the message ID (MID) of personal mail.
///
/// BIDs are compared without regard to case, so they are stored in upper case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Bid(String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BidError {
    Empty,
    TooLong,
    /// BIDs travel inside space-separated protocol lines, so only printable,
    /// non-space ASCII is allowed.
    InvalidChar(char),
}

impl fmt::Display for BidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "BID is empty"),
            Self::TooLong => write!(f, "BID is longer than {MAX_BID_LEN} characters"),
            Self::InvalidChar(c) => write!(f, "BID contains invalid character {c:?}"),
        }
    }
}

impl std::error::Error for BidError {}

impl Bid {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Bid {
    type Err = BidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(BidError::Empty);
        }
        if let Some(c) = s.chars().find(|c| !c.is_ascii_graphic()) {
            return Err(BidError::InvalidChar(c));
        }
        if s.len() > MAX_BID_LEN {
            return Err(BidError::TooLong);
        }
        Ok(Self(s.to_ascii_uppercase()))
    }
}

impl fmt::Display for Bid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A stored message's body: everything after the blank line that ends the
/// header, whether lines end in CRLF or (in some imported or gatewayed mail)
/// bare LF; the first blank line of either kind counts. A message with no
/// blank line is all body, so nothing is hidden.
pub fn body_of(raw: &[u8]) -> &[u8] {
    let blank = |rest: &'_ [u8]| -> Option<usize> {
        if rest.starts_with(b"\r\n") {
            Some(2)
        } else if rest.starts_with(b"\n") {
            Some(1)
        } else {
            None
        }
    };
    if let Some(n) = blank(raw) {
        return &raw[n..];
    }
    for (i, _) in raw.iter().enumerate().filter(|(_, b)| **b == b'\n') {
        if let Some(n) = blank(&raw[i + 1..]) {
            return &raw[i + 1 + n..];
        }
    }
    raw
}

/// Stored text for display: UTF-8 if it is, otherwise Latin-1, which older
/// packet software sends. Never lossy.
pub fn decode_text(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => b.iter().map(|&c| char::from(c)).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_and_text() {
        assert_eq!(body_of(b"Subject: x\r\n\r\nhello\r\n"), b"hello\r\n");
        assert_eq!(body_of(b"Subject: x\n\nhello\n"), b"hello\n", "bare LF");
        assert_eq!(
            body_of(b"Subject: x\n\nA\r\n\r\nB\r\n"),
            b"A\r\n\r\nB\r\n",
            "the first blank line"
        );
        assert_eq!(body_of(b"Subject: x\r\n\r\nA\n\nB\n"), b"A\n\nB\n");
        assert_eq!(body_of(b"\r\nbody only"), b"body only");
        assert_eq!(body_of(b"no headers at all"), b"no headers at all");
        assert_eq!(decode_text("Café".as_bytes()), "Café");
        assert_eq!(decode_text(b"Caf\xe9"), "Café", "Latin-1");
    }

    #[test]
    fn message_type_letters_round_trip() {
        for t in [MessageType::Personal, MessageType::Bulletin, MessageType::Traffic] {
            assert_eq!(MessageType::from_letter(t.letter()), Some(t));
        }
        assert_eq!(MessageType::from_letter('b'), Some(MessageType::Bulletin));
        assert_eq!(MessageType::from_letter('X'), None);
    }

    #[test]
    fn bid_is_case_insensitive() {
        let a: Bid = "1234_q2xyz".parse().unwrap();
        let b: Bid = "1234_Q2XYZ".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.as_str(), "1234_Q2XYZ");
    }

    #[test]
    fn bid_limits() {
        assert!("123456789012".parse::<Bid>().is_ok());
        assert_eq!("1234567890123".parse::<Bid>(), Err(BidError::TooLong));
        assert_eq!("".parse::<Bid>(), Err(BidError::Empty));
        assert_eq!("12 34".parse::<Bid>(), Err(BidError::InvalidChar(' ')));
        assert_eq!("12é".parse::<Bid>(), Err(BidError::InvalidChar('é')));
    }
}
