//! AX.25 frames: the address field, the control field (modulo 8), PID, and the
//! frame check sequence (AX.25 v2.2, sections 3 to 4 and 6).

use std::fmt;

/// An address: up to six letters or digits, and an SSID from 0 to 15. Unlike a
/// callsign, it may be a name such as `NODES` or `QST`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address {
    call: String,
    ssid: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("frame too short")]
    TooShort,
    #[error("bad address field")]
    BadAddress,
    #[error("too many digipeaters")]
    TooManyDigis,
    #[error("bad frame check sequence")]
    BadFcs,
}

impl Address {
    pub fn new(call: &str, ssid: u8) -> Option<Self> {
        let call = call.trim().to_ascii_uppercase();
        (!call.is_empty()
            && call.len() <= 6
            && call.bytes().all(|b| b.is_ascii_alphanumeric())
            && ssid <= 15)
            .then_some(Self { call, ssid })
    }

    /// Parses `CALL` or `CALL-SSID`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.split_once('-') {
            Some((c, n)) => Self::new(c, n.parse().ok()?),
            None => Self::new(s, 0),
        }
    }

    pub fn call(&self) -> &str {
        &self.call
    }

    pub fn ssid(&self) -> u8 {
        self.ssid
    }

    /// The seven-octet wire form: each character shifted left one bit, padded
    /// with spaces, then the SSID octet `CRRSSSSx`. `high` is the C or H bit;
    /// `last` sets the extension bit.
    pub fn encode(&self, high: bool, last: bool) -> [u8; 7] {
        let mut out = [b' ' << 1; 7];
        for (i, b) in self.call.bytes().enumerate() {
            out[i] = b << 1;
        }
        out[6] = 0x60 | (self.ssid << 1) | u8::from(last) | if high { 0x80 } else { 0 };
        out
    }

    /// Decodes seven octets. Returns the address, the C/H bit, and whether it
    /// was the last address.
    pub fn decode(b: &[u8]) -> Result<(Self, bool, bool), FrameError> {
        if b.len() < 7 {
            return Err(FrameError::TooShort);
        }
        let mut call = String::new();
        for &c in &b[..6] {
            if c & 1 != 0 {
                return Err(FrameError::BadAddress);
            }
            let ch = c >> 1;
            if ch != b' ' {
                call.push(ch as char);
            }
        }
        let addr = Self::new(&call, (b[6] >> 1) & 0x0f).ok_or(FrameError::BadAddress)?;
        Ok((addr, b[6] & 0x80 != 0, b[6] & 1 != 0))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ssid == 0 {
            f.write_str(&self.call)
        } else {
            write!(f, "{}-{}", self.call, self.ssid)
        }
    }
}

/// Supervisory frame types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Supervisory {
    Rr,
    Rnr,
    Rej,
    Srej,
}

/// Unnumbered frame types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unnumbered {
    Sabm,
    Sabme,
    Disc,
    Dm,
    Ua,
    Frmr,
    Ui,
    Xid,
    Test,
}

/// The control field, modulo 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    I { ns: u8, nr: u8, poll: bool },
    S { kind: Supervisory, nr: u8, pf: bool },
    U { kind: Unnumbered, pf: bool },
}

impl Control {
    pub fn encode(self) -> u8 {
        match self {
            Self::I { ns, nr, poll } => ((nr & 7) << 5) | (u8::from(poll) << 4) | ((ns & 7) << 1),
            Self::S { kind, nr, pf } => {
                let k = match kind {
                    Supervisory::Rr => 0x01,
                    Supervisory::Rnr => 0x05,
                    Supervisory::Rej => 0x09,
                    Supervisory::Srej => 0x0d,
                };
                ((nr & 7) << 5) | (u8::from(pf) << 4) | k
            }
            Self::U { kind, pf } => {
                let k = match kind {
                    Unnumbered::Sabm => 0x2f,
                    Unnumbered::Sabme => 0x6f,
                    Unnumbered::Disc => 0x43,
                    Unnumbered::Dm => 0x0f,
                    Unnumbered::Ua => 0x63,
                    Unnumbered::Frmr => 0x87,
                    Unnumbered::Ui => 0x03,
                    Unnumbered::Xid => 0xaf,
                    Unnumbered::Test => 0xe3,
                };
                k | (u8::from(pf) << 4)
            }
        }
    }

    pub fn decode(c: u8) -> Option<Self> {
        if c & 1 == 0 {
            return Some(Self::I { ns: (c >> 1) & 7, nr: c >> 5, poll: c & 0x10 != 0 });
        }
        let pf = c & 0x10 != 0;
        if c & 3 == 1 {
            let kind = match c & 0x0f {
                0x01 => Supervisory::Rr,
                0x05 => Supervisory::Rnr,
                0x09 => Supervisory::Rej,
                0x0d => Supervisory::Srej,
                _ => return None,
            };
            return Some(Self::S { kind, nr: c >> 5, pf });
        }
        let kind = match c & !0x10 {
            0x2f => Unnumbered::Sabm,
            0x6f => Unnumbered::Sabme,
            0x43 => Unnumbered::Disc,
            0x0f => Unnumbered::Dm,
            0x63 => Unnumbered::Ua,
            0x87 => Unnumbered::Frmr,
            0x03 => Unnumbered::Ui,
            0xaf => Unnumbered::Xid,
            0xe3 => Unnumbered::Test,
            _ => return None,
        };
        Some(Self::U { kind, pf })
    }

    /// True for frames that carry a PID: I and UI.
    pub fn has_pid(self) -> bool {
        matches!(self, Self::I { .. } | Self::U { kind: Unnumbered::Ui, .. })
    }
}

/// PID: no layer 3 (plain text, a BBS connection).
pub const PID_NONE: u8 = 0xf0;
/// PID: NET/ROM.
pub const PID_NETROM: u8 = 0xcf;

/// A frame without its FCS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub dest: Address,
    pub source: Address,
    /// Digipeaters, with their has-been-repeated bit.
    pub digis: Vec<(Address, bool)>,
    /// v2 command/response: true for a command (dest C=1, source C=0).
    pub command: bool,
    pub control: Control,
    pub pid: Option<u8>,
    pub info: Vec<u8>,
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 7 * self.digis.len() + self.info.len());
        let last_addr = self.digis.is_empty();
        out.extend_from_slice(&self.dest.encode(self.command, false));
        out.extend_from_slice(&self.source.encode(!self.command, last_addr));
        for (i, (d, h)) in self.digis.iter().enumerate() {
            out.extend_from_slice(&d.encode(*h, i + 1 == self.digis.len()));
        }
        out.push(self.control.encode());
        if self.control.has_pid() {
            out.push(self.pid.unwrap_or(PID_NONE));
        }
        out.extend_from_slice(&self.info);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, FrameError> {
        let (dest, dest_c, end) = Address::decode(b)?;
        if end {
            return Err(FrameError::BadAddress);
        }
        let (source, src_c, mut end) = Address::decode(b.get(7..).ok_or(FrameError::TooShort)?)?;
        let mut pos = 14;
        let mut digis = Vec::new();
        while !end {
            if digis.len() == 8 {
                return Err(FrameError::TooManyDigis);
            }
            let (d, h, e) = Address::decode(b.get(pos..).ok_or(FrameError::TooShort)?)?;
            digis.push((d, h));
            end = e;
            pos += 7;
        }
        let control = Control::decode(*b.get(pos).ok_or(FrameError::TooShort)?)
            .ok_or(FrameError::BadAddress)?;
        pos += 1;
        let pid = if control.has_pid() {
            let p = *b.get(pos).ok_or(FrameError::TooShort)?;
            pos += 1;
            Some(p)
        } else {
            None
        };
        // v2: command if dest C=1 and source C=0. Treat old (equal bits) as command.
        let command = dest_c || !src_c;
        Ok(Self { dest, source, digis, command, control, pid, info: b[pos..].to_vec() })
    }

    /// The frame with its FCS appended, low byte first.
    pub fn encode_with_fcs(&self) -> Vec<u8> {
        let mut out = self.encode();
        let f = fcs(&out);
        out.extend_from_slice(&f.to_le_bytes());
        out
    }

    /// Decodes a frame followed by its FCS, checking it.
    pub fn decode_with_fcs(b: &[u8]) -> Result<Self, FrameError> {
        if b.len() < 3 {
            return Err(FrameError::TooShort);
        }
        let (body, f) = b.split_at(b.len() - 2);
        if fcs(body).to_le_bytes() != [f[0], f[1]] {
            return Err(FrameError::BadFcs);
        }
        Self::decode(body)
    }
}

/// The frame check sequence: CRC-16 with polynomial x^16 + x^12 + x^5 + 1,
/// bit-reflected, preset to all ones, complemented (AX.25 v2.2 section 3.8,
/// as HDLC).
pub fn fcs(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x8408 } else { crc >> 1 };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Address {
        Address::parse(s).unwrap()
    }

    #[test]
    fn fcs_check_value() {
        // The standard check value for CRC-16/X-25 over "123456789".
        assert_eq!(fcs(b"123456789"), 0x906e);
    }

    #[test]
    fn address_wire_form() {
        let e = a("Q1ABC-7").encode(true, true);
        assert_eq!(&e[..6], &[b'Q' << 1, b'1' << 1, b'A' << 1, b'B' << 1, b'C' << 1, b' ' << 1]);
        assert_eq!(e[6], 0x80 | 0x60 | (7 << 1) | 1);
        let (back, high, last) = Address::decode(&e).unwrap();
        assert_eq!((back, high, last), (a("Q1ABC-7"), true, true));
        assert!(Address::parse("TOOLONG1").is_none());
        assert!(Address::parse("Q1ABC-16").is_none());
        assert_eq!(a("NODES").to_string(), "NODES");
    }

    #[test]
    fn control_round_trips() {
        for c in [
            Control::I { ns: 5, nr: 3, poll: true },
            Control::S { kind: Supervisory::Rej, nr: 7, pf: false },
            Control::U { kind: Unnumbered::Sabm, pf: true },
            Control::U { kind: Unnumbered::Ui, pf: false },
            Control::U { kind: Unnumbered::Ua, pf: true },
        ] {
            assert_eq!(Control::decode(c.encode()), Some(c));
        }
        assert_eq!(Control::U { kind: Unnumbered::Sabm, pf: true }.encode(), 0x3f);
    }

    #[test]
    fn frames_round_trip_with_fcs() {
        let f = Frame {
            dest: a("NODES"),
            source: a("Q1ABC-7"),
            digis: vec![(a("Q2XYZ-1"), true)],
            command: true,
            control: Control::U { kind: Unnumbered::Ui, pf: false },
            pid: Some(PID_NETROM),
            info: vec![0xff, b'Q', b'N', b'O', b'D', b'E', b' '],
        };
        let wire = f.encode_with_fcs();
        assert_eq!(Frame::decode_with_fcs(&wire).unwrap(), f);
        let mut bad = wire.clone();
        bad[3] ^= 0x02;
        assert_eq!(Frame::decode_with_fcs(&bad), Err(FrameError::BadFcs));
        let s = Frame {
            control: Control::S { kind: Supervisory::Rr, nr: 2, pf: true },
            pid: None,
            info: vec![],
            digis: vec![],
            command: false,
            ..f
        };
        assert_eq!(Frame::decode(&s.encode()).unwrap(), s);
    }
}
