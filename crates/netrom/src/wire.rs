//! NET/ROM wire formats: the NODES broadcast, the network (L3) header, and the
//! transport (L4) header. Callsigns use the AX.25 seven-octet encoding.

use ferrite_ax25::Address;

/// One entry in a NODES broadcast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodesEntry {
    pub dest: Address,
    pub alias: String,
    pub neighbor: Address,
    pub quality: u8,
}

/// A NODES broadcast (the info field of a UI frame to `NODES`, PID CF).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nodes {
    /// The sending node's alias.
    pub alias: String,
    pub entries: Vec<NodesEntry>,
}

fn alias_bytes(alias: &str) -> [u8; 6] {
    let mut out = [b' '; 6];
    for (i, b) in alias.bytes().take(6).enumerate() {
        out[i] = b.to_ascii_uppercase();
    }
    out
}

fn alias_from(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_end_matches([' ', '\0']).to_string()
}

fn addr(b: &[u8]) -> Option<Address> {
    Address::decode(b).ok().map(|(a, _, _)| a)
}

/// A NODES poll: signature 0xFE and the sender's alias, with no entries. It
/// asks neighbors to send their NODES broadcast now. Observed from a JNOS
/// neighbor at startup and every 12 minutes; JNOS answers within 60 ms.
pub fn nodes_poll(b: &[u8]) -> Option<String> {
    (b.len() >= 7 && b[0] == 0xfe).then(|| alias_from(&b[1..7]))
}

/// Encodes a NODES poll from the node with `alias`.
pub fn encode_nodes_poll(alias: &str) -> Vec<u8> {
    let mut out = vec![0xfe];
    out.extend_from_slice(&alias_bytes(alias));
    out
}

impl Nodes {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0xff];
        out.extend_from_slice(&alias_bytes(&self.alias));
        for e in &self.entries {
            out.extend_from_slice(&e.dest.encode(false, false));
            out.extend_from_slice(&alias_bytes(&e.alias));
            out.extend_from_slice(&e.neighbor.encode(false, false));
            out.push(e.quality);
        }
        out
    }

    /// Parses a NODES info field. Malformed trailing entries are ignored.
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 7 || b[0] != 0xff {
            return None;
        }
        let alias = alias_from(&b[1..7]);
        let entries = b[7..]
            .as_chunks::<21>()
            .0
            .iter()
            .filter_map(|c| {
                Some(NodesEntry {
                    dest: addr(&c[0..7])?,
                    alias: alias_from(&c[7..13]),
                    neighbor: addr(&c[13..20])?,
                    quality: c[20],
                })
            })
            .collect();
        Some(Self { alias, entries })
    }
}

/// L4 opcodes (the low nibble of the fifth transport byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    ConnectRequest,
    ConnectAck,
    DisconnectRequest,
    DisconnectAck,
    Info,
    InfoAck,
}

impl Opcode {
    fn code(self) -> u8 {
        match self {
            Self::ConnectRequest => 1,
            Self::ConnectAck => 2,
            Self::DisconnectRequest => 3,
            Self::DisconnectAck => 4,
            Self::Info => 5,
            Self::InfoAck => 6,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::ConnectRequest,
            2 => Self::ConnectAck,
            3 => Self::DisconnectRequest,
            4 => Self::DisconnectAck,
            5 => Self::Info,
            6 => Self::InfoAck,
            _ => return None,
        })
    }
}

/// Flags in the fifth transport byte.
pub const CHOKE: u8 = 0x80;
pub const NAK: u8 = 0x40;
pub const MORE: u8 = 0x20;

/// A NET/ROM packet: L3 header, L4 header, payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub origin: Address,
    pub dest: Address,
    pub ttl: u8,
    /// Circuit index and ID, as the receiver knows the circuit.
    pub index: u8,
    pub id: u8,
    /// Transmit and receive sequence numbers. In a Connect Ack they carry the
    /// acceptor's own circuit index and ID instead.
    pub tx: u8,
    pub rx: u8,
    pub opcode: Opcode,
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + self.payload.len());
        out.extend_from_slice(&self.origin.encode(false, false));
        out.extend_from_slice(&self.dest.encode(false, true));
        out.push(self.ttl);
        out.extend_from_slice(&[
            self.index,
            self.id,
            self.tx,
            self.rx,
            self.opcode.code() | (self.flags & 0xf0),
        ]);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 20 {
            return None;
        }
        Some(Self {
            origin: addr(&b[0..7])?,
            dest: addr(&b[7..14])?,
            ttl: b[14],
            index: b[15],
            id: b[16],
            tx: b[17],
            rx: b[18],
            opcode: Opcode::from_code(b[19] & 0x0f)?,
            flags: b[19] & 0xf0,
            payload: b[20..].to_vec(),
        })
    }
}

/// The payload of a Connect Request: proposed window, the user, and the node
/// the user is on.
pub fn connect_request_payload(window: u8, user: &Address, node: &Address) -> Vec<u8> {
    let mut p = vec![window];
    p.extend_from_slice(&user.encode(false, false));
    p.extend_from_slice(&node.encode(false, false));
    p
}

/// Parses a Connect Request payload. Extra trailing bytes (some
/// implementations add a timeout) are ignored.
pub fn parse_connect_request(p: &[u8]) -> Option<(u8, Address, Address)> {
    if p.len() < 15 {
        return None;
    }
    Some((p[0], addr(&p[1..8])?, addr(&p[8..15])?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Address {
        Address::parse(s).unwrap()
    }

    #[test]
    fn nodes_round_trip() {
        let n = Nodes {
            alias: "QNODE".into(),
            entries: vec![
                NodesEntry {
                    dest: a("Q3DEF-7"),
                    alias: "QDEF".into(),
                    neighbor: a("Q2XYZ-7"),
                    quality: 192,
                },
                NodesEntry {
                    dest: a("Q4GHI"),
                    alias: "".into(),
                    neighbor: a("Q2XYZ-7"),
                    quality: 150,
                },
            ],
        };
        let b = n.encode();
        assert_eq!(b.len(), 7 + 2 * 21);
        assert_eq!(Nodes::decode(&b).unwrap(), n);
        assert_eq!(Nodes::decode(&[0x00; 7]), None, "no 0xFF signature");
        let poll = encode_nodes_poll("qnode");
        assert_eq!(poll, b"\xfeQNODE ");
        assert_eq!(nodes_poll(&poll).as_deref(), Some("QNODE"));
        assert_eq!(Nodes::decode(&poll), None, "a poll isn't a broadcast");
        assert_eq!(nodes_poll(&n.encode()), None);
    }

    #[test]
    fn packet_round_trip() {
        let p = Packet {
            origin: a("Q1ABC-7"),
            dest: a("Q2XYZ-7"),
            ttl: 16,
            index: 3,
            id: 9,
            tx: 1,
            rx: 2,
            opcode: Opcode::Info,
            flags: MORE,
            payload: b"hello".to_vec(),
        };
        assert_eq!(Packet::decode(&p.encode()).unwrap(), p);
        let cr = connect_request_payload(4, &a("Q3DEF"), &a("Q1ABC-7"));
        let mut with_timeout = cr.clone();
        with_timeout.extend_from_slice(&[0x78, 0x00]);
        assert_eq!(parse_connect_request(&with_timeout), Some((4, a("Q3DEF"), a("Q1ABC-7"))));
    }
}
