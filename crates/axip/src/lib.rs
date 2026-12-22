//! AX.25 frames over IP networks.
//!
//! - **AXIP** (RFC 1226): each AX.25 frame, with its FCS, is the payload of an
//!   IP datagram with protocol 93. This needs a raw socket: `CAP_NET_RAW` on
//!   Linux, or Administrator/root elsewhere (see `axip-bridge`).
//! - **AXUDP**: the same frame and FCS as a UDP datagram.
//!
//! Both are datagram sockets, so both use tokio's `UdpSocket`; a raw socket is
//! converted to one. Frames are accepted only from the configured peers, since
//! a raw socket sees every protocol-93 packet the host receives.
//!
//! One socket serves every port on the same local address (the node opens one
//! per address, with all those ports' peers): a raw socket gets a copy of
//! every protocol-93 packet for its address, so a socket per port read each
//! frame once per port. Each frame says which peer sent it, and the node
//! hands it to that peer's port.

use std::io;
use std::net::{IpAddr, SocketAddr};

use ferrite_ax25::Frame;
use tokio::net::UdpSocket;

/// IP protocol number for AX.25 over IP.
pub const IPPROTO_AX25: i32 = 93;

/// How frames travel.
#[derive(Debug)]
pub enum Transport {
    /// IP protocol 93 to and from `peers`.
    RawIp { socket: UdpSocket, peers: Vec<IpAddr> },
    /// UDP to and from `peers`.
    Udp { socket: UdpSocket, peers: Vec<SocketAddr> },
}

/// A frame from a peer, or why one was dropped.
#[derive(Debug)]
pub enum Received {
    Frame {
        frame: Frame,
        from: SocketAddr,
    },
    /// Not from a configured peer, too short, or a bad FCS.
    Dropped {
        from: SocketAddr,
        why: &'static str,
    },
}

impl Transport {
    /// Opens a raw protocol-93 socket for the given peers. With `source`, the
    /// socket is bound to that address: packets go out from it (so source-based
    /// policy routing picks the right path, e.g. into a WireGuard tunnel) and
    /// only packets addressed to it are received.
    pub fn raw_ip(peers: Vec<IpAddr>, source: Option<IpAddr>) -> io::Result<Self> {
        use socket2::{Domain, Protocol, Socket, Type};
        let s = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(IPPROTO_AX25)))?;
        if let Some(ip) = source {
            s.bind(&SocketAddr::new(ip, 0).into())?;
        }
        s.set_nonblocking(true)?;
        let std: std::net::UdpSocket = s.into();
        Ok(Self::RawIp { socket: UdpSocket::from_std(std)?, peers })
    }

    /// Binds a UDP socket for the given peers.
    pub async fn udp(bind: SocketAddr, peers: Vec<SocketAddr>) -> io::Result<Self> {
        Ok(Self::Udp { socket: UdpSocket::bind(bind).await?, peers })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::RawIp { socket, .. } | Self::Udp { socket, .. } => socket.local_addr(),
        }
    }

    /// Sends a frame to one peer, for a socket several ports share. For raw
    /// IP only the address counts.
    pub async fn send_to(&self, frame: &Frame, peer: SocketAddr) -> io::Result<()> {
        let bytes = frame.encode_with_fcs();
        let socket = match self {
            Self::RawIp { socket, .. } | Self::Udp { socket, .. } => socket,
        };
        let peer = match self {
            Self::RawIp { .. } => SocketAddr::new(peer.ip(), 0),
            Self::Udp { .. } => peer,
        };
        socket.send_to(&bytes, peer).await?;
        Ok(())
    }

    /// Sends a frame to every peer.
    pub async fn send(&self, frame: &Frame) -> io::Result<()> {
        let bytes = frame.encode_with_fcs();
        match self {
            Self::RawIp { socket, peers } => {
                for p in peers {
                    socket.send_to(&bytes, SocketAddr::new(*p, 0)).await?;
                }
            }
            Self::Udp { socket, peers } => {
                for p in peers {
                    socket.send_to(&bytes, p).await?;
                }
            }
        }
        Ok(())
    }

    /// Waits for the next datagram.
    pub async fn recv(&self) -> io::Result<Received> {
        let mut buf = vec![0u8; 2048];
        let socket = match self {
            Self::RawIp { socket, .. } | Self::Udp { socket, .. } => socket,
        };
        let (n, from) = loop {
            match socket.recv_from(&mut buf).await {
                Ok(got) => break got,
                // Windows reports an ICMP port-unreachable for an earlier send
                // as a receive error (WSAECONNRESET). For a datagram socket it
                // means nothing: the peer just isn't up yet.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            }
        };
        match self {
            Self::RawIp { peers, .. } => {
                if !peers.contains(&from.ip()) {
                    return Ok(Received::Dropped { from, why: "not a configured peer" });
                }
                // A raw IPv4 socket delivers the IP header too.
                let Some(payload) = strip_ipv4_header(&buf[..n]) else {
                    return Ok(Received::Dropped { from, why: "bad IP header" });
                };
                Ok(decode(payload, from))
            }
            Self::Udp { peers, .. } => {
                if !peers.contains(&from) {
                    return Ok(Received::Dropped { from, why: "not a configured peer" });
                }
                Ok(decode(&buf[..n], from))
            }
        }
    }
}

fn decode(bytes: &[u8], from: SocketAddr) -> Received {
    match Frame::decode_with_fcs(bytes) {
        Ok(frame) => Received::Frame { frame, from },
        Err(ferrite_ax25::FrameError::BadFcs) => Received::Dropped { from, why: "bad FCS" },
        Err(_) => Received::Dropped { from, why: "not an AX.25 frame" },
    }
}

/// The payload after an IPv4 header, using its IHL. `None` if it isn't one.
pub fn strip_ipv4_header(b: &[u8]) -> Option<&[u8]> {
    let first = *b.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f) * 4;
    (ihl >= 20 && b.len() >= ihl).then(|| &b[ihl..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrite_ax25::{Address, Control, PID_NONE, Unnumbered};

    #[test]
    fn ip_header_is_stripped() {
        let mut pkt = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 93, 0, 0, 44, 0, 0, 1, 44, 0, 0, 2];
        pkt.extend_from_slice(b"frame");
        assert_eq!(strip_ipv4_header(&pkt), Some(&b"frame"[..]));
        // IHL 6 (24 bytes, with options).
        let mut opt = pkt.clone();
        opt[0] = 0x46;
        opt.splice(20..20, [1, 1, 1, 0]);
        assert_eq!(strip_ipv4_header(&opt), Some(&b"frame"[..]));
        assert_eq!(strip_ipv4_header(&[0x60; 40]), None, "IPv6");
        assert_eq!(strip_ipv4_header(&[0x45, 0, 0]), None, "truncated");
    }

    /// Needs CAP_NET_RAW. Run with `--ignored`, e.g. on Linux inside
    /// `unshare -rn` (with `ip link set lo up` first).
    #[tokio::test]
    #[ignore]
    async fn raw_ip_loopback() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let t = Transport::raw_ip(vec![lo], Some(lo)).expect("raw socket (needs CAP_NET_RAW)");
        let f = Frame {
            dest: Address::parse("Q2XYZ-7").unwrap(),
            source: Address::parse("Q1ABC-7").unwrap(),
            digis: vec![],
            command: true,
            control: Control::U { kind: Unnumbered::Ui, pf: false },
            pid: Some(PID_NONE),
            info: b"over protocol 93".to_vec(),
        };
        t.send(&f).await.unwrap();
        match tokio::time::timeout(std::time::Duration::from_secs(5), t.recv())
            .await
            .unwrap()
            .unwrap()
        {
            Received::Frame { frame, from } => {
                assert_eq!(frame, f);
                assert_eq!(from.ip(), lo);
            }
            other => panic!("{other:?}"),
        }
    }

    /// One socket, two peers (two ports sharing a local address): a frame
    /// goes to the peer it's for, and each one received says who sent it.
    #[tokio::test]
    async fn one_socket_for_two_peers() {
        let p1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let p2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (a1, a2) = (p1.local_addr().unwrap(), p2.local_addr().unwrap());
        let shared = Transport::udp("127.0.0.1:0".parse().unwrap(), vec![a1, a2]).await.unwrap();
        let here = shared.local_addr().unwrap();
        let f = Frame {
            dest: Address::parse("Q2XYZ-7").unwrap(),
            source: Address::parse("Q1ABC-7").unwrap(),
            digis: vec![],
            command: true,
            control: Control::U { kind: Unnumbered::Ui, pf: false },
            pid: Some(PID_NONE),
            info: b"for one".to_vec(),
        };
        shared.send_to(&f, a2).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = p2.recv_from(&mut buf).await.unwrap();
        assert_eq!(Frame::decode_with_fcs(&buf[..n]).unwrap(), f);
        let none =
            tokio::time::timeout(std::time::Duration::from_millis(100), p1.recv_from(&mut buf));
        assert!(none.await.is_err(), "nothing for the other peer");
        for (sock, addr) in [(&p1, a1), (&p2, a2)] {
            sock.send_to(&f.encode_with_fcs(), here).await.unwrap();
            match shared.recv().await.unwrap() {
                Received::Frame { from, .. } => assert_eq!(from, addr),
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn udp_round_trip_and_peer_filter() {
        let a = Transport::udp("127.0.0.1:0".parse().unwrap(), vec![]).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b = Transport::udp("127.0.0.1:0".parse().unwrap(), vec![a_addr]).await.unwrap();
        let b_addr = b.local_addr().unwrap();
        let a = match a {
            Transport::Udp { socket, .. } => Transport::Udp { socket, peers: vec![b_addr] },
            other => other,
        };
        let f = Frame {
            dest: Address::parse("Q2XYZ-7").unwrap(),
            source: Address::parse("Q1ABC-7").unwrap(),
            digis: vec![],
            command: true,
            control: Control::U { kind: Unnumbered::Ui, pf: false },
            pid: Some(PID_NONE),
            info: b"hello".to_vec(),
        };
        a.send(&f).await.unwrap();
        match b.recv().await.unwrap() {
            Received::Frame { frame, from } => {
                assert_eq!(frame, f);
                assert_eq!(from, a_addr);
            }
            other => panic!("{other:?}"),
        }
        // A stranger is dropped.
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger.send_to(&f.encode_with_fcs(), b_addr).await.unwrap();
        assert!(matches!(
            b.recv().await.unwrap(),
            Received::Dropped { why: "not a configured peer", .. }
        ));
        // A corrupted frame is dropped.
        let mut bad = f.encode_with_fcs();
        bad[2] ^= 0x10;
        if let Transport::Udp { socket, .. } = &a {
            socket.send_to(&bad, b_addr).await.unwrap();
        }
        assert!(matches!(b.recv().await.unwrap(), Received::Dropped { why: "bad FCS", .. }));
    }
}
