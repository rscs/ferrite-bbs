//! `axip-bridge`: relays AXIP (IP protocol 93) to AXUDP and back, so the
//! ferrite-bbs daemon can run unprivileged, or on a machine without raw IP.
//!
//! It is the only piece that needs raw-socket rights (`CAP_NET_RAW` on Linux).
//! It passes frames unchanged, FCS included, between one AXIP peer and the
//! daemon's AXUDP port.
//!
//! ```text
//! axip-bridge --peer 44.0.0.1 --listen 127.0.0.1:10093 --daemon 127.0.0.1:10094
//! ```

use std::net::{IpAddr, SocketAddr};

use ferrite_axip::{IPPROTO_AX25, strip_ipv4_header};
use tokio::net::UdpSocket;

struct Args {
    peer: IpAddr,
    listen: SocketAddr,
    daemon: SocketAddr,
}

fn args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let (mut peer, mut listen, mut daemon) = (None, None, None);
    while let Some(a) = it.next() {
        let v = it.next().ok_or(format!("{a} needs a value"))?;
        match a.as_str() {
            "--peer" => peer = Some(v.parse().map_err(|_| format!("bad --peer {v}"))?),
            "--listen" => listen = Some(v.parse().map_err(|_| format!("bad --listen {v}"))?),
            "--daemon" => daemon = Some(v.parse().map_err(|_| format!("bad --daemon {v}"))?),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    Ok(Args {
        peer: peer.ok_or("--peer is required")?,
        listen: listen.ok_or("--listen is required")?,
        daemon: daemon.ok_or("--daemon is required")?,
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!(
                "axip-bridge: {e}\nusage: axip-bridge --peer IP --listen ADDR:PORT --daemon ADDR:PORT"
            );
            std::process::exit(2);
        }
    };
    let raw = {
        use socket2::{Domain, Protocol, Socket, Type};
        let opened = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(IPPROTO_AX25)))
            .and_then(|s| s.set_nonblocking(true).map(|()| s))
            .and_then(|s| UdpSocket::from_std(s.into()));
        match opened {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "axip-bridge: can't open a raw IP socket ({e}); it needs CAP_NET_RAW or root"
                );
                std::process::exit(1);
            }
        }
    };
    let udp = match UdpSocket::bind(a.listen).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("axip-bridge: can't bind {}: {e}", a.listen);
            std::process::exit(1);
        }
    };
    eprintln!("axip-bridge: {} (AXIP) <-> {} -> {} (AXUDP)", a.peer, a.listen, a.daemon);
    let (mut from_ip, mut from_udp) = (vec![0u8; 2048], vec![0u8; 2048]);
    loop {
        tokio::select! {
            r = raw.recv_from(&mut from_ip) => match r {
                Ok((n, src)) if src.ip() == a.peer => {
                    if let Some(payload) = strip_ipv4_header(&from_ip[..n]) {
                        let _ = udp.send_to(payload, a.daemon).await;
                    }
                }
                Ok(_) => {} // not our peer
                Err(e) => eprintln!("axip-bridge: raw receive: {e}"),
            },
            r = udp.recv_from(&mut from_udp) => match r {
                Ok((n, src)) if src == a.daemon => {
                    if let Err(e) = raw.send_to(&from_udp[..n], SocketAddr::new(a.peer, 0)).await {
                        eprintln!("axip-bridge: raw send: {e}");
                    }
                }
                Ok(_) => {} // only the daemon may send through the bridge
                Err(e) => eprintln!("axip-bridge: udp receive: {e}"),
            },
            _ = tokio::signal::ctrl_c() => return,
        }
    }
}
