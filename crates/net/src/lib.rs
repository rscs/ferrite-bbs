//! Outgoing TCP connections from a chosen source address.
//!
//! A station with addresses on more than one network (a 44Net address on a
//! WireGuard tunnel and a LAN address, say) may want a service's outgoing
//! connections to come from one of them, whatever the routing table would
//! pick: the address its partners and the convers hub know it by. Each
//! outgoing service has a `source` setting for that; without one, the
//! kernel chooses, as usual.

use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::net::{TcpSocket, TcpStream};

/// Connects to `to` (`host:port`), from `source` if one is given. Only
/// addresses of `to` in the same family as `source` are tried, in order;
/// the error says which source it was, so a missing address is plain.
pub async fn connect(to: &str, source: Option<IpAddr>) -> io::Result<TcpStream> {
    let Some(source) = source else {
        return TcpStream::connect(to).await;
    };
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(to).await?.collect();
    let mut last = None;
    for addr in addrs.iter().filter(|a| a.is_ipv4() == source.is_ipv4()) {
        match connect_from(*addr, source).await {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        let family = if source.is_ipv4() { "IPv4" } else { "IPv6" };
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("{to} has no {family} address to reach from source {source}"),
        )
    }))
}

async fn connect_from(addr: SocketAddr, source: IpAddr) -> io::Result<TcpStream> {
    let socket = if source.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    socket
        .bind(SocketAddr::new(source, 0))
        .map_err(|e| io::Error::new(e.kind(), format!("can't send from source {source}: {e}")))?;
    socket.connect(addr).await
}

/// Whether this host has `source` now (it can be bound), for
/// `check-config`. An address that comes later (a tunnel brought up after
/// the check) fails here and works once it's there.
pub fn is_local(source: IpAddr) -> bool {
    std::net::TcpListener::bind(SocketAddr::new(source, 0)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn from_the_source_given() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap().to_string();
        let source: IpAddr = "127.0.0.1".parse().unwrap();
        let (_s, (_t, peer)) =
            tokio::join!(async { connect(&to, Some(source)).await.unwrap() }, async {
                listener.accept().await.unwrap()
            });
        assert_eq!(peer.ip(), source);
        let (_s, _) = tokio::join!(async { connect(&to, None).await.unwrap() }, async {
            listener.accept().await.unwrap()
        });
    }

    #[tokio::test]
    async fn a_source_that_cant_be_used_says_so() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap().to_string();
        // Not an address of this host (TEST-NET-1).
        let e = connect(&to, Some("192.0.2.1".parse().unwrap())).await.unwrap_err();
        assert!(e.to_string().contains("source 192.0.2.1"), "{e}");
        // An IPv6 source can't reach an IPv4-only destination.
        let e = connect(&to, Some("::1".parse().unwrap())).await.unwrap_err();
        assert!(e.to_string().contains("no IPv6 address"), "{e}");
        assert!(is_local("127.0.0.1".parse().unwrap()));
        assert!(!is_local("192.0.2.1".parse().unwrap()));
    }
}
