//! Which path a connection uses (DIRECT.md §4.3): direct or through an iroh
//! relay, and for a direct path whether the remote address is on this network
//! (private) or across the internet (public). The engine reports; the callers
//! decide ("only direct").

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use iroh::TransportAddr;
use iroh::endpoint::Connection;
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Direct,
    Relay,
    None,
}

impl PathKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PathKind::Direct => "direct",
            PathKind::Relay => "relay",
            PathKind::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Loopback, RFC 1918, link-local, CGNAT/Tailscale, IPv6 ULA.
    Private,
    Public,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Private => "private",
            Network::Public => "public",
        }
    }
}

/// The ranges the LAN listener of DIRECT.md §1.5 also treats as local.
pub fn classify(ip: IpAddr) -> Network {
    let private = match ip {
        IpAddr::V4(v4) => private_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => private_v4(v4),
            None => private_v6(v6),
        },
    };
    if private { Network::Private } else { Network::Public }
}

fn private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || (a == 100 && (64..128).contains(&b))
}

/// Loopback, ULA `fc00::/7`, link-local `fe80::/10` and the deprecated
/// site-local `fec0::/10` (never routed globally; Android emulators and some
/// old routers still hand it out).
fn private_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    ip.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80 || (first & 0xffc0) == 0xfec0
}

/// A connection's path at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathState {
    pub kind: PathKind,
    pub network: Option<Network>,
    pub rtt_ms: Option<u64>,
}

impl PathState {
    pub const NONE: PathState = PathState { kind: PathKind::None, network: None, rtt_ms: None };

    /// The selected path of `conn` now.
    pub fn of(conn: &Connection) -> Self {
        Self::from_paths(conn.paths().iter().map(|p| (p.is_selected(), p.remote_addr().clone(), p.rtt())))
    }

    /// From `(selected, remote address, rtt)` of each open path.
    pub fn from_paths(paths: impl IntoIterator<Item = (bool, TransportAddr, std::time::Duration)>) -> Self {
        for (selected, addr, rtt) in paths {
            if !selected {
                continue;
            }
            let rtt_ms = Some(rtt.as_millis() as u64).filter(|r| *r > 0);
            return match addr {
                TransportAddr::Ip(sa) => PathState { kind: PathKind::Direct, network: Some(classify(sa.ip())), rtt_ms },
                TransportAddr::Relay(_) => PathState { kind: PathKind::Relay, network: None, rtt_ms },
                _ => PathState { kind: PathKind::None, network: None, rtt_ms },
            };
        }
        Self::NONE
    }

    /// Whether every open path of `conn` is direct to a private address
    /// (and there is at least one): the admission rule of a local session
    /// (DIRECT.md §5.4 step 2).
    pub fn all_private(conn: &Connection) -> bool {
        let paths = conn.paths();
        let mut any = false;
        for p in paths.iter() {
            match p.remote_addr() {
                TransportAddr::Ip(sa) if classify(sa.ip()) == Network::Private => any = true,
                _ => return false,
            }
        }
        any
    }

    /// Same path, ignoring the round-trip time.
    pub fn same_route(&self, other: &PathState) -> bool {
        self.kind == other.kind && self.network == other.network
    }

    /// The fields events and answers carry.
    pub fn to_json(&self) -> Value {
        json!({
            "path": self.kind.as_str(),
            "network": self.network.map(Network::as_str),
            "rtt_ms": self.rtt_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies_private_and_public_ranges() {
        for p in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.62",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "fd12::1",
            "fe80::1",
            "fec0::5054:ff:fe12:3456",
            "::1",
            "::ffff:192.168.1.1",
        ] {
            assert_eq!(classify(ip(p)), Network::Private, "{p}");
        }
        for p in [
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "100.63.255.255",
            "2001:db8::1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert_eq!(classify(ip(p)), Network::Public, "{p}");
        }
    }

    #[test]
    fn state_follows_the_selected_path() {
        let relay: iroh::RelayUrl = "https://relay.example.com".parse().unwrap();
        let direct = TransportAddr::Ip("192.168.0.5:4000".parse().unwrap());
        let s = PathState::from_paths([
            (false, direct.clone(), Duration::from_millis(3)),
            (true, TransportAddr::Relay(relay.clone()), Duration::from_millis(40)),
        ]);
        assert_eq!(s, PathState { kind: PathKind::Relay, network: None, rtt_ms: Some(40) });
        let s = PathState::from_paths([
            (true, direct, Duration::from_millis(3)),
            (false, TransportAddr::Relay(relay), Duration::from_millis(40)),
        ]);
        assert_eq!(s, PathState { kind: PathKind::Direct, network: Some(Network::Private), rtt_ms: Some(3) });
        assert_eq!(PathState::from_paths([]), PathState::NONE);
        assert_eq!(s.to_json()["path"], "direct");
        assert_eq!(s.to_json()["network"], "private");
    }
}
