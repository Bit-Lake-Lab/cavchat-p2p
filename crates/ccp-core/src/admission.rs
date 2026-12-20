//! Admission of incoming QUIC connection attempts, decided on the first
//! packet, before iroh keeps any handshake state for them:
//!
//! - a budget of handshakes in progress per endpoint (the path endpoint and
//!   the local endpoints have their own, so one cannot starve the other);
//! - a cap per source network: an IPv4 address, an IPv6 /64, or the peer of
//!   a relay-carried attempt;
//! - a stateless retry (QUIC address validation) for unvalidated sources
//!   under load, so spoofed or half-open attempts hold nothing;
//! - optionally, a throttle of sources whose local sessions failed.
//!
//! A [`Ticket`] counts an admitted attempt until it is dropped: at the end
//! of the handshake, or of the certificate exchange on local endpoints.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use iroh::EndpointId;
use iroh::endpoint::{Incoming, IncomingAddr};
use serde_json::{Value, json};

use crate::lock;
use crate::path::{Network, classify};

/// Where an attempt comes from, at the granularity one party controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    V4(Ipv4Addr),
    /// The /64 prefix.
    V6([u16; 4]),
    /// Carried by a relay: the relay authenticated this endpoint id.
    Relay(EndpointId),
    Other,
}

impl Source {
    pub fn of(addr: &IncomingAddr) -> Self {
        match addr {
            IncomingAddr::Ip(sa) => Self::from_ip(sa.ip()),
            IncomingAddr::Relay { endpoint_id, .. } => Source::Relay(*endpoint_id),
            _ => Source::Other,
        }
    }

    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Source::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Source::V4(v4),
                None => {
                    let s = v6.segments();
                    Source::V6([s[0], s[1], s[2], s[3]])
                }
            },
        }
    }
}

/// The IP of an attempt, when it came straight from an IP address.
pub fn source_ip(addr: &IncomingAddr) -> Option<IpAddr> {
    match addr {
        IncomingAddr::Ip(sa) => Some(sa.ip()),
        _ => None,
    }
}

/// Whether an attempt comes from this network (DIRECT.md §1 rule 5).
pub fn is_private(addr: &IncomingAddr) -> bool {
    source_ip(addr).is_some_and(|ip| classify(ip) == Network::Private)
}

#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// Admitted attempts in progress at most.
    pub budget: usize,
    /// Admitted attempts in progress per [`Source`] at most.
    pub per_source: usize,
    /// From this many in progress on, unvalidated sources must retry.
    pub retry_above: usize,
}

/// The path endpoint: 8 clients, a few attempts each.
pub const PATH: Policy = Policy { budget: 32, per_source: 4, retry_above: 8 };
/// A local endpoint: at most 16 waiting for a certificate (DIRECT.md §5.4).
pub const LOCAL: Policy = Policy { budget: 16, per_source: 4, retry_above: 4 };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Accept,
    /// Answer with a QUIC Retry: no state until the source proves it can
    /// receive at its address.
    Retry,
    /// Refuse (CONNECTION_REFUSED), with the reason for the `rejected` event.
    Refuse(&'static str),
    /// Drop without an answer.
    Ignore(&'static str),
}

#[derive(Debug, Default)]
struct Counts {
    total: usize,
    by_source: HashMap<Source, usize>,
}

#[derive(Debug)]
pub struct Admission {
    policy: Policy,
    counts: Mutex<Counts>,
}

impl Admission {
    pub fn new(policy: Policy) -> Arc<Self> {
        Arc::new(Self { policy, counts: Mutex::new(Counts::default()) })
    }

    /// The decision for an attempt from `src`; with `Accept`, the ticket that
    /// counts it. Pure apart from the counts.
    pub fn decide(self: &Arc<Self>, src: Source, validated: bool) -> (Decision, Option<Ticket>) {
        let mut c = lock(&self.counts);
        let from_src = c.by_source.get(&src).copied().unwrap_or(0);
        // A relay already authenticated the peer; an IP source may be spoofed.
        let validated = validated || matches!(src, Source::Relay(_));
        if !validated && (c.total >= self.policy.retry_above || from_src >= self.policy.per_source) {
            return (Decision::Retry, None);
        }
        if from_src >= self.policy.per_source || c.total >= self.policy.budget {
            return (Decision::Refuse("busy"), None);
        }
        c.total += 1;
        *c.by_source.entry(src).or_insert(0) += 1;
        (Decision::Accept, Some(Ticket { admission: self.clone(), src }))
    }

    /// Attempts in progress now.
    pub fn in_progress(&self) -> usize {
        lock(&self.counts).total
    }

    /// Decides for `incoming` and answers it unless admitted. `pre` may
    /// decide first (a foreign or throttled source).
    pub fn screen(
        self: &Arc<Self>,
        incoming: Incoming,
        pre: impl FnOnce(&IncomingAddr, Source) -> Option<Decision>,
    ) -> Outcome {
        let addr = incoming.remote_addr();
        let src = Source::of(&addr);
        let (decision, ticket) = match pre(&addr, src) {
            Some(d) => (d, None),
            None => self.decide(src, incoming.remote_addr_validated()),
        };
        match (decision, ticket) {
            (Decision::Accept, Some(t)) => Outcome::Admitted(Box::new(incoming), t),
            (Decision::Retry, _) => match incoming.retry() {
                Ok(()) => Outcome::Retried,
                // Only an already validated source cannot retry; it never
                // gets here, but drop it then.
                Err(e) => {
                    e.into_incoming().ignore();
                    Outcome::Ignored("busy")
                }
            },
            (Decision::Refuse(reason), _) => {
                incoming.refuse();
                Outcome::Refused(reason)
            }
            (Decision::Ignore(reason), _) => {
                incoming.ignore();
                Outcome::Ignored(reason)
            }
            (Decision::Accept, None) => {
                incoming.ignore();
                Outcome::Ignored("busy")
            }
        }
    }
}

/// What became of an attempt.
#[derive(Debug)]
pub enum Outcome {
    Admitted(Box<Incoming>, Ticket),
    /// Asked to prove its address first.
    Retried,
    Refused(&'static str),
    Ignored(&'static str),
}

/// Attempts by outcome, for `status`.
#[derive(Debug, Default)]
pub struct Counters {
    accepted: AtomicU64,
    retried: AtomicU64,
    refused: AtomicU64,
    ignored: AtomicU64,
}

impl Counters {
    pub fn count(&self, o: &Outcome) {
        let c = match o {
            Outcome::Admitted(..) => &self.accepted,
            Outcome::Retried => &self.retried,
            Outcome::Refused(_) => &self.refused,
            Outcome::Ignored(_) => &self.ignored,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn ignored(&self) {
        self.ignored.fetch_add(1, Ordering::Relaxed);
    }

    pub fn to_json(&self) -> Value {
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "accepted": n(&self.accepted), "retried": n(&self.retried),
            "refused": n(&self.refused), "ignored": n(&self.ignored),
        })
    }
}

/// One admitted attempt; released on drop.
#[derive(Debug)]
pub struct Ticket {
    admission: Arc<Admission>,
    src: Source,
}

impl Ticket {
    pub fn source(&self) -> Source {
        self.src
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut c = lock(&self.admission.counts);
        c.total = c.total.saturating_sub(1);
        if let Some(n) = c.by_source.get_mut(&self.src) {
            *n -= 1;
            if *n == 0 {
                c.by_source.remove(&self.src);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    const P: Policy = Policy { budget: 6, per_source: 2, retry_above: 3 };

    fn v4(last: u8) -> Source {
        Source::from_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 0, last)))
    }

    #[test]
    fn sources_group_ipv6_by_64_and_unmap_ipv4() {
        let a = Source::from_ip("2001:db8:1:2:aaaa::1".parse().unwrap());
        let b = Source::from_ip("2001:db8:1:2:bbbb::9".parse().unwrap());
        let c = Source::from_ip("2001:db8:1:3::1".parse().unwrap());
        assert_eq!(a, b);
        assert_ne!(a, c);
        let mapped = Source::from_ip(IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()));
        assert_eq!(mapped, Source::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(Source::from_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), Source::V6([0, 0, 0, 0]));
    }

    #[test]
    fn per_source_cap_budget_and_release() {
        let adm = Admission::new(P);
        let (d1, t1) = adm.decide(v4(1), true);
        let (d2, t2) = adm.decide(v4(1), true);
        assert_eq!((d1, d2), (Decision::Accept, Decision::Accept));
        // A third from the same source is refused; others still get in.
        assert_eq!(adm.decide(v4(1), true).0, Decision::Refuse("busy"));
        let others: Vec<_> = (2..6).map(|i| adm.decide(v4(i), true)).collect();
        assert!(others.iter().all(|(d, _)| *d == Decision::Accept));
        assert_eq!(adm.in_progress(), 6);
        // Budget full.
        assert_eq!(adm.decide(v4(9), true).0, Decision::Refuse("busy"));
        drop(t1);
        drop(others);
        assert_eq!(adm.in_progress(), 1);
        assert_eq!(adm.decide(v4(1), true).0, Decision::Accept);
        drop(t2);
    }

    #[test]
    fn unvalidated_sources_retry_under_load_or_at_their_cap() {
        let adm = Admission::new(P);
        let (d, _a) = adm.decide(v4(1), false);
        assert_eq!(d, Decision::Accept);
        let (_, _b) = adm.decide(v4(1), false);
        // At its cap an unvalidated source retries instead of being refused,
        // so a spoofer cannot use up someone else's share.
        assert_eq!(adm.decide(v4(1), false).0, Decision::Retry);
        let (_, _c) = adm.decide(v4(2), true);
        // Three in progress: unvalidated attempts must retry; validated ones
        // still get in.
        assert_eq!(adm.decide(v4(3), false).0, Decision::Retry);
        assert_eq!(adm.decide(v4(3), true).0, Decision::Accept);
    }

    #[test]
    fn relay_carried_attempts_count_as_validated() {
        let adm = Admission::new(P);
        let peer = iroh::SecretKey::from_bytes(&[3; 32]).public();
        let _held: Vec<_> = (0..3).map(|i| adm.decide(v4(i), true)).collect();
        assert_eq!(adm.decide(Source::Relay(peer), false).0, Decision::Accept);
    }
}
