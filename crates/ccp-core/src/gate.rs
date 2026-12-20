//! The gate in iroh's handshake hooks: nobody gets past the TLS handshake
//! unless the engine expects them (DIRECT.md §1.3, §4.2, §5.4).
//!
//! The engine runs two kinds of endpoint, each with its own gate scope:
//!
//! - **Path endpoint** (the device key, relays): `cavcode/path/1` only. A host
//!   admits only endpoint ids in the allowlist.
//! - **Local endpoints** (an ephemeral key per epoch, no relays):
//!   `cavcode/local/1` only. A host admits them only while local sessions are
//!   configured and that endpoint still accepts. Sources (not endpoint keys,
//!   which are ephemeral) that fail the certificate exchange are throttled
//!   before the handshake. The exchange itself runs after it, in `local.rs`.
//! - **Clients** accept nothing and dial only the endpoint a command is
//!   dialing right now.
//!
//! Attempts are screened before the handshake as well (`admission.rs`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::endpoint::{AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, Side, VarInt};
use iroh::{EndpointAddr, EndpointId};
use serde_json::json;

use crate::admission::Source;
use crate::allowlist::Allowlist;
use crate::cert::Role;
use crate::clock::Clock;
use crate::events::EventSink;
use crate::lock;
use crate::throttle::{FailureThrottle, ThrottlePolicy};
use crate::util::short;

pub const ALPN_PATH: &[u8] = b"cavcode/path/1";
pub const ALPN_LOCAL: &[u8] = b"cavcode/local/1";

/// Local connections waiting for their certificate exchange at most, per
/// local endpoint (DIRECT.md §5.4; enforced by `admission::LOCAL`).
pub const LOCAL_PENDING: usize = crate::admission::LOCAL.budget;

/// `rejected` events per second at most; the rest are counted and reported
/// as `rejected_suppressed`.
pub const REJECTED_PER_SEC: u32 = 20;

/// QUIC application close codes the engine uses (0 is a caller's normal close).
pub mod close {
    pub const NORMAL: u32 = 0;
    pub const NOT_ALLOWED: u32 = 1;
    pub const CERTIFICATE: u32 = 2;
    pub const REVOKED: u32 = 3;
    pub const EXPIRED: u32 = 4;
    pub const SHUTDOWN: u32 = 5;
    pub const LIMIT: u32 = 6;
    pub const TIMEOUT: u32 = 7;
}

/// Which protocol a connection speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alpn {
    Path,
    Local,
}

impl Alpn {
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        match b {
            ALPN_PATH => Some(Alpn::Path),
            ALPN_LOCAL => Some(Alpn::Local),
            _ => None,
        }
    }

    pub fn bytes(self) -> &'static [u8] {
        match self {
            Alpn::Path => ALPN_PATH,
            Alpn::Local => ALPN_LOCAL,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Alpn::Path => "path",
            Alpn::Local => "local",
        }
    }
}

/// Counts events in one-second windows.
#[derive(Debug)]
struct RateLimit {
    window: Instant,
    count: u32,
    suppressed: u64,
}

impl RateLimit {
    fn allow(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.count = 0;
        }
        if self.count < REJECTED_PER_SEC {
            self.count += 1;
            true
        } else {
            self.suppressed += 1;
            false
        }
    }
}

/// What the gates decide with, shared by every endpoint of the engine.
#[derive(Debug)]
pub struct GateState {
    pub role: Role,
    pub allowlist: Mutex<Allowlist>,
    /// Local sessions configured (host).
    pub local_enabled: AtomicBool,
    /// Failed local sessions by source network (DIRECT.md §5.4 step 2).
    pub throttle: Mutex<FailureThrottle<Source>>,
    /// Client: endpoints being dialed now, with how many dials each.
    dialing: Mutex<HashMap<EndpointId, usize>>,
    pub clock: Arc<dyn Clock>,
    events: EventSink,
    rejected: Mutex<RateLimit>,
}

impl GateState {
    pub fn new(role: Role, clock: Arc<dyn Clock>, events: EventSink) -> Self {
        let now = clock.now();
        Self {
            role,
            allowlist: Mutex::new(Allowlist::new()),
            local_enabled: AtomicBool::new(false),
            throttle: Mutex::new(FailureThrottle::new(ThrottlePolicy::default())),
            dialing: Mutex::new(HashMap::new()),
            clock,
            events,
            rejected: Mutex::new(RateLimit { window: now, count: 0, suppressed: 0 }),
        }
    }

    /// Marks `id` as being dialed until the guard is dropped.
    pub fn dialing(self: &Arc<Self>, id: EndpointId) -> DialGuard {
        *lock(&self.dialing).entry(id).or_insert(0) += 1;
        DialGuard { gate: self.clone(), id }
    }

    fn is_dialing(&self, id: &EndpointId) -> bool {
        lock(&self.dialing).contains_key(id)
    }

    /// The decision for an incoming connection, as a reason to refuse.
    pub fn refuse_incoming(&self, remote: &EndpointId, alpn: &[u8], scope: &Scope) -> Option<&'static str> {
        if self.role == Role::Client {
            return Some("not_allowed");
        }
        let now = self.clock.now();
        match (scope, Alpn::from_bytes(alpn)) {
            (Scope::Path, Some(Alpn::Path)) => (!lock(&self.allowlist).admits(remote, now)).then_some("not_allowed"),
            (Scope::Local(accepting), Some(Alpn::Local)) => (!self.local_enabled.load(Ordering::Acquire)
                || !accepting.load(Ordering::Acquire))
            .then_some("local_disabled"),
            _ => Some("not_allowed"),
        }
    }

    /// Records a failed local session from `source`.
    pub fn record_local_failure(&self, source: Source) {
        lock(&self.throttle).record_failure(source, self.clock.now());
    }

    pub fn source_refused(&self, src: &Source) -> bool {
        lock(&self.throttle).is_refused(src, self.clock.now())
    }

    pub fn prune(&self) {
        let now = self.clock.now();
        lock(&self.allowlist).prune(now);
        lock(&self.throttle).prune(now);
    }

    /// A `rejected` event, at most [`REJECTED_PER_SEC`] a second.
    pub fn rejected(&self, endpoint: Option<&EndpointId>, alpn: Option<Alpn>, reason: &str) {
        if lock(&self.rejected).allow(self.clock.now()) {
            self.events.control(json!({
                "type": "rejected",
                "endpoint_id": endpoint.map(|e| e.to_string()),
                "alpn": alpn.map(Alpn::as_str),
                "reason": reason,
            }));
        }
    }

    /// How many `rejected` events were held back since the last call.
    pub fn take_suppressed(&self) -> u64 {
        std::mem::take(&mut lock(&self.rejected).suppressed)
    }
}

pub struct DialGuard {
    gate: Arc<GateState>,
    id: EndpointId,
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        let mut d = lock(&self.gate.dialing);
        if let Some(n) = d.get_mut(&self.id) {
            *n -= 1;
            if *n == 0 {
                d.remove(&self.id);
            }
        }
    }
}

/// Which endpoint a gate guards.
#[derive(Debug, Clone)]
pub enum Scope {
    Path,
    /// A local endpoint and whether it still accepts new connections.
    Local(Arc<AtomicBool>),
}

impl Scope {
    fn alpn(&self) -> Alpn {
        match self {
            Scope::Path => Alpn::Path,
            Scope::Local(_) => Alpn::Local,
        }
    }
}

/// The hooks iroh calls.
#[derive(Debug, Clone)]
pub struct Gate {
    pub state: Arc<GateState>,
    pub scope: Scope,
}

impl EndpointHooks for Gate {
    fn before_connect<'a>(
        &'a self,
        remote_addr: &'a EndpointAddr,
        alpn: &'a [u8],
    ) -> impl Future<Output = BeforeConnectOutcome> + Send + 'a {
        let ok = self.state.role == Role::Client
            && Alpn::from_bytes(alpn) == Some(self.scope.alpn())
            && self.state.is_dialing(&remote_addr.id);
        async move { if ok { BeforeConnectOutcome::Accept } else { BeforeConnectOutcome::Reject } }
    }

    fn after_handshake<'a>(&'a self, conn: &'a Connection) -> impl Future<Output = AfterHandshakeOutcome> + Send + 'a {
        let remote = conn.remote_id();
        let refused = match conn.side() {
            // Ours: before_connect already checked it; check the identity iroh proved.
            Side::Client => (!self.state.is_dialing(&remote)).then_some("not_allowed"),
            Side::Server => self.state.refuse_incoming(&remote, conn.alpn(), &self.scope),
        };
        if let Some(reason) = refused {
            tracing::debug!(peer = %short(&remote), reason, "handshake refused");
            if conn.side() == Side::Server {
                self.state.rejected(Some(&remote), Alpn::from_bytes(conn.alpn()), reason);
            }
        }
        async move {
            match refused {
                None => AfterHandshakeOutcome::Accept,
                Some(_) => AfterHandshakeOutcome::Reject {
                    error_code: VarInt::from_u32(close::NOT_ALLOWED),
                    reason: b"not allowed".to_vec(),
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::clock::ManualClock;

    fn id(n: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[n; 32]).public()
    }

    fn gate(role: Role) -> (Arc<GateState>, Arc<ManualClock>, crate::events::EventQueue) {
        let clock = Arc::new(ManualClock::new(1_766_100_000));
        let (events, q) = crate::events::channel();
        (Arc::new(GateState::new(role, clock.clone(), events)), clock, q)
    }

    fn local(accepting: bool) -> Scope {
        Scope::Local(Arc::new(AtomicBool::new(accepting)))
    }

    #[test]
    fn host_path_needs_an_unexpired_allowlist_entry() {
        let (g, clock, _q) = gate(Role::Host);
        assert_eq!(g.refuse_incoming(&id(1), ALPN_PATH, &Scope::Path), Some("not_allowed"));
        let now = clock.now();
        lock(&g.allowlist).add(id(1), "o", None, now + Duration::from_secs(60), now).unwrap();
        assert_eq!(g.refuse_incoming(&id(1), ALPN_PATH, &Scope::Path), None);
        assert_eq!(g.refuse_incoming(&id(2), ALPN_PATH, &Scope::Path), Some("not_allowed"));
        // The path endpoint never speaks the local protocol, and the reverse.
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL, &Scope::Path), Some("not_allowed"));
        assert_eq!(g.refuse_incoming(&id(1), ALPN_PATH, &local(true)), Some("not_allowed"));
        clock.advance(Duration::from_secs(60));
        assert_eq!(g.refuse_incoming(&id(1), ALPN_PATH, &Scope::Path), Some("not_allowed"));
        assert_eq!(g.refuse_incoming(&id(1), b"other/1", &Scope::Path), Some("not_allowed"));
    }

    #[test]
    fn host_local_needs_config_and_an_accepting_endpoint() {
        let (g, _clock, _q) = gate(Role::Host);
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL, &local(true)), Some("local_disabled"));
        g.local_enabled.store(true, Ordering::Release);
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL, &local(true)), None);
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL, &local(false)), Some("local_disabled"));
    }

    #[test]
    fn local_failures_throttle_the_source_whatever_its_key() {
        let (g, clock, _q) = gate(Role::Host);
        let src = Source::from_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 9)));
        let other = Source::from_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)));
        for _ in 0..9 {
            g.record_local_failure(src);
        }
        assert!(!g.source_refused(&src));
        g.record_local_failure(src);
        assert!(g.source_refused(&src));
        assert!(!g.source_refused(&other));
        clock.advance(Duration::from_secs(61));
        g.prune();
        assert!(!g.source_refused(&src));
    }

    #[test]
    fn client_accepts_nothing() {
        let (g, _, _q) = gate(Role::Client);
        assert_eq!(g.refuse_incoming(&id(1), ALPN_PATH, &Scope::Path), Some("not_allowed"));
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL, &local(true)), Some("not_allowed"));
        let guard = g.dialing(id(1));
        let guard2 = g.dialing(id(1));
        assert!(g.is_dialing(&id(1)));
        drop(guard);
        assert!(g.is_dialing(&id(1)));
        drop(guard2);
        assert!(!g.is_dialing(&id(1)));
    }

    #[tokio::test]
    async fn rejected_events_are_rate_limited_and_counted() {
        let (g, clock, mut q) = gate(Role::Host);
        for _ in 0..(REJECTED_PER_SEC + 30) {
            g.rejected(Some(&id(1)), Some(Alpn::Path), "not_allowed");
        }
        assert_eq!(g.take_suppressed(), 30);
        assert_eq!(g.take_suppressed(), 0);
        let mut n = 0;
        while q.next(Duration::from_millis(10)).await.is_some() {
            n += 1;
        }
        assert_eq!(n, REJECTED_PER_SEC);
        clock.advance(Duration::from_secs(1));
        g.rejected(None, Some(Alpn::Local), "busy");
        let e = q.next(Duration::from_millis(10)).await.unwrap();
        assert_eq!(e.json["endpoint_id"], serde_json::Value::Null);
        assert_eq!(e.json["reason"], "busy");
    }
}
