//! The gate in iroh's handshake hooks: nobody gets past the TLS handshake
//! unless the engine expects them (DIRECT.md §1.3, §4.2, §5.4).
//!
//! - **Host, `cavcode/path/1`**: only endpoint ids in the allowlist.
//! - **Host, `cavcode/local/1`**: only while local sessions are configured,
//!   never a throttled endpoint, at most [`LOCAL_PENDING`] waiting for their
//!   certificate exchange (the exchange itself runs after the handshake, in
//!   `local.rs`).
//! - **Client**: accepts nothing; dials only the endpoint a command is
//!   dialing right now.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use iroh::endpoint::{AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, Side, VarInt};
use iroh::{EndpointAddr, EndpointId};
use serde_json::json;

use crate::allowlist::Allowlist;
use crate::cert::Role;
use crate::clock::Clock;
use crate::events::EventSink;
use crate::lock;
use crate::throttle::{FailureThrottle, ThrottlePolicy};
use crate::util::short;

pub const ALPN_PATH: &[u8] = b"cavcode/path/1";
pub const ALPN_LOCAL: &[u8] = b"cavcode/local/1";

/// Local connections waiting for their certificate exchange at most.
pub const LOCAL_PENDING: usize = 16;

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

/// What the gate decides with, shared with the node.
#[derive(Debug)]
pub struct GateState {
    pub role: Role,
    pub allowlist: Mutex<Allowlist>,
    pub local_enabled: AtomicBool,
    pub throttle: Mutex<FailureThrottle<EndpointId>>,
    /// Local connections between handshake and the end of the certificate exchange.
    pub local_pending: AtomicUsize,
    /// Client: endpoints being dialed now, with how many dials each.
    dialing: Mutex<HashMap<EndpointId, usize>>,
    pub clock: Arc<dyn Clock>,
    events: EventSink,
}

impl GateState {
    pub fn new(role: Role, clock: Arc<dyn Clock>, events: EventSink) -> Self {
        Self {
            role,
            allowlist: Mutex::new(Allowlist::new()),
            local_enabled: AtomicBool::new(false),
            throttle: Mutex::new(FailureThrottle::new(ThrottlePolicy::default())),
            local_pending: AtomicUsize::new(0),
            dialing: Mutex::new(HashMap::new()),
            clock,
            events,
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
    pub fn refuse_incoming(&self, remote: &EndpointId, alpn: &[u8]) -> Option<&'static str> {
        if self.role == Role::Client {
            return Some("not_allowed");
        }
        let now = self.clock.now();
        match Alpn::from_bytes(alpn) {
            Some(Alpn::Path) => (!lock(&self.allowlist).admits(remote, now)).then_some("not_allowed"),
            Some(Alpn::Local) => {
                if !self.local_enabled.load(Ordering::Acquire) {
                    Some("local_disabled")
                } else if lock(&self.throttle).is_refused(remote, now) {
                    Some("throttled")
                } else if self.local_pending.load(Ordering::Acquire) >= LOCAL_PENDING {
                    Some("busy")
                } else {
                    None
                }
            }
            None => Some("not_allowed"),
        }
    }

    /// Takes a slot for a local certificate exchange, if one is free.
    pub fn local_slot(self: &Arc<Self>) -> Option<LocalSlot> {
        let mut cur = self.local_pending.load(Ordering::Acquire);
        loop {
            if cur >= LOCAL_PENDING {
                return None;
            }
            match self.local_pending.compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(LocalSlot { gate: self.clone() }),
                Err(actual) => cur = actual,
            }
        }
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

/// A slot of [`LOCAL_PENDING`], released on drop.
pub struct LocalSlot {
    gate: Arc<GateState>,
}

impl Drop for LocalSlot {
    fn drop(&mut self) {
        self.gate.local_pending.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The hooks iroh calls.
#[derive(Debug, Clone)]
pub struct Gate(pub Arc<GateState>);

impl EndpointHooks for Gate {
    fn before_connect<'a>(
        &'a self,
        remote_addr: &'a EndpointAddr,
        alpn: &'a [u8],
    ) -> impl Future<Output = BeforeConnectOutcome> + Send + 'a {
        let ok = self.0.role == Role::Client && Alpn::from_bytes(alpn).is_some() && self.0.is_dialing(&remote_addr.id);
        async move { if ok { BeforeConnectOutcome::Accept } else { BeforeConnectOutcome::Reject } }
    }

    fn after_handshake<'a>(&'a self, conn: &'a Connection) -> impl Future<Output = AfterHandshakeOutcome> + Send + 'a {
        let remote = conn.remote_id();
        let refused = match conn.side() {
            // Ours: before_connect already checked it; check the identity iroh proved.
            Side::Client => (!self.0.is_dialing(&remote)).then_some("not_allowed"),
            Side::Server => self.0.refuse_incoming(&remote, conn.alpn()),
        };
        if let Some(reason) = refused {
            tracing::debug!(peer = %short(&remote), reason, "handshake refused");
            // A throttled endpoint gets no event: it would only make noise.
            if reason != "throttled" && conn.side() == Side::Server {
                let alpn = Alpn::from_bytes(conn.alpn()).map(Alpn::as_str);
                self.0.events.control(json!({
                    "type": "rejected", "endpoint_id": remote.to_string(), "alpn": alpn, "reason": reason,
                }));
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
    use std::time::Duration;

    use super::*;
    use crate::clock::ManualClock;

    fn id(n: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[n; 32]).public()
    }

    fn gate(role: Role) -> (Arc<GateState>, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(1_766_100_000));
        let (events, _q) = crate::events::channel();
        (Arc::new(GateState::new(role, clock.clone(), events)), clock)
    }

    #[test]
    fn host_path_needs_an_unexpired_allowlist_entry() {
        let (g, clock) = gate(Role::Host);
        assert_eq!(g.refuse_incoming(&id(1), ALPN_PATH), Some("not_allowed"));
        let now = clock.now();
        lock(&g.allowlist).add(id(1), "o", None, now + Duration::from_secs(60), now).unwrap();
        assert_eq!(g.refuse_incoming(&id(1), ALPN_PATH), None);
        assert_eq!(g.refuse_incoming(&id(2), ALPN_PATH), Some("not_allowed"));
        clock.advance(Duration::from_secs(60));
        assert_eq!(g.refuse_incoming(&id(1), ALPN_PATH), Some("not_allowed"));
        assert_eq!(g.refuse_incoming(&id(1), b"other/1"), Some("not_allowed"));
    }

    #[test]
    fn host_local_needs_config_free_slots_and_no_throttle() {
        let (g, clock) = gate(Role::Host);
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL), Some("local_disabled"));
        g.local_enabled.store(true, Ordering::Release);
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL), None);
        let slots: Vec<_> = (0..LOCAL_PENDING).map(|_| g.local_slot().unwrap()).collect();
        assert!(g.local_slot().is_none());
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL), Some("busy"));
        drop(slots);
        assert_eq!(g.local_pending.load(Ordering::Acquire), 0);
        for _ in 0..10 {
            lock(&g.throttle).record_failure(id(1), clock.now());
        }
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL), Some("throttled"));
        assert_eq!(g.refuse_incoming(&id(2), ALPN_LOCAL), None);
    }

    #[test]
    fn client_accepts_nothing() {
        let (g, _) = gate(Role::Client);
        assert_eq!(g.refuse_incoming(&id(1), ALPN_PATH), Some("not_allowed"));
        assert_eq!(g.refuse_incoming(&id(1), ALPN_LOCAL), Some("not_allowed"));
        let guard = g.dialing(id(1));
        let guard2 = g.dialing(id(1));
        assert!(g.is_dialing(&id(1)));
        drop(guard);
        assert!(g.is_dialing(&id(1)));
        drop(guard2);
        assert!(!g.is_dialing(&id(1)));
    }
}
