//! Local endpoints (DIRECT.md §5.1): local sessions never use the device key
//! on the network. Each runs on an iroh endpoint of its own, with an Ed25519
//! key made for one epoch (an hour) and kept only in memory, no relays and
//! ALPN `cavcode/local/1` only.
//!
//! - **Host**: a new endpoint each epoch, advertised by discovery; the one it
//!   replaces keeps accepting for [`GRACE_SECS`], then accepts nothing new
//!   and closes once its last session ends.
//! - **Client**: dials from an endpoint of its own, a new one each epoch; it
//!   accepts nothing.
//!
//! [`LocalSet`] holds the current endpoint and those draining; the decisions
//! are pure (the caller binds and closes).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use iroh::endpoint::{BindOpts, presets};
use iroh::{Endpoint, EndpointId, RelayMode, SecretKey};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::admission::{self, Admission};
use crate::cert::Role;
use crate::error::{EngineError, Result, code};
use crate::gate::{ALPN_LOCAL, Gate, GateState, Scope};

/// How long a replaced host endpoint keeps accepting new connections.
pub const GRACE_SECS: i64 = 300;

/// One local endpoint.
#[derive(Debug)]
pub struct LocalEndpoint {
    pub endpoint: Endpoint,
    /// The epoch it was made for.
    pub epoch: i64,
    /// Host: whether it still takes new connections.
    accepting: Arc<AtomicBool>,
    /// Handshakes and certificate exchanges in progress (host).
    pub admission: Arc<Admission>,
    /// Dials in progress from it (client).
    dials: AtomicUsize,
    /// Stops its accept loop.
    pub stop: CancellationToken,
}

impl LocalEndpoint {
    /// Binds a new endpoint with a fresh key. A host's takes
    /// `cavcode/local/1` on one port for IPv4 and IPv6 (the port DNS-SD
    /// advertises); a client's takes nothing.
    pub async fn bind(role: Role, gate: Arc<GateState>, epoch: i64) -> Result<Arc<Self>> {
        let accepting = Arc::new(AtomicBool::new(role == Role::Host));
        let alpns = if role == Role::Host { vec![ALPN_LOCAL.to_vec()] } else { Vec::new() };
        let builder = |port: Option<u16>| -> Result<iroh::endpoint::Builder> {
            let mut b = Endpoint::builder(presets::Minimal)
                .secret_key(SecretKey::generate())
                .alpns(alpns.clone())
                .relay_mode(RelayMode::Disabled)
                .transport_config(crate::node::transport())
                .hooks(Gate { state: gate.clone(), scope: Scope::Local(accepting.clone()) });
            if let Some(p) = port {
                let bad = |_| EngineError::new(code::BIND_FAILED, "invalid bind address");
                b = b
                    .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, p)))
                    .map_err(bad)?
                    .bind_addr_with_opts(
                        SocketAddr::from((Ipv6Addr::UNSPECIFIED, p)),
                        BindOpts::default().set_is_required(false),
                    )
                    .map_err(bad)?;
            }
            Ok(b)
        };
        let failed = |_| EngineError::new(code::BIND_FAILED, "could not open the local endpoint");
        let endpoint = match role {
            Role::Host => match builder(free_port())?.bind().await {
                Ok(e) => e,
                // The picked port was taken meanwhile: let the system choose.
                Err(_) => builder(None)?.bind().await.map_err(failed)?,
            },
            Role::Client => builder(None)?.bind().await.map_err(failed)?,
        };
        Ok(Arc::new(Self {
            endpoint,
            epoch,
            accepting,
            admission: Admission::new(admission::LOCAL),
            dials: AtomicUsize::new(0),
            stop: CancellationToken::new(),
        }))
    }

    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// The UDP port (IPv4 first).
    pub fn port(&self) -> u16 {
        let socks = self.endpoint.bound_sockets();
        socks.iter().find(|s| s.is_ipv4()).or(socks.first()).map_or(0, |s| s.port())
    }

    /// Marks a dial from this endpoint until the guard is dropped.
    pub fn dialing(self: &Arc<Self>) -> Dialing {
        self.dials.fetch_add(1, Ordering::AcqRel);
        Dialing(self.clone())
    }

    /// Handshakes, exchanges or dials in progress.
    pub fn in_progress(&self) -> bool {
        self.admission.in_progress() > 0 || self.dials.load(Ordering::Acquire) > 0
    }

    pub fn accepting(&self) -> bool {
        self.accepting.load(Ordering::Acquire)
    }

    /// No new connections from now on: the ALPN goes (a handshake fails at
    /// negotiation) and the gate refuses.
    pub fn stop_accepting(&self) {
        if self.accepting.swap(false, Ordering::AcqRel) {
            self.endpoint.set_alpns(Vec::new());
        }
    }

    /// Stops the accept loop and closes the endpoint.
    pub async fn close(&self) {
        self.stop_accepting();
        self.stop.cancel();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), self.endpoint.close()).await;
    }

    pub fn to_json(&self) -> Value {
        json!({ "endpoint_id": self.id().to_string(), "port": self.port(), "epoch": self.epoch, "accepting": self.accepting() })
    }
}

pub struct Dialing(Arc<LocalEndpoint>);

impl Drop for Dialing {
    fn drop(&mut self) {
        self.0.dials.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A UDP port free on IPv4 now (the host binds IPv4 and IPv6 on it, so the
/// one port DNS-SD advertises fits both).
pub(crate) fn free_port() -> Option<u16> {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?.local_addr().ok().map(|a| a.port())
}

#[derive(Debug)]
struct Draining {
    endpoint: Arc<LocalEndpoint>,
    /// Unix seconds when it stops taking new connections.
    retire_at: i64,
}

/// The current local endpoint and the replaced ones still draining.
#[derive(Debug, Default)]
pub struct LocalSet {
    current: Option<Arc<LocalEndpoint>>,
    draining: Vec<Draining>,
}

impl LocalSet {
    pub fn current(&self) -> Option<Arc<LocalEndpoint>> {
        self.current.clone()
    }

    /// Makes `next` current; the one it replaces keeps accepting until
    /// `now + GRACE_SECS`.
    pub fn install(&mut self, next: Arc<LocalEndpoint>, now: i64) {
        if let Some(old) = self.current.replace(next) {
            self.draining.push(Draining { endpoint: old, retire_at: now + GRACE_SECS });
        }
    }

    /// Stops draining endpoints past their grace from accepting, and takes
    /// out those that no longer accept and are idle (`busy` false): the
    /// caller closes them.
    pub fn sweep(&mut self, now: i64, busy: impl Fn(&LocalEndpoint) -> bool) -> Vec<Arc<LocalEndpoint>> {
        let mut out = Vec::new();
        self.draining.retain(|d| {
            if now >= d.retire_at {
                d.endpoint.stop_accepting();
            }
            let done = !d.endpoint.accepting() && !busy(&d.endpoint);
            if done {
                out.push(d.endpoint.clone());
            }
            !done
        });
        out
    }

    /// Everything, for closing (sign-out, shutdown).
    pub fn take_all(&mut self) -> Vec<Arc<LocalEndpoint>> {
        self.current.take().into_iter().chain(self.draining.drain(..).map(|d| d.endpoint)).collect()
    }

    pub fn all(&self) -> impl Iterator<Item = &Arc<LocalEndpoint>> {
        self.current.iter().chain(self.draining.iter().map(|d| &d.endpoint))
    }

    pub fn to_json(&self) -> Value {
        Value::Array(self.all().map(|e| e.to_json()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    async fn ep(role: Role, epoch: i64) -> Arc<LocalEndpoint> {
        let (events, _q) = crate::events::channel();
        let gate = Arc::new(GateState::new(role, Arc::new(ManualClock::new(0)), events));
        LocalEndpoint::bind(role, gate, epoch).await.unwrap()
    }

    #[tokio::test]
    async fn replaced_endpoints_accept_for_the_grace_then_close_when_idle() {
        let mut set = LocalSet::default();
        assert!(set.current().is_none());
        let a = ep(Role::Host, 10).await;
        let a_id = a.id();
        set.install(a, 36_000);
        assert_eq!(set.current().map(|c| c.epoch), Some(10));
        let b = ep(Role::Host, 11).await;
        assert_ne!(b.id(), a_id, "a new key every epoch");
        set.install(b, 39_600);
        assert_eq!(set.all().count(), 2);
        // Within the grace the old one still accepts.
        assert!(set.sweep(39_600 + GRACE_SECS - 1, |_| false).is_empty());
        assert!(set.all().all(|e| e.accepting()));
        // Past it, it stops; busy, it stays open.
        assert!(set.sweep(39_600 + GRACE_SECS, |_| true).is_empty());
        let old = set.all().find(|e| e.id() == a_id).unwrap().clone();
        assert!(!old.accepting());
        // Idle: taken out for closing.
        let closed = set.sweep(39_600 + GRACE_SECS + 1, |_| false);
        assert_eq!(closed.iter().map(|e| e.id()).collect::<Vec<_>>(), vec![a_id]);
        assert_eq!(set.all().count(), 1);
        for e in set.take_all().into_iter().chain(closed) {
            e.close().await;
        }
        assert!(set.current().is_none());
    }

    #[tokio::test]
    async fn host_endpoints_bind_one_port_and_client_ones_take_no_alpn() {
        let h = ep(Role::Host, 1).await;
        assert!(h.accepting());
        assert_ne!(h.port(), 0);
        let c = ep(Role::Client, 1).await;
        assert!(!c.accepting());
        h.close().await;
        c.close().await;
    }
}
