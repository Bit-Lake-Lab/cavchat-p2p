//! The running engine: the path endpoint (the device key) and the local
//! endpoints (ephemeral keys), each with its gate and accept loop; dials, the
//! local identity, discovery and the periodic sweep.
//!
//! Every endpoint drains its incoming attempts: one that serves nothing (all
//! of a client's) drops each attempt unanswered, so nothing queues in iroh.
//! Serving endpoints screen each attempt before the handshake
//! (`admission.rs`).

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use iroh::endpoint::{BindOpts, Builder, Connection, Incoming, QuicTransportConfig, VarInt, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr, Watcher};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::admission::{self, Admission, Counters, Decision, Outcome, Source, Ticket};
use crate::allowlist::Allowlist;
use crate::cert::{Authorities, Role, key_b64, proof_input};
use crate::clock::Clock;
use crate::config::StartConfig;
use crate::discovery::{Discovery, RawRecord, crypto};
use crate::error::{EngineError, Result, code};
use crate::events::EventSink;
use crate::gate::{ALPN_PATH, Alpn, Gate, GateState, Scope, close};
use crate::local::{self, EXCHANGE_TIMEOUT, ExchangeError, LocalIdentity};
use crate::local_endpoint::{LocalEndpoint, LocalSet, free_port};
use crate::path::{Network, PathState, classify};
use crate::stream::{self, Refusal, StreamMeta, StreamTable};
use crate::util::{b64url, short};
use crate::{lock, read, write};

/// An incoming handshake from an IP address must finish within this.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// One carried by a relay (the relay authenticated the peer; the path is
/// longer).
const HANDSHAKE_TIMEOUT_RELAY: Duration = Duration::from_secs(6);
/// A path client must open its stream within this after the handshake.
const ACCEPT_STREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Sweep of expiries, throttles, local endpoints and discovery epochs.
const TICK: Duration = Duration::from_secs(1);
/// Per-stream receive window (two frames of 1 MiB in flight).
const STREAM_WINDOW: u32 = 2 * 1024 * 1024;

/// Options that do not come through JSON (tests).
pub(crate) struct StartOptions {
    pub customize: Box<dyn Fn(Builder) -> Builder + Send + Sync>,
}

impl Default for StartOptions {
    fn default() -> Self {
        Self { customize: Box::new(|b| b) }
    }
}

#[cfg(not(target_os = "ios"))]
#[derive(Debug, Default)]
struct MdnsState {
    daemon: crate::discovery::mdns::Mdns,
    advertising: Option<CancellationToken>,
    browsing: Option<CancellationToken>,
}

/// What an endpoint's accept loop does with an attempt.
#[derive(Clone)]
enum Serve {
    /// Drop it unanswered (clients).
    Nothing,
    /// The host's path endpoint.
    Path,
    /// A host's local endpoint.
    Local(Arc<LocalEndpoint>),
}

/// A record the host advertises now.
#[cfg(not(target_os = "ios"))]
#[derive(Debug, Clone)]
struct Advert {
    instance: String,
    host: String,
    fullname: String,
    endpoint: EndpointId,
}

pub(crate) struct Node {
    /// The path endpoint, with the device key.
    pub endpoint: Endpoint,
    pub role: Role,
    pub gate: Arc<GateState>,
    pub streams: Arc<StreamTable>,
    identity: RwLock<Option<Arc<LocalIdentity>>>,
    /// The local endpoints: the current one and those draining.
    locals: Mutex<LocalSet>,
    /// One local endpoint is made at a time.
    rotating: tokio::sync::Mutex<()>,
    /// Handshakes in progress on the path endpoint.
    path_admission: Arc<Admission>,
    counters: Counters,
    /// Host: whether the path endpoint offers its ALPN (an offer is open).
    path_open: AtomicBool,
    discovery: Discovery,
    /// The instance name advertised now, if any.
    advertised: Mutex<Option<String>>,
    #[cfg(not(target_os = "ios"))]
    mdns: Mutex<MdnsState>,
    events: EventSink,
    clock: Arc<dyn Clock>,
    cancel: CancellationToken,
}

pub(crate) fn transport() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(2 * STREAM_WINDOW))
        .send_window(2 * STREAM_WINDOW as u64)
        // One stream per connection, opened by the dialing side.
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .build()
}

fn close_conn(conn: &Connection, code: u32, reason: &str) {
    conn.close(VarInt::from_u32(code), reason.as_bytes());
}

impl Node {
    /// Binds the path endpoint. Returns the node and the secret key when it
    /// was generated here.
    pub async fn start(
        cfg: StartConfig,
        events: EventSink,
        clock: Arc<dyn Clock>,
        opts: StartOptions,
    ) -> Result<(Arc<Self>, Option<SecretKey>)> {
        let generated = cfg.secret_key.is_none();
        let secret = cfg.secret_key.clone().unwrap_or_else(SecretKey::generate);
        let gate = Arc::new(GateState::new(cfg.role, clock.clone(), events.clone()));
        let relay_mode = if cfg.no_relays {
            RelayMode::Disabled
        } else if cfg.relays.is_empty() {
            RelayMode::Default
        } else {
            RelayMode::custom(cfg.relays.clone())
        };
        let build = |port: Option<u16>| -> Result<Builder> {
            // No ALPN until an offer is open (host) or ever (client): a
            // handshake fails at ALPN negotiation, before the server shows
            // its key (DIRECT.md §5.1).
            let mut b = Endpoint::builder(presets::Minimal)
                .secret_key(secret.clone())
                .alpns(Vec::new())
                .relay_mode(relay_mode.clone())
                .transport_config(transport())
                .hooks(Gate { state: gate.clone(), scope: Scope::Path });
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
            Ok((opts.customize)(b))
        };
        let port = match cfg.role {
            Role::Host if cfg.port != 0 => Some(cfg.port),
            Role::Host => free_port(),
            Role::Client => None,
        };
        let endpoint = match build(port)?.bind().await {
            Ok(e) => e,
            // The picked port was taken meanwhile: let the system choose.
            Err(_) if cfg.port == 0 && port.is_some() => build(None)?
                .bind()
                .await
                .map_err(|_| EngineError::new(code::BIND_FAILED, "iroh could not open the endpoint"))?,
            Err(_) => return Err(EngineError::new(code::BIND_FAILED, "iroh could not open the endpoint")),
        };
        let node = Arc::new(Self {
            endpoint,
            role: cfg.role,
            gate,
            streams: Arc::new(StreamTable::default()),
            identity: RwLock::new(None),
            locals: Mutex::new(LocalSet::default()),
            rotating: tokio::sync::Mutex::new(()),
            path_admission: Admission::new(admission::PATH),
            counters: Counters::default(),
            path_open: AtomicBool::new(false),
            discovery: Discovery::default(),
            advertised: Mutex::new(None),
            #[cfg(not(target_os = "ios"))]
            mdns: Mutex::new(MdnsState::default()),
            events,
            clock,
            cancel: CancellationToken::new(),
        });
        let serve = if node.role == Role::Host { Serve::Path } else { Serve::Nothing };
        tokio::spawn(node.clone().accept_loop(node.endpoint.clone(), serve, node.cancel.child_token()));
        tokio::spawn(node.clone().addr_loop());
        tokio::spawn(node.clone().tick_loop());
        tracing::debug!(endpoint = %short(&node.endpoint.id()), role = node.role.as_str(), "engine started");
        Ok((node, generated.then_some(secret)))
    }

    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// The path endpoint's UDP port (IPv4 first).
    pub fn port(&self) -> u16 {
        let socks = self.endpoint.bound_sockets();
        socks.iter().find(|s| s.is_ipv4()).or(socks.first()).map_or(0, |s| s.port())
    }

    pub fn identity(&self) -> Option<Arc<LocalIdentity>> {
        read(&self.identity).clone()
    }

    fn require_role(&self, role: Role) -> Result<()> {
        if self.role == role {
            Ok(())
        } else {
            Err(EngineError::new(code::WRONG_ROLE, format!("this command is for the {} role", role.as_str())))
        }
    }

    pub async fn shutdown(&self) {
        self.cancel.cancel();
        #[cfg(not(target_os = "ios"))]
        {
            let mut m = lock(&self.mdns);
            if let Some(t) = m.advertising.take() {
                t.cancel();
            }
            if let Some(t) = m.browsing.take() {
                t.cancel();
            }
            m.daemon.shutdown();
        }
        for s in self.streams.all() {
            s.close(close::SHUTDOWN, "shutdown");
        }
        let locals = lock(&self.locals).take_all();
        for l in locals {
            l.close().await;
        }
        let _ = timeout(Duration::from_secs(3), self.endpoint.close()).await;
        tracing::debug!("engine stopped");
    }

    // ---- status and addresses ----

    fn addr_json(&self) -> Value {
        let a = self.endpoint.addr();
        let mut direct: Vec<String> = a.ip_addrs().map(|s| s.to_string()).collect();
        direct.sort();
        json!({
            "endpoint_id": self.id().to_string(),
            "relay_url": a.relay_urls().next().map(|u| u.to_string()),
            "direct_addrs": direct,
        })
    }

    pub async fn addr(&self, wait: Duration) -> Value {
        if !wait.is_zero() {
            let _ = timeout(wait, self.endpoint.online()).await;
        }
        self.addr_json()
    }

    pub fn status(&self) -> Value {
        let identity = self.identity();
        let mut v = self.addr_json();
        v["started"] = json!(true);
        v["role"] = json!(self.role.as_str());
        v["port"] = json!(self.port());
        v["streams"] = json!(self.streams.len());
        v["allowlist"] = json!(lock(&self.gate.allowlist).len());
        let endpoints = lock(&self.locals).to_json();
        v["local"] = match &identity {
            Some(i) => json!({
                "configured": true, "acct": i.payload.acct, "dev": i.payload.dev, "sid": i.payload.sid,
                "exp": i.payload.exp, "discovery": i.discovery_key.is_some(), "revoked": i.revoked.len(),
                "endpoints": endpoints,
            }),
            None => json!({ "configured": false, "endpoints": endpoints }),
        };
        let mut incoming = self.counters.to_json();
        let local_handshakes: usize = lock(&self.locals).all().map(|l| l.admission.in_progress()).sum();
        incoming["handshakes"] = json!(self.path_admission.in_progress() + local_handshakes);
        v["incoming"] = incoming;
        v["advertising"] = json!(lock(&self.advertised).clone());
        #[cfg(not(target_os = "ios"))]
        {
            v["browsing"] = json!(lock(&self.mdns).browsing.is_some());
        }
        #[cfg(target_os = "ios")]
        {
            v["browsing"] = json!(false);
        }
        v
    }

    /// Signs the proof of possession of `POST /v1/remote/certificate`.
    pub fn cert_proof(&self, session_id: &str) -> Value {
        let key = key_b64(&self.id());
        let input = proof_input(session_id, self.role, &key);
        let sig = self.endpoint.secret_key().sign(input.as_bytes());
        json!({ "public_key": key, "role": self.role.as_str(), "proof": b64url(&sig.to_bytes()) })
    }

    async fn addr_loop(self: Arc<Self>) {
        let mut watcher = self.endpoint.watch_addr();
        let mut last: Option<Value> = None;
        loop {
            let _ = watcher.get();
            let mut cur = self.addr_json();
            if last.as_ref() != Some(&cur) {
                last = Some(cur.clone());
                cur["type"] = json!("addr_changed");
                self.events.control(cur);
            }
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                r = watcher.updated() => if r.is_err() { break },
            }
        }
    }

    async fn tick_loop(self: Arc<Self>) {
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = sleep(TICK) => {}
            }
            self.sweep();
            self.rotate_local().await;
        }
    }

    /// Expiries: allowlist entries (and with the last one the path ALPN),
    /// throttles, local sessions whose peer no longer passes, discovery
    /// records of old epochs; and the count of `rejected` events held back.
    pub fn sweep(&self) {
        self.gate.prune();
        self.sync_path_alpns(&lock(&self.gate.allowlist));
        self.revalidate_local();
        self.discovery.expire(self.clock.unix(), &self.events);
        let held = self.gate.take_suppressed();
        if held > 0 {
            self.events.control(json!({ "type": "rejected_suppressed", "count": held }));
        }
    }

    // ---- incoming attempts ----

    async fn accept_loop(self: Arc<Self>, endpoint: Endpoint, serve: Serve, stop: CancellationToken) {
        loop {
            let incoming = tokio::select! {
                _ = stop.cancelled() => break,
                _ = self.cancel.cancelled() => break,
                i = endpoint.accept() => i,
            };
            let Some(incoming) = incoming else { break };
            match &serve {
                Serve::Nothing => {
                    incoming.ignore();
                    self.counters.ignored();
                }
                Serve::Path => self.screen_path(incoming),
                Serve::Local(le) => self.screen_local(le, incoming),
            }
        }
    }

    /// Counts an outcome; a refusal becomes a (rate-limited) `rejected`.
    fn screened(&self, outcome: Outcome, alpn: Alpn) -> Option<(Incoming, Ticket)> {
        self.counters.count(&outcome);
        match outcome {
            Outcome::Admitted(i, t) => Some((*i, t)),
            Outcome::Retried => None,
            // A throttled source gets no event: it would only make noise.
            Outcome::Refused("throttled") => None,
            Outcome::Refused(reason) | Outcome::Ignored(reason) => {
                self.gate.rejected(None, Some(alpn), reason);
                None
            }
        }
    }

    fn screen_path(self: &Arc<Self>, incoming: Incoming) {
        let gate = &self.gate;
        let outcome = self.path_admission.screen(incoming, |_, src| match src {
            // A relay tells who it carries: refuse strangers before any work.
            Source::Relay(id) if !lock(&gate.allowlist).admits(&id, gate.clock.now()) => {
                Some(Decision::Refuse("not_allowed"))
            }
            _ => None,
        });
        if let Some((incoming, ticket)) = self.screened(outcome, Alpn::Path) {
            tokio::spawn(self.clone().on_path_incoming(incoming, ticket));
        }
    }

    fn screen_local(self: &Arc<Self>, le: &Arc<LocalEndpoint>, incoming: Incoming) {
        let gate = &self.gate;
        let outcome = le.admission.screen(incoming, |addr, src| {
            if !admission::is_private(addr) {
                // Only this network: nothing goes back to anyone else.
                Some(Decision::Ignore("not_private"))
            } else if gate.source_refused(&src) {
                Some(Decision::Refuse("throttled"))
            } else {
                None
            }
        });
        if let Some((incoming, ticket)) = self.screened(outcome, Alpn::Local) {
            tokio::spawn(self.clone().on_local_incoming(le.clone(), incoming, ticket));
        }
    }

    async fn on_path_incoming(self: Arc<Self>, incoming: Incoming, ticket: Ticket) {
        let wait =
            if matches!(ticket.source(), Source::Relay(_)) { HANDSHAKE_TIMEOUT_RELAY } else { HANDSHAKE_TIMEOUT };
        // The gate runs in the handshake.
        let Ok(Ok(conn)) = timeout(wait, incoming).await else { return };
        drop(ticket);
        if Alpn::from_bytes(conn.alpn()) != Some(Alpn::Path) {
            close_conn(&conn, close::NOT_ALLOWED, "not allowed");
            return;
        }
        self.on_path(conn).await;
    }

    async fn on_path(&self, conn: Connection) {
        let remote = conn.remote_id();
        if !self.streams.has_room(&remote, Alpn::Path) {
            close_conn(&conn, close::LIMIT, "limit");
            return;
        }
        let (send, recv) = match timeout(ACCEPT_STREAM_TIMEOUT, conn.accept_bi()).await {
            Ok(Ok(s)) => s,
            _ => {
                close_conn(&conn, close::TIMEOUT, "timeout");
                return;
            }
        };
        let now = self.clock.now();
        let mut meta = StreamMeta::path(remote, false, None);
        {
            let list = lock(&self.gate.allowlist);
            meta.offers = list.offers_for(&remote, now);
            meta.channels = list.channels_for(&remote, now);
        }
        // The entry may have left (offer used or expired) since the
        // handshake; checked again under the table's lock.
        let gate = &self.gate;
        let admit = || -> std::result::Result<(), Refusal> {
            if lock(&gate.allowlist).admits(&remote, gate.clock.now()) {
                Ok(())
            } else {
                Err((close::NOT_ALLOWED, EngineError::new(code::STREAM_CLOSED, "no longer allowed")))
            }
        };
        let _ = stream::open(&self.streams, &self.events, &self.cancel, conn, send, recv, meta, admit).await;
    }

    async fn on_local_incoming(self: Arc<Self>, le: Arc<LocalEndpoint>, incoming: Incoming, ticket: Ticket) {
        let source = ticket.source();
        let Ok(Ok(conn)) = timeout(HANDSHAKE_TIMEOUT, incoming).await else { return };
        let remote = conn.remote_id();
        if Alpn::from_bytes(conn.alpn()) != Some(Alpn::Local) {
            close_conn(&conn, close::NOT_ALLOWED, "not allowed");
            return;
        }
        if !PathState::all_private(&conn) {
            close_conn(&conn, close::NOT_ALLOWED, "not allowed");
            self.gate.rejected(Some(&remote), Some(Alpn::Local), "not_private");
            return;
        }
        let Some(identity) = self.identity() else {
            close_conn(&conn, close::NOT_ALLOWED, "not allowed");
            return;
        };
        if !self.streams.has_room(&remote, Alpn::Local) {
            close_conn(&conn, close::LIMIT, "limit");
            return;
        }
        let device = self.endpoint.secret_key().clone();
        let clock = self.clock.clone();
        let result = timeout(EXCHANGE_TIMEOUT, local::host_exchange(&conn, &identity, &device, || clock.unix()))
            .await
            .unwrap_or(Err(ExchangeError::Timeout));
        drop(ticket);
        match result {
            Ok((send, recv, peer)) => {
                let cert = peer.cert.clone();
                let meta = StreamMeta::local(remote, false, None, peer, le.id());
                let admit = || self.recheck_local(&cert, Role::Client);
                let _ = stream::open(&self.streams, &self.events, &self.cancel, conn, send, recv, meta, admit).await;
            }
            Err(e) => {
                self.gate.record_local_failure(source);
                close_conn(&conn, e.close_code(), e.reason());
                tracing::debug!(peer = %short(&remote), reason = e.reason(), "local session refused");
                self.gate.rejected(Some(&remote), Some(Alpn::Local), e.reason());
            }
        }
    }

    // ---- host: allowlist ----

    /// The path endpoint offers `cavcode/path/1` only while an offer is open
    /// (DIRECT.md §5.1). Called with the allowlist locked, so changes apply
    /// in order; open connections keep going.
    fn sync_path_alpns(&self, list: &Allowlist) {
        if self.role != Role::Host {
            return;
        }
        let open = !list.is_empty();
        if self.path_open.swap(open, Ordering::AcqRel) != open {
            self.endpoint.set_alpns(if open { vec![ALPN_PATH.to_vec()] } else { Vec::new() });
        }
    }

    pub fn allow(&self, endpoint: EndpointId, offer: &str, channel: Option<&str>, ttl: Duration) -> Result<Value> {
        self.require_role(Role::Host)?;
        let now = self.clock.now();
        let mut list = lock(&self.gate.allowlist);
        let n = list
            .add(endpoint, offer, channel, now + ttl, now)
            .map_err(|_| EngineError::new(code::LIMIT, "the allowlist is full"))?;
        self.sync_path_alpns(&list);
        Ok(json!({ "entries": n }))
    }

    /// Removes entries by offer, channel, endpoint or all; with
    /// `close_open: true` also closes the path streams they admitted.
    pub fn disallow(&self, p: &Value) -> Result<Value> {
        self.require_role(Role::Host)?;
        let close_open = match p.get("close_open") {
            None | Some(Value::Null) => false,
            Some(v) => v.as_bool().ok_or_else(|| EngineError::invalid("close_open must be true or false"))?,
        };
        let offer = crate::config::opaque(p, "offer")?;
        let channel = crate::config::opaque(p, "channel")?;
        let endpoint =
            if p.get("endpoint_id").is_some() { Some(crate::config::endpoint_field(p, "endpoint_id")?) } else { None };
        let all = p.get("all").and_then(Value::as_bool) == Some(true);
        let (removed, entries) = {
            let mut list = lock(&self.gate.allowlist);
            let removed = if let Some(o) = &offer {
                list.remove_offer(o)
            } else if let Some(c) = &channel {
                list.remove_channel(c)
            } else if let Some(e) = &endpoint {
                list.remove_endpoint(e)
            } else if all {
                list.clear()
            } else {
                return Err(EngineError::invalid("give offer, channel, endpoint_id or all: true"));
            };
            self.sync_path_alpns(&list);
            (removed, list.len())
        };
        let mut closed = 0;
        if close_open {
            for s in self.streams.all() {
                let m = &s.meta;
                if m.alpn != Alpn::Path || m.dialed {
                    continue;
                }
                let hit = if let Some(o) = &offer {
                    m.offers.contains(o)
                } else if let Some(c) = &channel {
                    m.channels.contains(c)
                } else if let Some(e) = &endpoint {
                    m.endpoint == *e
                } else {
                    true
                };
                if hit {
                    s.close(close::NOT_ALLOWED, "disallowed");
                    closed += 1;
                }
            }
        }
        Ok(json!({ "removed": removed, "entries": entries, "closed": closed }))
    }

    // ---- client: dials ----

    async fn connect(
        &self,
        endpoint: &Endpoint,
        target: EndpointId,
        addrs: Vec<TransportAddr>,
        alpn: Alpn,
        wait: Duration,
    ) -> Result<Connection> {
        if addrs.is_empty() {
            return Err(EngineError::invalid("nothing to dial: give a relay_url or addresses"));
        }
        let _guard = self.gate.dialing(target);
        let addr = EndpointAddr::from_parts(target, addrs);
        match timeout(wait, endpoint.connect(addr, alpn.bytes())).await {
            Err(_) => Err(EngineError::new(code::TIMEOUT, "could not connect in time")),
            Ok(Err(_)) => {
                // The error's text can carry addresses: it stays out of the log.
                tracing::debug!(peer = %short(&target), "connect failed");
                Err(EngineError::new(code::UNREACHABLE, "could not connect to the device"))
            }
            Ok(Ok(c)) => Ok(c),
        }
    }

    /// `cavcode/path/1`: dial the host of an offer, open the stream.
    pub async fn dial_path(
        &self,
        target: EndpointId,
        relay_url: Option<RelayUrl>,
        direct: Vec<SocketAddr>,
        wait: Duration,
        tag: Option<String>,
    ) -> Result<Value> {
        self.require_role(Role::Client)?;
        if !self.streams.has_room(&target, Alpn::Path) {
            return Err(EngineError::new(code::LIMIT, "too many streams"));
        }
        let mut addrs: Vec<TransportAddr> = relay_url.into_iter().map(TransportAddr::Relay).collect();
        addrs.extend(direct.into_iter().map(TransportAddr::Ip));
        let conn = self.connect(&self.endpoint, target, addrs, Alpn::Path, wait).await?;
        let (send, recv) = match timeout(ACCEPT_STREAM_TIMEOUT, conn.open_bi()).await {
            Ok(Ok(s)) => s,
            _ => {
                close_conn(&conn, close::TIMEOUT, "timeout");
                return Err(EngineError::new(code::UNREACHABLE, "could not open the stream"));
            }
        };
        let meta = StreamMeta::path(target, true, tag);
        let s = stream::open(&self.streams, &self.events, &self.cancel, conn, send, recv, meta, || Ok(())).await?;
        Ok(s.describe())
    }

    /// `cavcode/local/1`: dial, from this epoch's local endpoint and with no
    /// relay, the local endpoint of a host found on this network (private
    /// addresses only), and run the certificate exchange.
    pub async fn dial_local(
        self: &Arc<Self>,
        target: EndpointId,
        addrs: Vec<SocketAddr>,
        wait: Duration,
        tag: Option<String>,
    ) -> Result<Value> {
        self.require_role(Role::Client)?;
        let identity = self
            .identity()
            .ok_or_else(|| EngineError::new(code::NOT_CONFIGURED, "local sessions need local_config first"))?;
        let addrs: Vec<TransportAddr> =
            addrs.into_iter().filter(|a| classify(a.ip()) == Network::Private).map(TransportAddr::Ip).collect();
        if addrs.is_empty() {
            return Err(EngineError::invalid("a local session dials private addresses only"));
        }
        if !self.streams.has_room(&target, Alpn::Local) {
            return Err(EngineError::new(code::LIMIT, "too many streams"));
        }
        let le = self.ensure_local(crypto::epoch(self.clock.unix())).await?;
        let _dialing = le.dialing();
        let conn = self.connect(&le.endpoint, target, addrs, Alpn::Local, wait).await?;
        let device = self.endpoint.secret_key().clone();
        let clock = self.clock.clone();
        let result = timeout(EXCHANGE_TIMEOUT, local::client_exchange(&conn, &identity, &device, || clock.unix()))
            .await
            .unwrap_or(Err(ExchangeError::Timeout));
        let (send, recv, peer) = match result {
            Ok(r) => r,
            Err(e) => {
                close_conn(&conn, e.close_code(), e.reason());
                tracing::debug!(peer = %short(&target), reason = e.reason(), "local host refused");
                return Err(e.to_engine());
            }
        };
        let cert = peer.cert.clone();
        let meta = StreamMeta::local(target, true, tag, peer, le.id());
        let admit = || self.recheck_local(&cert, Role::Host);
        let s = stream::open(&self.streams, &self.events, &self.cancel, conn, send, recv, meta, admit).await?;
        Ok(s.describe())
    }

    // ---- local endpoints ----

    /// Whether local endpoints should exist: a host with local sessions
    /// configured; a client with an identity (made on its first dial).
    fn local_wanted(&self) -> bool {
        match self.role {
            Role::Host => self.gate.local_enabled.load(Ordering::Acquire),
            Role::Client => self.identity().is_some(),
        }
    }

    /// The local endpoint of `epoch`, made now if there is none.
    async fn ensure_local(self: &Arc<Self>, epoch: i64) -> Result<Arc<LocalEndpoint>> {
        let _one = self.rotating.lock().await;
        if let Some(c) = lock(&self.locals).current().filter(|c| c.epoch == epoch) {
            return Ok(c);
        }
        let le = LocalEndpoint::bind(self.role, self.gate.clone(), epoch).await?;
        if !self.local_wanted() {
            // Signed out meanwhile.
            le.close().await;
            return Err(EngineError::new(code::NOT_CONFIGURED, "local sessions are not configured"));
        }
        let serve = if self.role == Role::Host { Serve::Local(le.clone()) } else { Serve::Nothing };
        tokio::spawn(self.clone().accept_loop(le.endpoint.clone(), serve, le.stop.clone()));
        lock(&self.locals).install(le.clone(), self.clock.unix());
        tracing::debug!(endpoint = %short(&le.id()), "local endpoint open");
        Ok(le)
    }

    /// Per tick: a host makes the endpoint of a new epoch; replaced
    /// endpoints stop accepting after their grace and close once idle.
    async fn rotate_local(self: &Arc<Self>) {
        let unix = self.clock.unix();
        if self.role == Role::Host && self.local_wanted() {
            let _ = self.ensure_local(crypto::epoch(unix)).await;
        }
        let streams = self.streams.all();
        let idle =
            lock(&self.locals).sweep(unix, |e| e.in_progress() || streams.iter().any(|s| s.meta.local == Some(e.id())));
        for e in idle {
            tracing::debug!(endpoint = %short(&e.id()), "local endpoint closed");
            tokio::spawn(async move { e.close().await });
        }
    }

    // ---- local identity ----

    pub async fn local_config(
        self: &Arc<Self>,
        cert: &str,
        authorities: Authorities,
        revoked: HashSet<String>,
        discovery_key: Option<[u8; 32]>,
    ) -> Result<Value> {
        let identity =
            LocalIdentity::new(cert, authorities, revoked, discovery_key, self.role, &self.id(), self.clock.unix())?;
        let p = identity.payload.clone();
        let previous = write(&self.identity).replace(Arc::new(identity));
        if self.role == Role::Host {
            self.gate.local_enabled.store(true, Ordering::Release);
            if let Err(e) = self.ensure_local(crypto::epoch(self.clock.unix())).await {
                self.gate.local_enabled.store(previous.is_some(), Ordering::Release);
                *write(&self.identity) = previous;
                return Err(e);
            }
        }
        let closed = self.revalidate_local();
        Ok(json!({ "acct": p.acct, "dev": p.dev, "sid": p.sid, "role": p.role, "exp": p.exp, "closed": closed }))
    }

    /// Sign-out: forget the identity, stop discovery, close local sessions
    /// and the local endpoints.
    pub fn local_clear(&self) -> Value {
        *write(&self.identity) = None;
        if self.role == Role::Host {
            self.gate.local_enabled.store(false, Ordering::Release);
        }
        #[cfg(not(target_os = "ios"))]
        {
            let _ = self.advertise_stop();
            let _ = self.browse_stop();
        }
        self.discovery.clear(&self.events);
        let mut closed = 0;
        for s in self.streams.all() {
            if s.meta.alpn == Alpn::Local {
                // The peer sees code 3: this side's identity is gone.
                s.close(close::REVOKED, "cleared");
                closed += 1;
            }
        }
        let locals = lock(&self.locals).take_all();
        for l in locals {
            tokio::spawn(async move { l.close().await });
        }
        json!({ "closed": closed })
    }

    /// Replaces the revocation list and closes local sessions it names.
    pub fn set_revoked(&self, revoked: HashSet<String>) -> Result<Value> {
        {
            let mut guard = write(&self.identity);
            let Some(cur) = guard.as_ref() else {
                return Err(EngineError::new(code::NOT_CONFIGURED, "no local identity"));
            };
            let mut next = (**cur).clone();
            next.revoked = revoked;
            *guard = Some(Arc::new(next));
        }
        Ok(json!({ "closed": self.revalidate_local() }))
    }

    /// Whether a peer that passed the exchange still passes against the
    /// identity of now (run under the stream table's lock at open).
    fn recheck_local(&self, cert: &str, role: Role) -> std::result::Result<(), Refusal> {
        let Some(identity) = self.identity() else {
            return Err((close::REVOKED, EngineError::new(code::NOT_CONFIGURED, "local sessions were cleared")));
        };
        identity
            .verifier()
            .verify(cert, role, self.clock.unix())
            .map(|_| ())
            .map_err(|e| (local::close_code(e), ExchangeError::Cert(e).to_engine()))
    }

    /// Checks every local session's peer against the identity of now
    /// (revocation list, account, authorities, expiry) and closes those
    /// that no longer pass. Returns how many it closed.
    fn revalidate_local(&self) -> usize {
        let identity = self.identity();
        let unix = self.clock.unix();
        let expected = self.role.other();
        let mut n = 0;
        for s in self.streams.all() {
            if s.meta.alpn != Alpn::Local {
                continue;
            }
            let verdict = match (&identity, &s.meta.peer) {
                (None, _) => Some((close::REVOKED, "cleared")),
                (Some(i), Some(peer)) => i
                    .verifier()
                    .verify(&peer.cert, expected, unix)
                    .err()
                    .map(|e| (local::close_code(e), local::close_reason(e))),
                (Some(_), None) => Some((close::CERTIFICATE, "certificate")),
            };
            if let Some((code, reason)) = verdict {
                s.close(code, reason);
                n += 1;
            }
        }
        n
    }

    // ---- discovery ----

    fn discovery_key(&self) -> Result<[u8; 32]> {
        self.identity()
            .and_then(|i| i.discovery_key)
            .ok_or_else(|| EngineError::new(code::NOT_CONFIGURED, "discovery needs local_config with a discovery_key"))
    }

    /// A record found by the caller (iOS `NWBrowser`). `None` when it is not
    /// one of this account's.
    pub fn discovery_feed(&self, rec: &RawRecord) -> Result<Option<Value>> {
        let key = self.discovery_key()?;
        Ok(self.discovery.ingest(&key, self.clock.unix(), rec, &self.events).map(|f| f.to_json()))
    }

    pub fn discovery_lost(&self, instance: &str) {
        self.discovery.remove(instance, &self.events);
    }

    pub fn discovered(&self) -> Value {
        json!({ "peers": self.discovery.list() })
    }

    #[cfg(target_os = "ios")]
    pub fn advertise_start(self: &Arc<Self>, _name: &str, _dev: &str) -> Result<Value> {
        Err(EngineError::new(code::DISCOVERY_UNAVAILABLE, "no mDNS on iOS: advertise with Network.framework"))
    }

    #[cfg(target_os = "ios")]
    pub fn advertise_stop(&self) -> Result<Value> {
        Ok(json!({}))
    }

    #[cfg(target_os = "ios")]
    pub fn browse_start(self: &Arc<Self>) -> Result<Value> {
        Err(EngineError::new(code::DISCOVERY_UNAVAILABLE, "no mDNS on iOS: browse with NWBrowser and discovery_feed"))
    }

    #[cfg(target_os = "ios")]
    pub fn browse_stop(&self) -> Result<Value> {
        Ok(json!({}))
    }

    /// Registers the record of `le`: new random instance and host names, a
    /// fresh nonce, sealed for its epoch.
    #[cfg(not(target_os = "ios"))]
    fn register_advert(&self, key: &[u8; 32], base: &crypto::Record, le: &LocalEndpoint) -> Result<Advert> {
        let no_random = |_| EngineError::new(code::INTERNAL, "no randomness: not advertising");
        let instance = crypto::random_name().map_err(no_random)?;
        let host = loop {
            let h = crypto::random_name().map_err(no_random)?;
            if h != instance {
                break h;
            }
        };
        let mut nonce = [0u8; crypto::NONCE_LEN];
        crypto::fill_random(&mut nonce).map_err(no_random)?;
        let record = crypto::Record { endpoint_id: le.id().to_string(), ..base.clone() };
        let n = crypto::seal(key, le.epoch, nonce, &record).map_err(|_| EngineError::invalid("invalid record"))?;
        let fullname = lock(&self.mdns).daemon.register(&instance, &host, le.port(), crypto::txt(&n))?;
        Ok(Advert { instance, host, fullname, endpoint: le.id() })
    }

    /// Host: advertise `_cavcode._udp` for the current local endpoint, again
    /// under new names for each new one (every epoch) or after a name
    /// conflict.
    #[cfg(not(target_os = "ios"))]
    pub fn advertise_start(self: &Arc<Self>, name: &str, dev: &str) -> Result<Value> {
        self.require_role(Role::Host)?;
        let key = self.discovery_key()?;
        let le = lock(&self.locals)
            .current()
            .ok_or_else(|| EngineError::new(code::NOT_CONFIGURED, "local sessions need local_config first"))?;
        let base =
            crypto::Record { name: name.to_owned(), dev: dev.to_owned(), endpoint_id: le.id().to_string() }.fit();
        if !base.is_valid() {
            return Err(EngineError::invalid("dev is required"));
        }
        let token = CancellationToken::new();
        {
            let mut m = lock(&self.mdns);
            if let Some(old) = m.advertising.replace(token.clone()) {
                old.cancel();
            }
        }
        let advert = match self.register_advert(&key, &base, &le) {
            Ok(a) => a,
            Err(e) => {
                lock(&self.mdns).advertising = None;
                return Err(e);
            }
        };
        *lock(&self.advertised) = Some(advert.instance.clone());
        let reply = json!({ "instance": advert.instance, "port": le.port(), "endpoint_id": le.id().to_string() });
        tokio::spawn(self.clone().advertise_loop(key, base, advert, token));
        Ok(reply)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn advertise_stop(&self) -> Result<Value> {
        if let Some(t) = lock(&self.mdns).advertising.take() {
            t.cancel();
        }
        Ok(json!({}))
    }

    #[cfg(not(target_os = "ios"))]
    async fn advertise_loop(
        self: Arc<Self>,
        key: [u8; 32],
        base: crypto::Record,
        advert: Advert,
        token: CancellationToken,
    ) {
        use crate::discovery::mdns::renamed;
        let mut monitor = lock(&self.mdns).daemon.monitor().ok();
        let mut current = Some(advert);
        let mut failed = false;
        loop {
            let mut redraw = false;
            tokio::select! {
                _ = token.cancelled() => break,
                _ = self.cancel.cancelled() => break,
                ev = async {
                    match &monitor {
                        Some(m) => m.recv_async().await.ok(),
                        None => std::future::pending().await,
                    }
                } => match ev {
                    Some(ev) => {
                        redraw = current.as_ref().is_some_and(|a| {
                            renamed(&ev, &[a.fullname.as_str(), format!("{}.local.", a.host).as_str()])
                        });
                    }
                    None => monitor = None,
                },
                _ = sleep(TICK) => {}
            }
            let le = lock(&self.locals).current();
            let stale = match (&current, &le) {
                (Some(a), Some(l)) => a.endpoint != l.id(),
                (None, _) => true,
                (Some(_), None) => false,
            };
            if !(stale || redraw) {
                continue;
            }
            let Some(le) = le else { continue };
            if let Some(old) = current.take() {
                lock(&self.mdns).daemon.unregister(&old.fullname);
            }
            match self.register_advert(&key, &base, &le) {
                Ok(a) => {
                    tracing::debug!("advertising on the local network");
                    *lock(&self.advertised) = Some(a.instance.clone());
                    current = Some(a);
                    failed = false;
                }
                Err(e) => {
                    *lock(&self.advertised) = None;
                    if !failed {
                        self.events.error(e.code, &e.message);
                    }
                    failed = true;
                }
            }
        }
        if let Some(a) = current {
            lock(&self.mdns).daemon.unregister(&a.fullname);
            let mut adv = lock(&self.advertised);
            if adv.as_deref() == Some(a.instance.as_str()) {
                *adv = None;
            }
        }
    }

    /// Client: browse `_cavcode._udp`; records that open become `peer_found`.
    #[cfg(not(target_os = "ios"))]
    pub fn browse_start(self: &Arc<Self>) -> Result<Value> {
        self.require_role(Role::Client)?;
        self.discovery_key()?;
        let token = CancellationToken::new();
        let rx = {
            let mut m = lock(&self.mdns);
            if let Some(old) = m.browsing.replace(token.clone()) {
                old.cancel();
                m.daemon.stop_browse();
            }
            m.daemon.browse()?
        };
        tokio::spawn(self.clone().browse_loop(rx, token));
        Ok(json!({}))
    }

    #[cfg(not(target_os = "ios"))]
    pub fn browse_stop(&self) -> Result<Value> {
        let mut m = lock(&self.mdns);
        if let Some(t) = m.browsing.take() {
            t.cancel();
            m.daemon.stop_browse();
        }
        drop(m);
        self.discovery.clear(&self.events);
        Ok(json!({}))
    }

    #[cfg(not(target_os = "ios"))]
    async fn browse_loop(self: Arc<Self>, rx: mdns_sd::Receiver<mdns_sd::ServiceEvent>, token: CancellationToken) {
        use crate::discovery::mdns::{Browsed, browsed};
        loop {
            let ev = tokio::select! {
                _ = token.cancelled() => break,
                _ = self.cancel.cancelled() => break,
                ev = rx.recv_async() => ev,
            };
            let Ok(ev) = ev else { break };
            match browsed(ev) {
                Some(Browsed::Resolved(rec)) => {
                    if let Ok(key) = self.discovery_key() {
                        self.discovery.ingest(&key, self.clock.unix(), &rec, &self.events);
                    }
                }
                Some(Browsed::Removed(name)) => self.discovery.remove(&name, &self.events),
                None => {}
            }
        }
    }
}
