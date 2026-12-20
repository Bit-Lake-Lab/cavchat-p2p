//! The running engine: one iroh `Endpoint` with the gate, the accept loop,
//! dials, the local identity, discovery and the periodic sweep.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use iroh::endpoint::{BindOpts, Builder, Connection, Incoming, QuicTransportConfig, VarInt, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr, Watcher};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::cert::{Authorities, Role, key_b64, proof_input};
use crate::clock::Clock;
use crate::config::StartConfig;
#[cfg(not(target_os = "ios"))]
use crate::discovery::crypto;
use crate::discovery::{Discovery, RawRecord};
use crate::error::{EngineError, Result, code};
use crate::events::EventSink;
use crate::gate::{ALPN_LOCAL, ALPN_PATH, Alpn, Gate, GateState, close};
use crate::local::{self, EXCHANGE_TIMEOUT, LocalIdentity};
use crate::stream::{self, StreamMeta, StreamTable};
use crate::util::{b64url, short};
use crate::{lock, read, write};

/// Incoming QUIC handshakes in progress at most.
const MAX_HANDSHAKES: usize = 64;
/// An incoming handshake must finish within this.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// A path client must open its stream within this after the handshake.
const ACCEPT_STREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Sweep of expiries, throttles and discovery epochs.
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

pub(crate) struct Node {
    pub endpoint: Endpoint,
    pub role: Role,
    pub gate: Arc<GateState>,
    pub streams: Arc<StreamTable>,
    identity: RwLock<Option<Arc<LocalIdentity>>>,
    discovery: Discovery,
    /// The instance name advertised now, if any.
    advertised: Mutex<Option<String>>,
    #[cfg(not(target_os = "ios"))]
    mdns: Mutex<MdnsState>,
    events: EventSink,
    clock: Arc<dyn Clock>,
    cancel: CancellationToken,
}

fn transport() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(2 * STREAM_WINDOW))
        .send_window(2 * STREAM_WINDOW as u64)
        // One stream per connection, opened by the dialing side.
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .build()
}

/// A UDP port free on IPv4 now (the host binds IPv4 and IPv6 on it, so the
/// one port DNS-SD advertises fits both).
fn free_port() -> Option<u16> {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?.local_addr().ok().map(|a| a.port())
}

impl Node {
    /// Binds the endpoint. Returns the node and the secret key when it was
    /// generated here.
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
        let alpns = match cfg.role {
            Role::Host => vec![ALPN_PATH.to_vec()],
            Role::Client => Vec::new(),
        };
        let build = |port: Option<u16>| -> Result<Builder> {
            let mut b = Endpoint::builder(presets::Minimal)
                .secret_key(secret.clone())
                .alpns(alpns.clone())
                .relay_mode(relay_mode.clone())
                .transport_config(transport())
                .hooks(Gate(gate.clone()));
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
            discovery: Discovery::default(),
            advertised: Mutex::new(None),
            #[cfg(not(target_os = "ios"))]
            mdns: Mutex::new(MdnsState::default()),
            events,
            clock,
            cancel: CancellationToken::new(),
        });
        if node.role == Role::Host {
            tokio::spawn(node.clone().accept_loop());
        }
        tokio::spawn(node.clone().addr_loop());
        tokio::spawn(node.clone().tick_loop());
        tracing::debug!(endpoint = %short(&node.endpoint.id()), role = node.role.as_str(), "engine started");
        Ok((node, generated.then_some(secret)))
    }

    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// The UDP port (IPv4 first).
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
        v["local"] = match &identity {
            Some(i) => json!({
                "configured": true, "acct": i.payload.acct, "dev": i.payload.dev, "sid": i.payload.sid,
                "exp": i.payload.exp, "discovery": i.discovery_key.is_some(), "revoked": i.revoked.len(),
            }),
            None => json!({ "configured": false }),
        };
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
        }
    }

    /// Expiries: allowlist entries, throttles, local sessions past their
    /// peer's certificate, discovery records of old epochs.
    pub fn sweep(&self) {
        let now = self.clock.now();
        let unix = self.clock.unix();
        lock(&self.gate.allowlist).prune(now);
        lock(&self.gate.throttle).prune(now);
        for s in self.streams.all() {
            if s.meta.peer.as_ref().is_some_and(|p| unix > p.exp) {
                s.close(close::EXPIRED, "expired");
            }
        }
        self.discovery.expire(unix, &self.events);
    }

    // ---- host: allowlist and incoming connections ----

    pub fn allow(&self, endpoint: EndpointId, offer: &str, channel: Option<&str>, ttl: Duration) -> Result<Value> {
        self.require_role(Role::Host)?;
        let now = self.clock.now();
        let n = lock(&self.gate.allowlist)
            .add(endpoint, offer, channel, now + ttl, now)
            .map_err(|_| EngineError::new(code::LIMIT, "the allowlist is full"))?;
        Ok(json!({ "entries": n }))
    }

    pub fn disallow(&self, p: &Value) -> Result<Value> {
        self.require_role(Role::Host)?;
        let mut list = lock(&self.gate.allowlist);
        let removed = if let Some(o) = crate::config::opaque(p, "offer")? {
            list.remove_offer(&o)
        } else if let Some(c) = crate::config::opaque(p, "channel")? {
            list.remove_channel(&c)
        } else if p.get("endpoint_id").is_some() {
            list.remove_endpoint(&crate::config::endpoint_field(p, "endpoint_id")?)
        } else if p.get("all").and_then(Value::as_bool) == Some(true) {
            list.clear()
        } else {
            return Err(EngineError::invalid("give offer, channel, endpoint_id or all: true"));
        };
        Ok(json!({ "removed": removed, "entries": list.len() }))
    }

    async fn accept_loop(self: Arc<Self>) {
        let handshakes = Arc::new(tokio::sync::Semaphore::new(MAX_HANDSHAKES));
        loop {
            let incoming = tokio::select! {
                _ = self.cancel.cancelled() => break,
                i = self.endpoint.accept() => i,
            };
            let Some(incoming) = incoming else { break };
            let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                incoming.refuse();
                continue;
            };
            let node = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                node.on_incoming(incoming).await;
            });
        }
    }

    async fn on_incoming(self: Arc<Self>, incoming: Incoming) {
        // The gate already ran in the handshake.
        let Ok(Ok(conn)) = timeout(HANDSHAKE_TIMEOUT, incoming).await else { return };
        match Alpn::from_bytes(conn.alpn()) {
            Some(Alpn::Path) => self.on_path(conn).await,
            Some(Alpn::Local) => self.on_local(conn).await,
            None => conn.close(VarInt::from_u32(close::NOT_ALLOWED), b"not allowed"),
        }
    }

    async fn on_path(&self, conn: Connection) {
        let remote = conn.remote_id();
        if !self.streams.has_room(&remote, Alpn::Path) {
            conn.close(VarInt::from_u32(close::LIMIT), b"limit");
            return;
        }
        let (send, recv) = match timeout(ACCEPT_STREAM_TIMEOUT, conn.accept_bi()).await {
            Ok(Ok(s)) => s,
            _ => {
                conn.close(VarInt::from_u32(close::TIMEOUT), b"timeout");
                return;
            }
        };
        // The entry may have left (offer used or expired) since the handshake.
        let offers = lock(&self.gate.allowlist).offers_for(&remote, self.clock.now());
        if offers.is_empty() {
            conn.close(VarInt::from_u32(close::NOT_ALLOWED), b"not allowed");
            return;
        }
        let meta = StreamMeta { alpn: Alpn::Path, endpoint: remote, dialed: false, tag: None, offers, peer: None };
        if stream::open(&self.streams, &self.events, &self.cancel, conn.clone(), send, recv, meta).await.is_err() {
            conn.close(VarInt::from_u32(close::LIMIT), b"limit");
        }
    }

    async fn on_local(&self, conn: Connection) {
        let remote = conn.remote_id();
        let (Some(slot), Some(identity)) = (self.gate.local_slot(), self.identity()) else {
            conn.close(VarInt::from_u32(close::LIMIT), b"busy");
            return;
        };
        if !self.streams.has_room(&remote, Alpn::Local) {
            conn.close(VarInt::from_u32(close::LIMIT), b"limit");
            return;
        }
        let clock = self.clock.clone();
        let result = timeout(EXCHANGE_TIMEOUT, local::host_exchange(&conn, &identity, || clock.unix()))
            .await
            .unwrap_or(Err(local::ExchangeError::Timeout));
        drop(slot);
        match result {
            Ok((send, recv, peer)) => {
                let meta = StreamMeta {
                    alpn: Alpn::Local,
                    endpoint: remote,
                    dialed: false,
                    tag: None,
                    offers: vec![],
                    peer: Some(peer),
                };
                if stream::open(&self.streams, &self.events, &self.cancel, conn.clone(), send, recv, meta)
                    .await
                    .is_err()
                {
                    conn.close(VarInt::from_u32(close::LIMIT), b"limit");
                }
            }
            Err(e) => {
                lock(&self.gate.throttle).record_failure(remote, self.clock.now());
                conn.close(VarInt::from_u32(close::CERTIFICATE), b"certificate");
                tracing::debug!(peer = %short(&remote), reason = e.reason(), "local session refused");
                self.events.control(json!({
                    "type": "rejected", "endpoint_id": remote.to_string(), "alpn": "local", "reason": e.reason(),
                }));
            }
        }
    }

    // ---- client: dials ----

    async fn connect(
        &self,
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
        match timeout(wait, self.endpoint.connect(addr, alpn.bytes())).await {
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
        let conn = self.connect(target, addrs, Alpn::Path, wait).await?;
        let (send, recv) = match timeout(ACCEPT_STREAM_TIMEOUT, conn.open_bi()).await {
            Ok(Ok(s)) => s,
            _ => {
                conn.close(VarInt::from_u32(close::TIMEOUT), b"timeout");
                return Err(EngineError::new(code::UNREACHABLE, "could not open the stream"));
            }
        };
        let meta = StreamMeta { alpn: Alpn::Path, endpoint: target, dialed: true, tag, offers: vec![], peer: None };
        let s = stream::open(&self.streams, &self.events, &self.cancel, conn.clone(), send, recv, meta)
            .await
            .inspect_err(|_| conn.close(VarInt::from_u32(close::LIMIT), b"limit"))?;
        Ok(s.describe())
    }

    /// `cavcode/local/1`: dial a host found on this network, no relay, and run
    /// the certificate exchange.
    pub async fn dial_local(
        &self,
        target: EndpointId,
        addrs: Vec<SocketAddr>,
        wait: Duration,
        tag: Option<String>,
    ) -> Result<Value> {
        self.require_role(Role::Client)?;
        let identity = self
            .identity()
            .ok_or_else(|| EngineError::new(code::NOT_CONFIGURED, "local sessions need local_config first"))?;
        if !self.streams.has_room(&target, Alpn::Local) {
            return Err(EngineError::new(code::LIMIT, "too many streams"));
        }
        let conn = self.connect(target, addrs.into_iter().map(TransportAddr::Ip).collect(), Alpn::Local, wait).await?;
        let clock = self.clock.clone();
        let result = timeout(EXCHANGE_TIMEOUT, local::client_exchange(&conn, &identity, || clock.unix()))
            .await
            .unwrap_or(Err(local::ExchangeError::Timeout));
        let (send, recv, peer) = match result {
            Ok(r) => r,
            Err(e) => {
                conn.close(VarInt::from_u32(close::CERTIFICATE), b"certificate");
                tracing::debug!(peer = %short(&target), reason = e.reason(), "local host refused");
                return Err(e.to_engine());
            }
        };
        let meta =
            StreamMeta { alpn: Alpn::Local, endpoint: target, dialed: true, tag, offers: vec![], peer: Some(peer) };
        let s = stream::open(&self.streams, &self.events, &self.cancel, conn.clone(), send, recv, meta)
            .await
            .inspect_err(|_| conn.close(VarInt::from_u32(close::LIMIT), b"limit"))?;
        Ok(s.describe())
    }

    // ---- local identity ----

    pub fn local_config(
        &self,
        cert: &str,
        authorities: Authorities,
        revoked: HashSet<String>,
        discovery_key: Option<[u8; 32]>,
    ) -> Result<Value> {
        let identity =
            LocalIdentity::new(cert, authorities, revoked, discovery_key, self.role, &self.id(), self.clock.unix())?;
        let p = identity.payload.clone();
        *write(&self.identity) = Some(Arc::new(identity));
        if self.role == Role::Host {
            self.endpoint.set_alpns(vec![ALPN_PATH.to_vec(), ALPN_LOCAL.to_vec()]);
            self.gate.local_enabled.store(true, std::sync::atomic::Ordering::Release);
        }
        let closed = self.close_revoked();
        Ok(json!({ "acct": p.acct, "dev": p.dev, "sid": p.sid, "role": p.role, "exp": p.exp, "closed": closed }))
    }

    /// Sign-out: forget the identity, stop discovery, close local sessions.
    pub fn local_clear(&self) -> Value {
        *write(&self.identity) = None;
        if self.role == Role::Host {
            self.gate.local_enabled.store(false, std::sync::atomic::Ordering::Release);
            self.endpoint.set_alpns(vec![ALPN_PATH.to_vec()]);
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
        Ok(json!({ "closed": self.close_revoked() }))
    }

    fn close_revoked(&self) -> usize {
        let Some(identity) = self.identity() else { return 0 };
        let mut n = 0;
        for s in self.streams.all() {
            if s.meta.peer.as_ref().is_some_and(|p| identity.revoked.contains(&p.sid)) {
                s.close(close::REVOKED, "revoked");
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

    /// Host: advertise `_cavcode._udp` with this hour's name, again every hour.
    #[cfg(not(target_os = "ios"))]
    pub fn advertise_start(self: &Arc<Self>, name: &str, dev: &str) -> Result<Value> {
        self.require_role(Role::Host)?;
        let key = self.discovery_key()?;
        let record =
            crypto::Record { name: name.to_owned(), dev: dev.to_owned(), endpoint_id: self.id().to_string() }.fit();
        if !record.is_valid() {
            return Err(EngineError::invalid("dev is required"));
        }
        let port = self.port();
        let token = CancellationToken::new();
        {
            let mut m = lock(&self.mdns);
            if let Some(old) = m.advertising.replace(token.clone()) {
                old.cancel();
            }
        }
        let instance = crypto::instance_name(&key, crypto::epoch(self.clock.unix()));
        tokio::spawn(self.clone().advertise_loop(key, record, port, token));
        Ok(json!({ "instance": instance, "port": port }))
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
        record: crypto::Record,
        port: u16,
        token: CancellationToken,
    ) {
        let mut current: Option<(i64, String)> = None;
        let mut failed = false;
        loop {
            let epoch = crypto::epoch(self.clock.unix());
            if current.as_ref().map(|c| c.0) != Some(epoch) {
                if let Some((_, full)) = current.take() {
                    lock(&self.mdns).daemon.unregister(&full);
                }
                let instance = crypto::instance_name(&key, epoch);
                let mut nonce = [0u8; crypto::NONCE_LEN];
                let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce);
                let registered = crypto::seal(&key, epoch, nonce, &record)
                    .map_err(|_| EngineError::invalid("record"))
                    .and_then(|n| lock(&self.mdns).daemon.register(&instance, port, crypto::txt(&n)));
                match registered {
                    Ok(full) => {
                        tracing::debug!("advertising on the local network");
                        *lock(&self.advertised) = Some(instance);
                        current = Some((epoch, full));
                        failed = false;
                    }
                    Err(e) if !failed => {
                        failed = true;
                        self.events.error(e.code, &e.message);
                    }
                    Err(_) => {}
                }
            }
            tokio::select! {
                _ = token.cancelled() => break,
                _ = self.cancel.cancelled() => break,
                _ = sleep(TICK) => {}
            }
        }
        if let Some((_, full)) = current {
            lock(&self.mdns).daemon.unregister(&full);
        }
        *lock(&self.advertised) = None;
    }

    /// Client: browse `_cavcode._udp`; matching records become `peer_found`.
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
