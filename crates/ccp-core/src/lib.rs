//! cavchat-p2p engine: direct connections between the devices of one CavChat
//! account, for CavCode remote sessions (contract: `docs/DIRECT.md` in
//! `Bit-Lake-Lab/cavchat-cloud`, §4 and §5).
//!
//! A path endpoint with the device's Ed25519 key, and local endpoints with
//! keys made for one hour each. The engine gives its caller authenticated,
//! allowlisted byte streams and leaves the session protocol (preambles,
//! frames, switching) to the caller:
//!
//! - `cavcode/path/1`, on the path endpoint: the host offers the protocol
//!   only while an offer is open and admits only endpoint ids it was told to
//!   expect (allowlist checked in iroh's handshake hooks); the client dials
//!   only the endpoint of an offer. Path reporting says whether a connection
//!   is direct and on this network.
//! - `cavcode/local/1`, on the local endpoints (no relays, this network
//!   only): the engine runs the certificate exchange of §5.4, with each side
//!   binding its certificate to the connection, and hands over the stream
//!   only after the peer passed every check of §5.2.
//! - Discovery: DNS-SD records with random names, encrypted for the account
//!   (§5.3).
//!
//! Every endpoint drains its incoming attempts and screens them before the
//! handshake (per-source caps, address validation under load).
//!
//! The surface is the same for the C ABI, JNI and the sidecar: JSON commands
//! through [`Engine::request`], events through [`Engine::next_event`], stream
//! bytes through [`Engine::write`] and the `stream_data` events. See
//! `docs/ENGINE_API.md`.
//!
//! Design after the Neo Mambí engine (`neo_mambi_p2p`, see `NOTICE`).

pub mod admission;
pub mod allowlist;
pub mod cert;
pub mod clock;
pub mod config;
pub mod discovery;
pub mod error;
pub mod events;
pub mod gate;
pub mod local;
mod local_endpoint;
mod node;
pub mod path;
pub mod stream;
pub mod throttle;
pub mod util;

#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Map, Value, json};
use tokio::sync::oneshot;

pub use error::{EngineError, Result, code};
pub use events::Event;

use clock::{Clock, SystemClock};
use config::StartConfig;
use events::{EventQueue, EventSink};
use node::{Node, StartOptions};

/// The commands of [`Engine::request`].
pub const METHODS: &[&str] = &[
    "start",
    "shutdown",
    "status",
    "addr",
    "network_changed",
    "cert_proof",
    "allow",
    "disallow",
    "dial_path",
    "dial_local",
    "write",
    "finish",
    "close",
    "stream_info",
    "local_config",
    "local_clear",
    "set_revoked",
    "advertise_start",
    "advertise_stop",
    "browse_start",
    "browse_stop",
    "discovery_feed",
    "discovery_lost",
    "discovered",
];

/// The engine. Cloning is cheap; all clones are the same engine.
#[derive(Clone)]
pub struct Engine {
    inner: Arc<Shared>,
}

struct Shared {
    events: EventSink,
    queue: tokio::sync::Mutex<EventQueue>,
    node: Mutex<Option<Arc<Node>>>,
    starting: tokio::sync::Mutex<()>,
    clock: Arc<dyn Clock>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    /// A stopped engine on the system clock. Send `start` first.
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// A stopped engine on the given clock (tests).
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        let (events, queue) = events::channel();
        Self {
            inner: Arc::new(Shared {
                events,
                queue: tokio::sync::Mutex::new(queue),
                node: Mutex::new(None),
                starting: tokio::sync::Mutex::new(()),
                clock,
            }),
        }
    }

    /// Runs a command. Always JSON: `{"ok":true,…}` or
    /// `{"ok":false,"code","message"}`.
    pub async fn request(&self, method: &str, params: &str, blob: Option<Bytes>) -> String {
        let params = if params.trim().is_empty() {
            Ok(Value::Object(Map::new()))
        } else {
            serde_json::from_str::<Value>(params).map_err(|_| EngineError::invalid("the parameters are not JSON"))
        };
        let result = match params {
            Ok(p) => self.request_value(method, p, blob).await,
            Err(e) => Err(e),
        };
        result_json(result).to_string()
    }

    /// [`Engine::request`] with parsed JSON.
    pub async fn request_value(&self, method: &str, params: Value, blob: Option<Bytes>) -> Result<Value> {
        self.dispatch(method, params, blob, StartOptions::default()).await
    }

    /// Runs a command and then wipes the secrets its parameters carried
    /// (`secret_key`, `discovery_key`).
    pub(crate) async fn dispatch(
        &self,
        method: &str,
        mut params: Value,
        blob: Option<Bytes>,
        opts: StartOptions,
    ) -> Result<Value> {
        let r = self.run(method, &params, blob, opts).await;
        config::wipe_secrets(&mut params);
        r
    }

    /// The next event, or `None` if none arrives within `wait`.
    pub async fn next_event(&self, wait: Duration) -> Option<Event> {
        self.inner.queue.lock().await.next(wait).await
    }

    /// Writes stream bytes; returns when QUIC took them (back-pressure).
    pub async fn write(&self, stream_id: u64, data: Bytes) -> Result<usize> {
        let done = self.write_submit(stream_id, data).await?;
        done.await.unwrap_or_else(|_| Err(EngineError::new(code::STREAM_CLOSED, "the stream is closed")))
    }

    /// Queues a write, in order with the other writes of that stream; the
    /// receiver resolves when QUIC took the bytes. For callers that read
    /// their commands from one ordered source (the sidecar) and must not wait
    /// for each write before reading the next command.
    pub async fn write_submit(&self, stream_id: u64, data: Bytes) -> Result<oneshot::Receiver<Result<usize>>> {
        let node = self.node()?;
        node.streams.require(stream_id)?.submit_write(data).await
    }

    fn node(&self) -> Result<Arc<Node>> {
        lock(&self.inner.node).clone().ok_or_else(|| EngineError::new(code::NOT_STARTED, "send start first"))
    }

    async fn run(&self, method: &str, p: &Value, blob: Option<Bytes>, opts: StartOptions) -> Result<Value> {
        match method {
            "start" => return self.start(p, opts).await,
            "shutdown" => {
                let node = lock(&self.inner.node).take();
                if let Some(n) = node {
                    n.shutdown().await;
                }
                return Ok(json!({}));
            }
            "status" if lock(&self.inner.node).is_none() => return Ok(json!({ "started": false })),
            _ => {}
        }
        if !METHODS.contains(&method) {
            return Err(EngineError::new(code::UNKNOWN_METHOD, format!("unknown method {method:?}")));
        }
        let node = self.node()?;
        match method {
            "status" => Ok(node.status()),
            "addr" => {
                let wait = config::millis(p, "wait_ms", Duration::ZERO, Duration::from_secs(30))?;
                Ok(node.addr(wait).await)
            }
            "network_changed" => {
                node.endpoint.network_change().await;
                Ok(json!({}))
            }
            "cert_proof" => Ok(node.cert_proof(config::required_str(p, "session_id")?)),
            "allow" => {
                let endpoint = config::endpoint_field(p, "endpoint_id")?;
                let offer = config::opaque(p, "offer")?.ok_or_else(|| EngineError::invalid("offer is required"))?;
                let channel = config::opaque(p, "channel")?;
                let ttl = config::millis(p, "expires_in_ms", Duration::from_secs(60), allowlist::MAX_TTL)?;
                node.allow(endpoint, &offer, channel.as_deref(), ttl)
            }
            "disallow" => node.disallow(p),
            "dial_path" => {
                let target = config::endpoint_field(p, "endpoint_id")?;
                let wait = config::millis(p, "timeout_ms", config::DEFAULT_DIAL_TIMEOUT, config::MAX_DIAL_TIMEOUT)?;
                let relay = config::relay_url(p)?;
                let direct = config::socket_addrs(p, "direct_addrs")?;
                node.dial_path(target, relay, direct, wait, config::opaque(p, "tag")?).await
            }
            "dial_local" => {
                let target = config::endpoint_field(p, "endpoint_id")?;
                let wait = config::millis(p, "timeout_ms", Duration::from_secs(5), config::MAX_DIAL_TIMEOUT)?;
                let addrs = config::socket_addrs(p, "addrs")?;
                if addrs.is_empty() {
                    return Err(EngineError::invalid("addrs is required"));
                }
                node.dial_local(target, addrs, wait, config::opaque(p, "tag")?).await
            }
            "write" => {
                let id = config::stream_id(p)?;
                let data = match (blob, config::str_field(p, "data")) {
                    (Some(b), _) => b,
                    (None, Some(s)) => Bytes::from(
                        util::b64_decode_lenient(s).ok_or_else(|| EngineError::invalid("data is not base64"))?,
                    ),
                    (None, None) => return Err(EngineError::invalid("nothing to write")),
                };
                let done = node.streams.require(id)?.submit_write(data).await?;
                let n = done
                    .await
                    .unwrap_or_else(|_| Err(EngineError::new(code::STREAM_CLOSED, "the stream is closed")))?;
                Ok(json!({ "written": n }))
            }
            "finish" => {
                node.streams.require(config::stream_id(p)?)?.finish().await?;
                Ok(json!({}))
            }
            "close" => {
                let s = node.streams.require(config::stream_id(p)?)?;
                let code = p.get("code").and_then(Value::as_u64).unwrap_or(0);
                let code = u32::try_from(code).map_err(|_| EngineError::invalid("code is a u32"))?;
                s.close(code, "closed");
                Ok(json!({}))
            }
            "stream_info" => Ok(node.streams.require(config::stream_id(p)?)?.describe()),
            "local_config" => {
                let cert = config::required_str(p, "certificate")?;
                let authorities = cert::Authorities::from_json(
                    p.get("authorities").ok_or_else(|| EngineError::invalid("authorities is required"))?,
                )?;
                node.local_config(cert, authorities, config::revoked(p)?, config::discovery_key(p)?).await
            }
            "local_clear" => Ok(node.local_clear()),
            "set_revoked" => node.set_revoked(config::revoked(p)?),
            "advertise_start" => {
                node.advertise_start(config::str_field(p, "name").unwrap_or_default(), config::required_str(p, "dev")?)
            }
            "advertise_stop" => node.advertise_stop(),
            "browse_start" => node.browse_start(),
            "browse_stop" => node.browse_stop(),
            "discovery_feed" => {
                let rec = feed_record(p)?;
                Ok(json!({ "found": node.discovery_feed(&rec)? }))
            }
            "discovery_lost" => {
                node.discovery_lost(config::required_str(p, "instance")?);
                Ok(json!({}))
            }
            "discovered" => Ok(node.discovered()),
            _ => Err(EngineError::new(code::UNKNOWN_METHOD, format!("unknown method {method:?}"))),
        }
    }

    async fn start(&self, p: &Value, opts: StartOptions) -> Result<Value> {
        let cfg = StartConfig::parse(p)?;
        let _starting = self.inner.starting.lock().await;
        if lock(&self.inner.node).is_some() {
            return Err(EngineError::new(code::ALREADY_STARTED, "already started; shutdown first"));
        }
        let (node, generated) = Node::start(cfg, self.inner.events.clone(), self.inner.clock.clone(), opts).await?;
        let mut v = json!({ "endpoint_id": node.id().to_string(), "role": node.role.as_str(), "port": node.port() });
        if let Some(k) = generated {
            v["secret_key"] = json!(util::b64url(&k.to_bytes()));
        }
        *lock(&self.inner.node) = Some(node);
        Ok(v)
    }
}

/// `discovery_feed` parameters: `instance`, `txt` (object or `["k=v"]`),
/// `addrs` (IPs or `ip:port`), `port`.
fn feed_record(p: &Value) -> Result<discovery::RawRecord> {
    let instance = config::required_str(p, "instance")?.to_owned();
    let strings: Vec<String> = match p.get("txt") {
        Some(Value::Object(m)) => m.iter().filter_map(|(k, v)| v.as_str().map(|v| format!("{k}={v}"))).collect(),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        _ => return Err(EngineError::invalid("txt must be an object or a list of k=v strings")),
    };
    let txt = discovery::crypto::txt_map(strings.iter().map(String::as_str));
    let mut port = p.get("port").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
    let mut ips = Vec::new();
    for a in p.get("addrs").and_then(Value::as_array).into_iter().flatten().take(16) {
        let Some(s) = a.as_str() else { continue };
        if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
            ips.push(sa.ip());
            if port == 0 {
                port = sa.port();
            }
        } else if let Ok(ip) = s.split('%').next().unwrap_or(s).parse::<std::net::IpAddr>() {
            ips.push(ip);
        }
    }
    Ok(discovery::RawRecord { instance, txt, ips, port })
}

/// A command's result as the JSON answer.
pub fn result_json(result: Result<Value>) -> Value {
    match result {
        Ok(mut v) => {
            if !v.is_object() {
                v = json!({ "value": v });
            }
            v["ok"] = json!(true);
            v
        }
        Err(e) => e.to_json(),
    }
}

/// Locks that survive a panic in another holder (every critical section is
/// a few plain assignments, so the data stays consistent).
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

pub(crate) fn read<T>(m: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(|p| p.into_inner())
}

pub(crate) fn write<T>(m: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    m.write().unwrap_or_else(|p| p.into_inner())
}
