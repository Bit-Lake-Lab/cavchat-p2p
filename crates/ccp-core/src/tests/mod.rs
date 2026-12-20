//! End-to-end tests: several engines in one process, over loopback or a
//! local iroh relay, and the cross-language vectors.

// iOS has no multicast DNS in the engine (NWBrowser feeds records in).
#[cfg(not(target_os = "ios"))]
mod discovery;
mod hardening;
mod local;
mod path;
mod vectors;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use iroh::endpoint::{ConnectError, ConnectingError, ConnectionError, presets};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMode, SecretKey};
use serde_json::{Value, json};

use crate::clock::{Clock, SystemClock};
use crate::node::StartOptions;
use crate::{Engine, Event};

pub const WAIT: Duration = Duration::from_secs(10);

/// One engine under test.
pub struct Dev {
    pub engine: Engine,
    pub id: String,
    pub port: u16,
}

/// How to reach relays in a test.
#[derive(Clone)]
pub enum Net {
    /// No relays: loopback only.
    Loopback,
    /// The given local test relay.
    Relay(String),
    /// Through the relay only: no IP sockets.
    RelayOnly(String),
}

impl Dev {
    pub async fn start(role: &str, net: Net) -> Self {
        Self::start_with(role, net, json!({}), Arc::new(SystemClock)).await
    }

    pub async fn start_with(role: &str, net: Net, extra: Value, clock: Arc<dyn Clock>) -> Self {
        let engine = Engine::with_clock(clock);
        let mut params = json!({ "role": role });
        if let (Some(p), Some(e)) = (params.as_object_mut(), extra.as_object()) {
            p.extend(e.clone());
        }
        let opts = match &net {
            Net::Loopback => {
                params["no_relays"] = json!(true);
                StartOptions::default()
            }
            Net::Relay(url) => {
                params["relays"] = json!([url]);
                StartOptions { customize: Box::new(|b| b.ca_tls_config(CaTlsConfig::insecure_skip_verify())) }
            }
            Net::RelayOnly(url) => {
                params["relays"] = json!([url]);
                StartOptions {
                    customize: Box::new(|b| b.ca_tls_config(CaTlsConfig::insecure_skip_verify()).clear_ip_transports()),
                }
            }
        };
        let v = engine.dispatch("start", params, None, opts).await.expect("start");
        Dev { engine, id: v["endpoint_id"].as_str().unwrap().to_owned(), port: v["port"].as_u64().unwrap() as u16 }
    }

    pub fn loopback(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// The path endpoint on IPv6 loopback (another source than 127.0.0.1).
    pub fn loopback6(&self) -> String {
        format!("[::1]:{}", self.port)
    }

    /// A host's current local endpoint: its id and port.
    pub async fn local_endpoint(&self) -> (String, u16) {
        let st = self.ok("status", json!({})).await;
        let eps = st["local"]["endpoints"].as_array().cloned().unwrap_or_default();
        let e = eps.iter().find(|e| e["accepting"] == true).unwrap_or_else(|| panic!("no local endpoint: {st}"));
        (e["endpoint_id"].as_str().unwrap().to_owned(), e["port"].as_u64().unwrap() as u16)
    }

    pub async fn req(&self, method: &str, params: Value) -> Value {
        let out = self.engine.request(method, &params.to_string(), None).await;
        serde_json::from_str(&out).unwrap()
    }

    pub async fn ok(&self, method: &str, params: Value) -> Value {
        let v = self.req(method, params).await;
        assert_eq!(v["ok"], true, "{method}: {v}");
        v
    }

    pub async fn write(&self, stream_id: u64, data: &[u8]) {
        self.engine.write(stream_id, Bytes::copy_from_slice(data)).await.expect("write");
    }

    /// Waits for an event matching `pred`, skipping others.
    pub async fn event(&self, pred: impl Fn(&Event) -> bool) -> Event {
        self.event_within(WAIT, pred).await.unwrap_or_else(|| panic!("the expected event did not arrive"))
    }

    pub async fn event_within(&self, wait: Duration, pred: impl Fn(&Event) -> bool) -> Option<Event> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            if let Some(e) = self.engine.next_event(left).await
                && pred(&e)
            {
                return Some(e);
            }
        }
    }

    /// Asserts that no event matching `pred` arrives within `wait`.
    pub async fn no_event(&self, wait: Duration, pred: impl Fn(&Event) -> bool) {
        if let Some(e) = self.event_within(wait, pred).await {
            panic!("unexpected event: {}", e.json);
        }
    }

    /// Reads `n` bytes of stream data of `stream_id`.
    pub async fn read(&self, stream_id: u64, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < n {
            let e = self.event(|e| e.kind() == "stream_data" && e.json["stream_id"] == stream_id).await;
            out.extend_from_slice(e.blob.as_deref().unwrap_or_default());
        }
        out
    }
}

pub fn kind(k: &'static str) -> impl Fn(&Event) -> bool {
    move |e| e.kind() == k
}

pub fn stream_event(k: &'static str, id: u64) -> impl Fn(&Event) -> bool {
    move |e| e.kind() == k && e.json["stream_id"] == id
}

pub fn sid(v: &Value) -> u64 {
    v["stream_id"].as_u64().expect("stream_id")
}

/// A bare iroh endpoint with a fresh key and no relays.
pub async fn raw_endpoint() -> Endpoint {
    raw_endpoint_with(SecretKey::generate()).await
}

pub async fn raw_endpoint_with(key: SecretKey) -> Endpoint {
    Endpoint::builder(presets::Minimal).secret_key(key).relay_mode(RelayMode::Disabled).bind().await.unwrap()
}

/// The QUIC transport error code a dial ended with, if it was a transport
/// close (a TLS alert is `0x100 + alert`).
pub fn transport_code(e: &ConnectError) -> Option<u64> {
    let conn = match e {
        ConnectError::Connecting { source: ConnectingError::ConnectionError { source, .. }, .. } => source,
        ConnectError::Connection { source, .. } => source,
        _ => return None,
    };
    match conn {
        ConnectionError::ConnectionClosed(c) => Some(u64::from(c.error_code)),
        _ => None,
    }
}

/// TLS alert `no_application_protocol` (120) as a QUIC crypto error.
pub const NO_ALPN: u64 = 0x100 + 120;
