//! Discovery on the local network (DIRECT.md §5.3).
//!
//! - [`crypto`]: instance names and the encrypted TXT record (pure).
//! - [`registry`]: what has been found, with found/lost changes (pure).
//! - [`Discovery`]: validates raw records (from the engine's own mDNS browser
//!   or handed in by an iOS `NWBrowser`) and turns registry changes into
//!   events.
//! - `mdns`: the multicast DNS daemon (desktop and Android; not on iOS, where
//!   raw multicast needs an Apple entitlement).

pub mod crypto;
#[cfg(not(target_os = "ios"))]
pub(crate) mod mdns;
pub mod registry;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use serde_json::{Value, json};

use crate::events::EventSink;
use crate::lock;
use registry::{Change, Found, MAX_ADDRS, Registry};

/// A DNS-SD record as browsed: instance, TXT, addresses and port.
#[derive(Debug, Clone)]
pub struct RawRecord {
    pub instance: String,
    pub txt: HashMap<String, String>,
    pub ips: Vec<IpAddr>,
    pub port: u16,
}

/// The instance label of a full DNS-SD name (`cc-…._cavcode._udp.local.`),
/// lowercase.
pub fn instance_label(name: &str) -> String {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    let suffix = crypto::SERVICE_TYPE.trim_end_matches('.');
    lower.strip_suffix(suffix).map(|l| l.trim_end_matches('.').to_owned()).unwrap_or(lower)
}

/// Addresses a client can dial: no unspecified, multicast or (scope-less)
/// IPv6 link-local ones; IPv4 first; at most [`MAX_ADDRS`].
pub fn usable_addrs(ips: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    let mut v4: Vec<SocketAddr> = Vec::new();
    let mut v6: Vec<SocketAddr> = Vec::new();
    for ip in ips {
        if ip.is_unspecified() || ip.is_multicast() {
            continue;
        }
        match ip {
            IpAddr::V4(_) => v4.push(SocketAddr::new(*ip, port)),
            IpAddr::V6(a) if (a.segments()[0] & 0xffc0) != 0xfe80 => v6.push(SocketAddr::new(*ip, port)),
            IpAddr::V6(_) => {}
        }
    }
    v4.sort();
    v6.sort();
    v4.dedup();
    v6.dedup();
    v4.into_iter().chain(v6).take(MAX_ADDRS).collect()
}

/// The registry and the events it produces.
#[derive(Debug, Default)]
pub struct Discovery {
    registry: Mutex<Registry>,
}

impl Discovery {
    /// Validates a record against the account's discovery key: the instance
    /// name must be one of epoch − 1, epoch, epoch + 1, and `n` must open
    /// under that epoch's key. Anything else is ignored (`None`).
    pub fn ingest(&self, key: &[u8; 32], now_unix: i64, rec: &RawRecord, events: &EventSink) -> Option<Found> {
        let label = instance_label(&rec.instance);
        let epoch = crypto::match_epoch(key, &label, crypto::epoch(now_unix))?;
        let n = crypto::join_txt(&rec.txt).ok()?;
        let record = crypto::open(key, epoch, &n).ok()?;
        if rec.port == 0 {
            return None;
        }
        let addrs = usable_addrs(&rec.ips, rec.port);
        if addrs.is_empty() {
            return None;
        }
        let found = Found { endpoint_id: record.endpoint_id, name: record.name, dev: record.dev, addrs, epoch };
        let change = lock(&self.registry).upsert(&label, found.clone());
        if let Some(c) = change {
            emit(events, c);
        }
        Some(found)
    }

    pub fn remove(&self, instance: &str, events: &EventSink) {
        let change = lock(&self.registry).remove_instance(&instance_label(instance));
        if let Some(c) = change {
            emit(events, c);
        }
    }

    pub fn expire(&self, now_unix: i64, events: &EventSink) {
        let changes = lock(&self.registry).expire(crypto::epoch(now_unix));
        for c in changes {
            emit(events, c);
        }
    }

    pub fn clear(&self, events: &EventSink) {
        let changes = lock(&self.registry).clear();
        for c in changes {
            emit(events, c);
        }
    }

    pub fn list(&self) -> Vec<Value> {
        lock(&self.registry).peers().map(Found::to_json).collect()
    }
}

fn emit(events: &EventSink, change: Change) {
    match change {
        Change::Found(f) => {
            let mut v = f.to_json();
            v["type"] = json!("peer_found");
            events.control(v);
        }
        Change::Lost(id) => events.control(json!({ "type": "peer_lost", "endpoint_id": id })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_addresses() {
        assert_eq!(instance_label("CC-0011._cavcode._udp.local."), "cc-0011");
        assert_eq!(instance_label("cc-0011"), "cc-0011");
        let ips: Vec<IpAddr> =
            ["fe80::1", "192.168.0.9", "0.0.0.0", "fd00::5", "10.0.0.2", "224.0.0.251", "192.168.0.9"]
                .iter()
                .map(|s| s.parse().unwrap())
                .collect();
        let got: Vec<String> = usable_addrs(&ips, 5000).iter().map(|a| a.to_string()).collect();
        assert_eq!(got, ["10.0.0.2:5000", "192.168.0.9:5000", "[fd00::5]:5000"]);
    }

    #[test]
    fn only_records_of_this_account_and_epoch_are_found() {
        let key = [5u8; 32];
        let now = 1_766_101_234;
        let epoch = crypto::epoch(now);
        let record = crypto::Record { name: "Mac".into(), dev: "dev_1".into(), endpoint_id: "cd".repeat(32) };
        let n = crypto::seal(&key, epoch, [3u8; 12], &record).unwrap();
        let rec = RawRecord {
            instance: format!("{}._cavcode._udp.local.", crypto::instance_name(&key, epoch)),
            txt: crypto::txt(&n).into_iter().collect(),
            ips: vec!["192.168.0.5".parse().unwrap()],
            port: 4433,
        };
        let (sink, _q) = crate::events::channel();
        let d = Discovery::default();
        let f = d.ingest(&key, now, &rec, &sink).unwrap();
        assert_eq!(f.name, "Mac");
        assert_eq!(f.addrs[0].to_string(), "192.168.0.5:4433");
        // Another account's key, an old epoch, a wrong name: ignored.
        assert!(d.ingest(&[6u8; 32], now, &rec, &sink).is_none());
        assert!(d.ingest(&key, now + 3 * 3600, &rec, &sink).is_none());
        let mut renamed = rec.clone();
        renamed.instance = "cc-0000000000000000".into();
        assert!(d.ingest(&key, now, &renamed, &sink).is_none());
        assert_eq!(d.list().len(), 1);
    }
}
