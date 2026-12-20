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
use crate::path::{Network, classify};
use crate::util::parse_endpoint_id;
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

/// Addresses a client can dial: private ones only (DIRECT.md §5.4 step 2),
/// no unspecified, multicast or (scope-less) IPv6 link-local ones; IPv4
/// first; at most [`MAX_ADDRS`].
pub fn usable_addrs(ips: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    let mut v4: Vec<SocketAddr> = Vec::new();
    let mut v6: Vec<SocketAddr> = Vec::new();
    for ip in ips {
        if ip.is_unspecified() || ip.is_multicast() || classify(*ip) != Network::Private {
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
    /// Tries a record with the account's discovery key: `n` must open
    /// under the key of epoch − 1, epoch or epoch + 1 (names carry nothing,
    /// so every record is tried). Anything else is ignored (`None`).
    pub fn ingest(&self, key: &[u8; 32], now_unix: i64, rec: &RawRecord, events: &EventSink) -> Option<Found> {
        if rec.port == 0 {
            return None;
        }
        let n = crypto::join_txt(&rec.txt).ok()?;
        let (epoch, record) = crypto::try_open(key, crypto::epoch(now_unix), &n)?;
        parse_endpoint_id(&record.endpoint_id).ok()?;
        let addrs = usable_addrs(&rec.ips, rec.port);
        if addrs.is_empty() {
            return None;
        }
        let found = Found { endpoint_id: record.endpoint_id, name: record.name, dev: record.dev, addrs, epoch };
        let change = lock(&self.registry).upsert(&instance_label(&rec.instance), found.clone());
        for c in change {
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
        let ips: Vec<IpAddr> = [
            "fe80::1",
            "192.168.0.9",
            "0.0.0.0",
            "fd00::5",
            "10.0.0.2",
            "224.0.0.251",
            "192.168.0.9",
            "8.8.8.8",
            "2001:db8::7",
            "100.64.1.1",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        let got: Vec<String> = usable_addrs(&ips, 5000).iter().map(|a| a.to_string()).collect();
        // Public addresses are never dialed for a local session.
        assert_eq!(got, ["10.0.0.2:5000", "100.64.1.1:5000", "192.168.0.9:5000", "[fd00::5]:5000"]);
    }

    fn sealed(key: &[u8; 32], epoch: i64, endpoint_id: &str, instance: &str) -> RawRecord {
        let record = crypto::Record { name: "Mac".into(), dev: "dev_1".into(), endpoint_id: endpoint_id.into() };
        let n = crypto::seal(key, epoch, [3u8; 12], &record).unwrap();
        RawRecord {
            instance: format!("{instance}._cavcode._udp.local."),
            txt: crypto::txt(&n).into_iter().collect(),
            ips: vec!["192.168.0.5".parse().unwrap(), "203.0.113.9".parse().unwrap()],
            port: 4433,
        }
    }

    #[test]
    fn records_of_this_account_open_under_any_name() {
        let key = [5u8; 32];
        let now = 1_766_101_234;
        let epoch = crypto::epoch(now);
        let id = iroh::SecretKey::from_bytes(&[4; 32]).public().to_string();
        let rec = sealed(&key, epoch, &id, "cc-0123456789abcdef");
        let (sink, _q) = crate::events::channel();
        let d = Discovery::default();
        let f = d.ingest(&key, now, &rec, &sink).unwrap();
        assert_eq!(f.name, "Mac");
        assert_eq!(f.epoch, epoch);
        assert_eq!(f.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(), ["192.168.0.5:4433"]);
        // Another account's key, or two epochs later: ignored.
        assert!(d.ingest(&[6u8; 32], now, &rec, &sink).is_none());
        assert!(d.ingest(&key, now + 2 * 3600, &rec, &sink).is_none());
        // One epoch later it still opens; any name works.
        let mut renamed = rec.clone();
        renamed.instance = "anything".into();
        assert!(d.ingest(&key, now + 3600, &renamed, &sink).is_some());
        // A record whose endpoint id is not a key is ignored.
        let bad = sealed(&key, epoch, &"ab".repeat(32), "cc-1111111111111111");
        assert!(d.ingest(&key, now, &bad, &sink).is_none());
        assert_eq!(d.list().len(), 1);
    }

    #[tokio::test]
    async fn a_replaced_record_reports_the_old_endpoint_lost() {
        let key = [5u8; 32];
        let now = 1_766_101_234;
        let epoch = crypto::epoch(now);
        let e1 = iroh::SecretKey::from_bytes(&[1; 32]).public().to_string();
        let e2 = iroh::SecretKey::from_bytes(&[2; 32]).public().to_string();
        let (sink, mut q) = crate::events::channel();
        let d = Discovery::default();
        d.ingest(&key, now, &sealed(&key, epoch, &e1, "cc-aaaaaaaaaaaaaaaa"), &sink).unwrap();
        // The same instance now points to another endpoint.
        d.ingest(&key, now, &sealed(&key, epoch, &e2, "cc-aaaaaaaaaaaaaaaa"), &sink).unwrap();
        let wait = std::time::Duration::from_millis(50);
        let mut kinds = Vec::new();
        while let Some(e) = q.next(wait).await {
            kinds.push((e.kind().to_owned(), e.json["endpoint_id"].as_str().unwrap().to_owned()));
        }
        assert_eq!(
            kinds,
            [("peer_found".into(), e1.clone()), ("peer_lost".into(), e1), ("peer_found".into(), e2.clone())]
        );
        d.remove("cc-aaaaaaaaaaaaaaaa._cavcode._udp.local.", &sink);
        assert_eq!(q.next(wait).await.unwrap().json["endpoint_id"], e2);
    }
}
