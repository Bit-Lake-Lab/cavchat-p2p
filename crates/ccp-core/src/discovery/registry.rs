//! What the client has found on this network, keyed by the endpoint id the
//! records decrypt to (instance names are random and mean nothing). A record
//! that goes away or now points elsewhere reports its endpoint lost once no
//! other record names it. Pure and bounded.

use std::collections::HashMap;
use std::net::SocketAddr;

use serde_json::{Value, json};

/// Computers tracked at most.
pub const MAX_PEERS: usize = 32;
/// Records (instances) kept at most.
pub const MAX_RECORDS: usize = super::crypto::MAX_RECORDS;
/// Addresses kept per computer.
pub const MAX_ADDRS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub endpoint_id: String,
    pub name: String,
    pub dev: String,
    pub addrs: Vec<SocketAddr>,
    pub epoch: i64,
}

impl Found {
    pub fn to_json(&self) -> Value {
        json!({
            "endpoint_id": self.endpoint_id,
            "name": self.name,
            "dev": self.dev,
            "addrs": self.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        })
    }

    /// Same computer, same details (the epoch alone is not a change).
    fn same_as(&self, other: &Found) -> bool {
        self.name == other.name && self.dev == other.dev && self.addrs == other.addrs
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Found(Found),
    Lost(String),
}

#[derive(Debug, Default)]
pub struct Registry {
    /// Instance full name → endpoint id.
    instances: HashMap<String, String>,
    peers: HashMap<String, Found>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// A record seen under `instance`: the changes it makes, in order (the
    /// endpoint the instance named before, if now unnamed, is lost first).
    /// Nothing when nothing changed or the table is full.
    pub fn upsert(&mut self, instance: &str, found: Found) -> Vec<Change> {
        let id = found.endpoint_id.clone();
        let known_instance = self.instances.contains_key(instance);
        if (!self.peers.contains_key(&id) && self.peers.len() >= MAX_PEERS)
            || (!known_instance && self.instances.len() >= MAX_RECORDS)
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(previous) = self.instances.insert(instance.to_owned(), id.clone())
            && previous != id
            && !self.instances.values().any(|v| *v == previous)
        {
            self.peers.remove(&previous);
            out.push(Change::Lost(previous));
        }
        let changed = self.peers.get(&id).is_none_or(|old| !old.same_as(&found));
        self.peers.insert(id, found.clone());
        if changed {
            out.push(Change::Found(found));
        }
        out
    }

    /// An instance went away. `Some(Lost)` when its computer has no instance left.
    pub fn remove_instance(&mut self, instance: &str) -> Option<Change> {
        let id = self.instances.remove(instance)?;
        if self.instances.values().any(|v| *v == id) {
            return None;
        }
        self.peers.remove(&id).map(|_| Change::Lost(id))
    }

    /// Drops computers last seen under an epoch older than `now_epoch − 1`.
    pub fn expire(&mut self, now_epoch: i64) -> Vec<Change> {
        let stale: Vec<String> =
            self.peers.iter().filter(|(_, f)| f.epoch < now_epoch - 1).map(|(id, _)| id.clone()).collect();
        for id in &stale {
            self.peers.remove(id);
            self.instances.retain(|_, v| v != id);
        }
        stale.into_iter().map(Change::Lost).collect()
    }

    /// Forgets everything; returns a `Lost` per computer.
    pub fn clear(&mut self) -> Vec<Change> {
        self.instances.clear();
        self.peers.drain().map(|(id, _)| Change::Lost(id)).collect()
    }

    pub fn peers(&self) -> impl Iterator<Item = &Found> {
        self.peers.values()
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(id: &str, name: &str, epoch: i64) -> Found {
        Found {
            endpoint_id: id.into(),
            name: name.into(),
            dev: "dev".into(),
            addrs: vec!["192.168.0.2:4000".parse().unwrap()],
            epoch,
        }
    }

    #[test]
    fn two_records_of_one_endpoint_are_one_computer() {
        let mut r = Registry::new();
        assert!(matches!(r.upsert("cc-a", found("e1", "Mac", 10)).as_slice(), [Change::Found(_)]));
        assert_eq!(r.upsert("cc-a", found("e1", "Mac", 10)), vec![]);
        // Another record of the same endpoint (another interface, a re-announce).
        assert_eq!(r.upsert("cc-b", found("e1", "Mac", 10)), vec![]);
        assert_eq!(r.remove_instance("cc-a"), None);
        assert_eq!(r.remove_instance("cc-b"), Some(Change::Lost("e1".into())));
        assert!(r.is_empty());
    }

    #[test]
    fn changes_are_reported_and_stale_epochs_expire() {
        let mut r = Registry::new();
        r.upsert("cc-a", found("e1", "Mac", 10));
        assert!(
            matches!(r.upsert("cc-a", found("e1", "Mac Pro", 10)).as_slice(), [Change::Found(f)] if f.name == "Mac Pro")
        );
        // The instance now names another endpoint: the first is lost.
        let changes = r.upsert("cc-a", found("e3", "Other", 10));
        assert!(
            matches!(changes.as_slice(), [Change::Lost(l), Change::Found(f)] if l == "e1" && f.endpoint_id == "e3")
        );
        r.upsert("cc-a", found("e1", "Mac Pro", 10));
        r.upsert("cc-c", found("e2", "PC", 12));
        assert_eq!(r.expire(12), vec![Change::Lost("e1".into())]);
        assert_eq!(r.len(), 1);
        assert_eq!(r.clear(), vec![Change::Lost("e2".into())]);
    }

    #[test]
    fn size_is_bounded() {
        let mut r = Registry::new();
        for i in 0..MAX_PEERS {
            assert!(!r.upsert(&format!("cc-{i}"), found(&format!("e{i}"), "x", 1)).is_empty());
        }
        assert_eq!(r.upsert("cc-new", found("e-new", "x", 1)), vec![]);
        // Nor more records of known endpoints.
        assert_eq!(r.upsert("cc-extra", found("e0", "x", 1)), vec![]);
        assert_eq!(r.len(), MAX_PEERS);
    }
}
