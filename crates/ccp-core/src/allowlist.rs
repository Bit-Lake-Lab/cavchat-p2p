//! The host's allowlist for `cavcode/path/1` (DIRECT.md §4.2): which endpoint
//! ids may complete a handshake, for which offer, until when.
//!
//! Pure: every method takes the current instant, so expiry is tested without
//! sleeping. The offer is an opaque key chosen by the caller (it may be the
//! offer id itself); the engine never logs it.

use std::time::{Duration, Instant};

use iroh::EndpointId;

/// Entries at most (8 clients × 4 offers, with room to spare).
pub const MAX_ENTRIES: usize = 256;
/// Longest life of an entry (the contract's offers live 60 s).
pub const MAX_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
struct Entry {
    endpoint: EndpointId,
    offer: String,
    channel: Option<String>,
    expires: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

#[derive(Debug, Default)]
pub struct Allowlist {
    entries: Vec<Entry>,
}

impl Allowlist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `endpoint` for `offer` until `expires` (replacing the same pair).
    /// Returns the number of live entries.
    pub fn add(
        &mut self,
        endpoint: EndpointId,
        offer: &str,
        channel: Option<&str>,
        expires: Instant,
        now: Instant,
    ) -> Result<usize, Full> {
        self.prune(now);
        self.entries.retain(|e| !(e.endpoint == endpoint && e.offer == offer));
        if self.entries.len() >= MAX_ENTRIES {
            return Err(Full);
        }
        self.entries.push(Entry {
            endpoint,
            offer: offer.to_owned(),
            channel: channel.map(str::to_owned),
            expires: expires.min(now + MAX_TTL),
        });
        Ok(self.entries.len())
    }

    /// Whether `endpoint` holds an unexpired entry.
    pub fn admits(&self, endpoint: &EndpointId, now: Instant) -> bool {
        self.entries.iter().any(|e| e.endpoint == *endpoint && e.expires > now)
    }

    /// The offers `endpoint` is admitted for now.
    pub fn offers_for(&self, endpoint: &EndpointId, now: Instant) -> Vec<String> {
        self.entries.iter().filter(|e| e.endpoint == *endpoint && e.expires > now).map(|e| e.offer.clone()).collect()
    }

    /// The channels of the entries `endpoint` is admitted for now.
    pub fn channels_for(&self, endpoint: &EndpointId, now: Instant) -> Vec<String> {
        let mut v: Vec<String> = self
            .entries
            .iter()
            .filter(|e| e.endpoint == *endpoint && e.expires > now)
            .filter_map(|e| e.channel.clone())
            .collect();
        v.dedup();
        v
    }

    pub fn remove_offer(&mut self, offer: &str) -> usize {
        self.remove_where(|e| e.offer == offer)
    }

    pub fn remove_endpoint(&mut self, endpoint: &EndpointId) -> usize {
        self.remove_where(|e| e.endpoint == *endpoint)
    }

    pub fn remove_channel(&mut self, channel: &str) -> usize {
        self.remove_where(|e| e.channel.as_deref() == Some(channel))
    }

    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    /// Drops expired entries; returns how many.
    pub fn prune(&mut self, now: Instant) -> usize {
        self.remove_where(|e| e.expires <= now)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn remove_where(&mut self, pred: impl Fn(&Entry) -> bool) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !pred(e));
        before - self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[n; 32]).public()
    }

    #[test]
    fn admits_until_expiry() {
        let t0 = Instant::now();
        let mut a = Allowlist::new();
        a.add(id(1), "o1", Some("ch1"), t0 + Duration::from_secs(60), t0).unwrap();
        assert!(a.admits(&id(1), t0));
        assert!(!a.admits(&id(2), t0));
        assert!(a.admits(&id(1), t0 + Duration::from_secs(59)));
        assert!(!a.admits(&id(1), t0 + Duration::from_secs(60)));
        assert_eq!(a.prune(t0 + Duration::from_secs(61)), 1);
        assert!(a.is_empty());
    }

    #[test]
    fn removal_by_offer_endpoint_and_channel() {
        let t0 = Instant::now();
        let exp = t0 + Duration::from_secs(60);
        let mut a = Allowlist::new();
        a.add(id(1), "o1", Some("ch1"), exp, t0).unwrap();
        a.add(id(1), "o2", Some("ch1"), exp, t0).unwrap();
        a.add(id(2), "o3", Some("ch2"), exp, t0).unwrap();
        assert_eq!(a.offers_for(&id(1), t0), vec!["o1".to_string(), "o2".to_string()]);
        assert_eq!(a.remove_offer("o1"), 1);
        assert!(a.admits(&id(1), t0));
        assert_eq!(a.remove_channel("ch1"), 1);
        assert!(!a.admits(&id(1), t0));
        assert_eq!(a.remove_endpoint(&id(2)), 1);
        assert!(a.is_empty());
    }

    #[test]
    fn same_pair_is_replaced_ttl_is_capped_and_size_is_bounded() {
        let t0 = Instant::now();
        let mut a = Allowlist::new();
        a.add(id(1), "o1", None, t0 + Duration::from_secs(10), t0).unwrap();
        a.add(id(1), "o1", None, t0 + Duration::from_secs(3600), t0).unwrap();
        assert_eq!(a.len(), 1);
        assert!(!a.admits(&id(1), t0 + MAX_TTL));
        for i in 1..MAX_ENTRIES {
            a.add(id(1), &format!("x{i}"), None, t0 + Duration::from_secs(60), t0).unwrap();
        }
        assert_eq!(a.add(id(2), "y", None, t0 + Duration::from_secs(60), t0), Err(Full));
        // Expired entries make room.
        assert!(a.add(id(2), "y", None, t0 + Duration::from_secs(120), t0 + Duration::from_secs(61)).is_ok());
    }
}
