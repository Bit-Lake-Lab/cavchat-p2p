//! Failure throttle for `cavcode/local/1` (DIRECT.md §5.4 step 2): a source
//! (an IPv4 address or an IPv6 /64) that fails the certificate exchange 10
//! times within a minute is refused for a minute. Generic over the key; pure
//! and bounded.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct ThrottlePolicy {
    pub max_failures: u32,
    pub window: Duration,
    pub ban: Duration,
    /// Keys tracked at most; beyond that the oldest unbanned ones are forgotten.
    pub capacity: usize,
}

impl Default for ThrottlePolicy {
    fn default() -> Self {
        Self { max_failures: 10, window: Duration::from_secs(60), ban: Duration::from_secs(60), capacity: 1024 }
    }
}

#[derive(Debug, Clone, Copy)]
struct State {
    window_start: Instant,
    failures: u32,
    banned_until: Option<Instant>,
}

#[derive(Debug)]
pub struct FailureThrottle<K> {
    policy: ThrottlePolicy,
    keys: HashMap<K, State>,
}

impl<K: Eq + Hash + Clone> FailureThrottle<K> {
    pub fn new(policy: ThrottlePolicy) -> Self {
        Self { policy, keys: HashMap::new() }
    }

    pub fn is_refused(&self, key: &K, now: Instant) -> bool {
        self.keys.get(key).and_then(|s| s.banned_until).is_some_and(|until| now < until)
    }

    /// Counts a failure; returns `true` if `key` is refused from now on.
    ///
    /// When the table is full of refused keys, a new key is not tracked: bans
    /// are never evicted to make room (the pending limit still bounds what an
    /// untracked key can cost).
    pub fn record_failure(&mut self, key: K, now: Instant) -> bool {
        if !self.keys.contains_key(&key) && self.keys.len() >= self.policy.capacity {
            self.prune(now);
            if self.keys.len() >= self.policy.capacity && !self.evict_oldest() {
                return false;
            }
        }
        let policy = self.policy;
        let s = self.keys.entry(key).or_insert(State { window_start: now, failures: 0, banned_until: None });
        if s.banned_until.is_some_and(|until| now >= until) {
            *s = State { window_start: now, failures: 0, banned_until: None };
        }
        if now.saturating_duration_since(s.window_start) >= policy.window {
            s.window_start = now;
            s.failures = 0;
        }
        s.failures = s.failures.saturating_add(1);
        if s.failures >= policy.max_failures && s.banned_until.is_none() {
            s.banned_until = Some(now + policy.ban);
        }
        s.banned_until.is_some_and(|until| now < until)
    }

    /// Forgets keys whose window and ban are over.
    pub fn prune(&mut self, now: Instant) {
        let window = self.policy.window;
        self.keys.retain(|_, s| match s.banned_until {
            Some(until) => now < until,
            None => now.saturating_duration_since(s.window_start) < window,
        });
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Forgets the oldest key that is not refused; `false` if there is none.
    fn evict_oldest(&mut self) -> bool {
        let oldest = self
            .keys
            .iter()
            .filter(|(_, s)| s.banned_until.is_none())
            .min_by_key(|(_, s)| s.window_start)
            .map(|(k, _)| k.clone());
        oldest.is_some_and(|k| self.keys.remove(&k).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_failures_in_a_minute_refuse_for_a_minute() {
        let t0 = Instant::now();
        let mut t = FailureThrottle::new(ThrottlePolicy::default());
        for i in 0..9 {
            assert!(!t.record_failure("a", t0 + Duration::from_secs(i)));
        }
        assert!(!t.is_refused(&"a", t0 + Duration::from_secs(9)));
        assert!(t.record_failure("a", t0 + Duration::from_secs(9)));
        assert!(t.is_refused(&"a", t0 + Duration::from_secs(10)));
        assert!(!t.is_refused(&"b", t0 + Duration::from_secs(10)));
        assert!(t.is_refused(&"a", t0 + Duration::from_secs(68)));
        assert!(!t.is_refused(&"a", t0 + Duration::from_secs(69)));
        // After the ban, counting starts again.
        assert!(!t.record_failure("a", t0 + Duration::from_secs(70)));
    }

    #[test]
    fn failures_spread_over_more_than_a_minute_do_not_refuse() {
        let t0 = Instant::now();
        let mut t = FailureThrottle::new(ThrottlePolicy::default());
        for i in 0..30 {
            assert!(!t.record_failure("a", t0 + Duration::from_secs(i * 7)));
        }
    }

    #[test]
    fn memory_is_bounded_and_bans_survive_floods() {
        let t0 = Instant::now();
        let policy = ThrottlePolicy { capacity: 4, max_failures: 2, ..Default::default() };
        let mut t = FailureThrottle::new(policy);
        t.record_failure(0u32, t0);
        assert!(t.record_failure(0u32, t0));
        // A flood of new keys never pushes the ban out and never grows the table.
        for k in 1..50u32 {
            t.record_failure(k, t0 + Duration::from_millis(k as u64));
            assert!(t.len() <= 4);
        }
        assert!(t.is_refused(&0, t0 + Duration::from_secs(1)));
    }
}
