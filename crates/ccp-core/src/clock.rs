//! Time, injected: a monotonic instant for expiries and throttles, and wall
//! clock seconds for certificate windows and discovery epochs. The engine
//! never reads time any other way, so tests drive both with [`ManualClock`].

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub trait Clock: Send + Sync + std::fmt::Debug + 'static {
    /// Monotonic time.
    fn now(&self) -> Instant;
    /// Unix time in seconds.
    fn unix(&self) -> i64;
}

/// The system clocks.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn unix(&self) -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
    }
}

/// A clock that moves only when told to (tests).
#[derive(Debug)]
pub struct ManualClock {
    base: Instant,
    state: Mutex<(Duration, i64)>,
}

impl ManualClock {
    /// Starts at the current instant and at `unix` seconds.
    pub fn new(unix: i64) -> Self {
        Self { base: Instant::now(), state: Mutex::new((Duration::ZERO, unix)) }
    }

    /// Moves both clocks forward.
    pub fn advance(&self, by: Duration) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.0 += by;
        s.1 += by.as_secs() as i64;
    }

    /// Sets the wall clock only (a clock jump).
    pub fn set_unix(&self, unix: i64) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).1 = unix;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.base + self.state.lock().unwrap_or_else(|p| p.into_inner()).0
    }

    fn unix(&self) -> i64 {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).1
    }
}
