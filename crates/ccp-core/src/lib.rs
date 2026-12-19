//! cavchat-p2p engine: direct connections between the devices of one CavChat
//! account, for CavCode remote sessions (contract: `docs/DIRECT.md` in
//! `orelvis15/cavchat-cloud`, §4 and §5).
//!
//! This first part holds the pure policies the engine decides with.

pub mod allowlist;
pub mod cert;
pub mod clock;
pub mod discovery;
pub mod error;
pub mod events;
pub mod path;
pub mod throttle;
pub mod util;

use std::sync::{Mutex, MutexGuard};

pub use error::{EngineError, Result, code};

/// Locks that survive a panic in another holder.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}
