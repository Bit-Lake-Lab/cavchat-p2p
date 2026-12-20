//! Engine errors. Each carries a stable code (callers branch on it) and a
//! message for diagnostics that never contains content, keys, offers or IP
//! addresses.

use serde_json::{Value, json};

/// Error codes. See `docs/ENGINE_API.md`.
pub mod code {
    pub const INVALID_ARGS: &str = "INVALID_ARGS";
    pub const UNKNOWN_METHOD: &str = "UNKNOWN_METHOD";
    pub const NOT_STARTED: &str = "NOT_STARTED";
    pub const ALREADY_STARTED: &str = "ALREADY_STARTED";
    pub const BIND_FAILED: &str = "BIND_FAILED";
    pub const WRONG_ROLE: &str = "WRONG_ROLE";
    pub const NOT_CONFIGURED: &str = "NOT_CONFIGURED";
    pub const CERT_INVALID: &str = "CERT_INVALID";
    pub const UNREACHABLE: &str = "UNREACHABLE";
    pub const TIMEOUT: &str = "TIMEOUT";
    pub const LIMIT: &str = "LIMIT";
    pub const NO_STREAM: &str = "NO_STREAM";
    pub const STREAM_CLOSED: &str = "STREAM_CLOSED";
    pub const TOO_LARGE: &str = "TOO_LARGE";
    pub const DISCOVERY_UNAVAILABLE: &str = "DISCOVERY_UNAVAILABLE";
    pub const SHUTDOWN: &str = "SHUTDOWN";
    /// Sidecar: too many bytes waiting for that stream; retry once an
    /// earlier write on it has replied.
    pub const BUSY: &str = "BUSY";
    pub const INTERNAL: &str = "INTERNAL";
}

/// The error of one command.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct EngineError {
    pub code: &'static str,
    pub message: String,
    /// With `CERT_INVALID`: which check failed (see [`crate::cert::CertError`]).
    pub reason: Option<&'static str>,
}

impl EngineError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), reason: None }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(code::INVALID_ARGS, message)
    }

    pub fn with_reason(mut self, reason: &'static str) -> Self {
        self.reason = Some(reason);
        self
    }

    pub fn to_json(&self) -> Value {
        let mut v = json!({ "ok": false, "code": self.code, "message": self.message });
        if let Some(r) = self.reason {
            v["reason"] = json!(r);
        }
        v
    }
}

pub type Result<T, E = EngineError> = std::result::Result<T, E>;
