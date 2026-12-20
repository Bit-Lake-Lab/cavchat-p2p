//! Command parameters: parsing and validation of the JSON callers send.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use iroh::{EndpointId, RelayUrl, SecretKey};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::cert::{MAX_REVOKED, Role};
use crate::error::{EngineError, Result};
use crate::util::{b64_decode_lenient, parse_endpoint_id};

/// Relay URLs accepted at most.
pub const MAX_RELAYS: usize = 8;
/// Direct addresses per dial at most.
pub const MAX_DIRECT_ADDRS: usize = 16;
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

pub fn str_field<'a>(p: &'a Value, name: &str) -> Option<&'a str> {
    p.get(name).and_then(Value::as_str)
}

pub fn required_str<'a>(p: &'a Value, name: &str) -> Result<&'a str> {
    str_field(p, name).filter(|s| !s.is_empty()).ok_or_else(|| EngineError::invalid(format!("{name} is required")))
}

/// An optional short opaque string (offer keys, channels, tags).
pub fn opaque(p: &Value, name: &str) -> Result<Option<String>> {
    match p.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 128 => Ok(Some(s.clone())),
        _ => Err(EngineError::invalid(format!("{name} must be a string of 1 to 128 characters"))),
    }
}

pub fn endpoint_field(p: &Value, name: &str) -> Result<EndpointId> {
    parse_endpoint_id(required_str(p, name)?)
}

pub fn stream_id(p: &Value) -> Result<u64> {
    p.get("stream_id").and_then(Value::as_u64).ok_or_else(|| EngineError::invalid("stream_id is required"))
}

pub fn millis(p: &Value, name: &str, default: Duration, max: Duration) -> Result<Duration> {
    match p.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let ms = v.as_u64().ok_or_else(|| EngineError::invalid(format!("{name} must be milliseconds")))?;
            Ok(Duration::from_millis(ms).min(max))
        }
    }
}

pub fn role(p: &Value) -> Result<Role> {
    Role::parse(required_str(p, "role")?).ok_or_else(|| EngineError::invalid("role must be host or client"))
}

/// The 32-byte endpoint secret key, base64url (standard base64 accepted).
pub fn secret_key(p: &Value) -> Result<Option<SecretKey>> {
    match p.get("secret_key") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let bytes =
                secret_bytes(s).ok_or_else(|| EngineError::invalid("secret_key must be 32 bytes in base64url"))?;
            Ok(Some(SecretKey::from_bytes(&bytes)))
        }
        _ => Err(EngineError::invalid("secret_key must be a string")),
    }
}

/// 32 secret bytes from base64(url); every copy is wiped on drop.
fn secret_bytes(s: &str) -> Option<Zeroizing<[u8; 32]>> {
    let decoded = Zeroizing::new(b64_decode_lenient(s)?);
    let mut out = Zeroizing::new([0u8; 32]);
    if decoded.len() != 32 {
        return None;
    }
    out.copy_from_slice(&decoded);
    Some(out)
}

/// Wipes the secrets a command's parameters carried (`secret_key`,
/// `discovery_key`) once the command has run.
pub fn wipe_secrets(p: &mut Value) {
    for k in ["secret_key", "discovery_key"] {
        if let Some(Value::String(s)) = p.get_mut(k) {
            s.zeroize();
        }
    }
}

/// A relay URL: `https://` always, `http://` only in debug builds (local
/// test relays); release builds never talk to a relay in clear text.
pub fn relay(s: &str) -> Option<RelayUrl> {
    let allowed = s.starts_with("https://") || (cfg!(debug_assertions) && s.starts_with("http://"));
    if allowed { s.parse().ok() } else { None }
}

pub fn relays(p: &Value) -> Result<Vec<RelayUrl>> {
    let Some(v) = p.get("relays").filter(|v| !v.is_null()) else { return Ok(Vec::new()) };
    let list = v.as_array().ok_or_else(|| EngineError::invalid("relays must be a list of URLs"))?;
    if list.len() > MAX_RELAYS {
        return Err(EngineError::invalid("at most 8 relays"));
    }
    list.iter()
        .map(|u| u.as_str().and_then(relay).ok_or_else(|| EngineError::invalid("a relay is an https URL")))
        .collect()
}

pub fn relay_url(p: &Value) -> Result<Option<RelayUrl>> {
    match p.get("relay_url") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            relay(s).map(Some).ok_or_else(|| EngineError::invalid("relay_url is not an https URL"))
        }
        _ => Err(EngineError::invalid("relay_url must be a string or null")),
    }
}

/// `["192.168.0.62:51820", "[2001:db8::1]:51820"]`.
pub fn socket_addrs(p: &Value, name: &str) -> Result<Vec<SocketAddr>> {
    let Some(v) = p.get(name).filter(|v| !v.is_null()) else { return Ok(Vec::new()) };
    let list = v.as_array().ok_or_else(|| EngineError::invalid(format!("{name} must be a list")))?;
    if list.len() > MAX_DIRECT_ADDRS {
        return Err(EngineError::invalid(format!("{name}: at most 16 addresses")));
    }
    list.iter()
        .map(|a| {
            a.as_str()
                .and_then(|s| s.parse::<SocketAddr>().ok())
                .ok_or_else(|| EngineError::invalid(format!("{name}: addresses are ip:port")))
        })
        .collect()
}

pub fn revoked(p: &Value) -> Result<HashSet<String>> {
    let Some(v) = p.get("revoked").filter(|v| !v.is_null()) else { return Ok(HashSet::new()) };
    let list = v.as_array().ok_or_else(|| EngineError::invalid("revoked must be a list of session ids"))?;
    if list.len() > MAX_REVOKED {
        return Err(EngineError::invalid("revoked: at most 4096 session ids"));
    }
    list.iter()
        .map(|s| {
            s.as_str()
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .map(str::to_owned)
                .ok_or_else(|| EngineError::invalid("revoked: session ids are strings"))
        })
        .collect()
}

/// The account's 32-byte discovery key, base64url.
pub fn discovery_key(p: &Value) -> Result<Option<[u8; 32]>> {
    match p.get("discovery_key") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => secret_bytes(s)
            .map(|k| Some(*k))
            .ok_or_else(|| EngineError::invalid("discovery_key must be 32 bytes in base64url")),
        _ => Err(EngineError::invalid("discovery_key must be a string")),
    }
}

/// What `start` takes.
#[derive(Debug, Clone)]
pub struct StartConfig {
    pub role: Role,
    pub secret_key: Option<SecretKey>,
    pub relays: Vec<RelayUrl>,
    /// No relays at all: direct addresses only (local network, tests).
    pub no_relays: bool,
    /// Host: UDP port for both IPv4 and IPv6 (0 or absent: one picked).
    pub port: u16,
}

impl StartConfig {
    pub fn parse(p: &Value) -> Result<Self> {
        let port = match p.get("port") {
            None | Some(Value::Null) => 0,
            Some(v) => v
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| EngineError::invalid("port must be 0 to 65535"))?,
        };
        let no_relays = match p.get("no_relays") {
            None | Some(Value::Null) => false,
            Some(v) => v.as_bool().ok_or_else(|| EngineError::invalid("no_relays must be true or false"))?,
        };
        let relays = relays(p)?;
        if no_relays && !relays.is_empty() {
            return Err(EngineError::invalid("relays and no_relays together"));
        }
        Ok(Self { role: role(p)?, secret_key: secret_key(p)?, relays, no_relays, port })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn start_config() {
        let c = StartConfig::parse(&json!({ "role": "host", "relays": ["https://relay.example.com"] })).unwrap();
        assert_eq!(c.role, Role::Host);
        assert_eq!(c.relays.len(), 1);
        assert!(c.secret_key.is_none());
        assert!(StartConfig::parse(&json!({ "role": "server" })).is_err());
        assert!(StartConfig::parse(&json!({ "role": "client", "relays": ["ftp://x"] })).is_err());
        // Clear-text relays only in debug builds (local test relays).
        let http = StartConfig::parse(&json!({ "role": "client", "relays": ["http://127.0.0.1:3340"] }));
        assert_eq!(http.is_ok(), cfg!(debug_assertions));
        assert_eq!(relay("http://127.0.0.1:3340").is_some(), cfg!(debug_assertions));
        assert!(relay("https://relay.example.com").is_some());
        let mut p = json!({ "secret_key": "c2VjcmV0", "discovery_key": "a2V5", "role": "host" });
        wipe_secrets(&mut p);
        assert_eq!(p["secret_key"], "");
        assert_eq!(p["discovery_key"], "");
        assert_eq!(p["role"], "host");
        assert!(StartConfig::parse(&json!({ "role": "client", "no_relays": true })).unwrap().no_relays);
        let both = json!({ "role": "client", "no_relays": true, "relays": ["https://relay.example.com"] });
        assert!(StartConfig::parse(&both).is_err());
        assert!(StartConfig::parse(&json!({ "role": "client", "secret_key": "AAAA" })).is_err());
        let key = crate::util::b64url(&[1u8; 32]);
        let c = StartConfig::parse(&json!({ "role": "client", "secret_key": key })).unwrap();
        assert_eq!(c.secret_key.unwrap().to_bytes(), [1u8; 32]);
    }

    #[test]
    fn addresses_and_lists() {
        let p = json!({ "direct_addrs": ["192.168.0.62:51820", "[2001:db8::1]:51820"], "revoked": ["ses_1"] });
        assert_eq!(socket_addrs(&p, "direct_addrs").unwrap().len(), 2);
        assert!(socket_addrs(&json!({ "direct_addrs": ["192.168.0.62"] }), "direct_addrs").is_err());
        assert!(revoked(&p).unwrap().contains("ses_1"));
        assert!(opaque(&json!({ "offer": "" }), "offer").is_err());
        assert_eq!(opaque(&json!({}), "offer").unwrap(), None);
    }
}
