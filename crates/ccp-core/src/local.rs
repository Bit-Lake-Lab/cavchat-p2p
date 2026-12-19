//! Local sessions (DIRECT.md §5.4): the device's own certificate, and the
//! certificate exchange the engine runs before it hands a `cavcode/local/1`
//! stream to the caller.
//!
//! Messages on this path are `length (u32 big-endian) || UTF-8 JSON`. The
//! exchange is the first message each way:
//! client → host `{"t":"path.cert","v":1,"cert":"…"}`, the host checks it and
//! answers with its own, the client checks that. A failure closes the
//! connection without an answer.

use std::collections::HashSet;
use std::time::Duration;

use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde::Serialize;
use serde_json::Value;

use crate::cert::{self, Authorities, CertError, CertPayload, Role, Verifier};
use crate::error::{EngineError, Result, code};

/// The whole exchange, from the handshake to the verified peer.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
/// A `path.cert` message is at most this long.
pub const CERT_MESSAGE_MAX: usize = 16 * 1024;

/// What the device holds for local sessions: its certificate, the pinned
/// authorities, the revocation list and the account's discovery key.
#[derive(Debug, Clone)]
pub struct LocalIdentity {
    pub cert: String,
    pub payload: CertPayload,
    pub authorities: Authorities,
    pub revoked: HashSet<String>,
    pub discovery_key: Option<[u8; 32]>,
}

impl LocalIdentity {
    /// Checks the device's own certificate (signature, version, time, role,
    /// key = this endpoint, not revoked) and keeps it.
    pub fn new(
        cert: &str,
        authorities: Authorities,
        revoked: HashSet<String>,
        discovery_key: Option<[u8; 32]>,
        role: Role,
        own: &EndpointId,
        now: i64,
    ) -> Result<Self> {
        let acct = cert::parse(cert)
            .map_err(|e| EngineError::new(code::CERT_INVALID, "own certificate refused").with_reason(e.as_str()))?
            .payload
            .acct;
        let verifier = Verifier { authorities: &authorities, acct: &acct, revoked: &revoked };
        let payload = verifier
            .verify_peer(cert, role, own, now)
            .map_err(|e| EngineError::new(code::CERT_INVALID, "own certificate refused").with_reason(e.as_str()))?;
        Ok(Self { cert: cert.to_owned(), payload, authorities, revoked, discovery_key })
    }

    pub fn verifier(&self) -> Verifier<'_> {
        Verifier { authorities: &self.authorities, acct: &self.payload.acct, revoked: &self.revoked }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeError {
    Io,
    Protocol,
    Timeout,
    Cert(CertError),
}

impl ExchangeError {
    pub fn reason(self) -> &'static str {
        match self {
            ExchangeError::Io => "io",
            ExchangeError::Protocol => "protocol",
            ExchangeError::Timeout => "timeout",
            ExchangeError::Cert(e) => e.as_str(),
        }
    }

    pub fn to_engine(self) -> EngineError {
        match self {
            ExchangeError::Io => {
                EngineError::new(code::UNREACHABLE, "the connection failed during the certificate exchange")
            }
            ExchangeError::Timeout => {
                EngineError::new(code::TIMEOUT, "the certificate exchange did not finish in time")
            }
            ExchangeError::Protocol => {
                EngineError::new(code::CERT_INVALID, "the peer did not send a certificate").with_reason("protocol")
            }
            ExchangeError::Cert(e) => {
                EngineError::new(code::CERT_INVALID, "the peer's certificate was refused").with_reason(e.as_str())
            }
        }
    }
}

#[derive(Serialize)]
struct CertMessage<'a> {
    t: &'a str,
    v: u32,
    cert: &'a str,
}

fn cert_message(cert: &str) -> Vec<u8> {
    serde_json::to_vec(&CertMessage { t: "path.cert", v: 1, cert }).unwrap_or_default()
}

/// `length (u32 BE) || bytes`.
pub async fn write_message(send: &mut SendStream, json: &[u8]) -> Result<(), ExchangeError> {
    let len = u32::try_from(json.len()).map_err(|_| ExchangeError::Protocol)?;
    send.write_all(&len.to_be_bytes()).await.map_err(|_| ExchangeError::Io)?;
    send.write_all(json).await.map_err(|_| ExchangeError::Io)
}

/// One message of at most `max` bytes. Reads exactly its bytes, nothing after.
pub async fn read_message(recv: &mut RecvStream, max: usize) -> Result<Vec<u8>, ExchangeError> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await.map_err(|_| ExchangeError::Io)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > max {
        return Err(ExchangeError::Protocol);
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await.map_err(|_| ExchangeError::Io)?;
    Ok(buf)
}

/// The certificate of a `path.cert` message.
fn parse_cert_message(bytes: &[u8]) -> Result<String, ExchangeError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| ExchangeError::Protocol)?;
    if v.get("t").and_then(Value::as_str) != Some("path.cert") || v.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(ExchangeError::Protocol);
    }
    v.get("cert").and_then(Value::as_str).map(str::to_owned).ok_or(ExchangeError::Protocol)
}

/// Host side: accept the stream, check the client's certificate, answer with
/// ours. `now` gives the wall clock at the moment of the check.
pub async fn host_exchange(
    conn: &Connection,
    identity: &LocalIdentity,
    now: impl Fn() -> i64,
) -> Result<(SendStream, RecvStream, CertPayload), ExchangeError> {
    let (mut send, mut recv) = conn.accept_bi().await.map_err(|_| ExchangeError::Io)?;
    let theirs = parse_cert_message(&read_message(&mut recv, CERT_MESSAGE_MAX).await?)?;
    let peer = identity
        .verifier()
        .verify_peer(&theirs, Role::Client, &conn.remote_id(), now())
        .map_err(ExchangeError::Cert)?;
    write_message(&mut send, &cert_message(&identity.cert)).await?;
    Ok((send, recv, peer))
}

/// Client side: open the stream, send our certificate, check the host's.
pub async fn client_exchange(
    conn: &Connection,
    identity: &LocalIdentity,
    now: impl Fn() -> i64,
) -> Result<(SendStream, RecvStream, CertPayload), ExchangeError> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|_| ExchangeError::Io)?;
    write_message(&mut send, &cert_message(&identity.cert)).await?;
    let theirs = parse_cert_message(&read_message(&mut recv, CERT_MESSAGE_MAX).await?)?;
    let peer =
        identity.verifier().verify_peer(&theirs, Role::Host, &conn.remote_id(), now()).map_err(ExchangeError::Cert)?;
    Ok((send, recv, peer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_messages_round_trip() {
        let m = cert_message("abc.def");
        assert_eq!(std::str::from_utf8(&m).unwrap(), r#"{"t":"path.cert","v":1,"cert":"abc.def"}"#);
        assert_eq!(parse_cert_message(&m).unwrap(), "abc.def");
        assert_eq!(parse_cert_message(br#"{"t":"path.info","v":1}"#), Err(ExchangeError::Protocol));
        assert_eq!(parse_cert_message(br#"{"t":"path.cert","v":2,"cert":"x"}"#), Err(ExchangeError::Protocol));
        assert_eq!(parse_cert_message(b"[]"), Err(ExchangeError::Protocol));
    }
}
