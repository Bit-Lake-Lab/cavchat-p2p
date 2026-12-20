//! Local sessions (DIRECT.md §5.4): the device's own certificate, and the
//! certificate exchange the engine runs before it hands a `cavcode/local/1`
//! stream to the caller.
//!
//! The connection runs between two ephemeral local endpoint keys; what ties
//! it to the certified device keys is the `bind`: each side signs this
//! connection's TLS exporter with its device key. A certificate replayed on
//! another connection does not verify, and endpoint ids are never compared
//! with a certificate.
//!
//! Messages on this path are `length (u32 big-endian) || UTF-8 JSON`. The
//! exchange is the first message each way:
//! client → host `{"t":"path.cert","v":1,"cert":"…","bind":"…"}`; the host
//! checks it and only then answers with its own; the client checks that. A
//! failure closes the connection without an answer (code 2, 3 or 4).

use std::collections::HashSet;
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{EndpointId, PublicKey, SecretKey, Signature};
use serde::Serialize;
use serde_json::Value;

use crate::cert::{self, Authorities, CertError, CertPayload, Role, Verifier, cert_key};
use crate::error::{EngineError, Result, code};
use crate::gate::close;
use crate::util::{b64url, b64url_decode};

/// The whole exchange, from the handshake to the verified peer.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
/// A `path.cert` message is at most this long.
pub const CERT_MESSAGE_MAX: usize = 16 * 1024;
/// What a `bind` signs, before the role.
pub const BIND_PREFIX: &[u8] = b"cavcode-local/1 bind ";
/// The TLS exporter label of the bind (RFC 8446 §7.5; empty context).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-cavcode-local/1";
pub const EXPORTER_LEN: usize = 32;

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
    /// key = this device's key, not revoked) and keeps it.
    pub fn new(
        cert: &str,
        authorities: Authorities,
        revoked: HashSet<String>,
        discovery_key: Option<[u8; 32]>,
        role: Role,
        device: &EndpointId,
        now: i64,
    ) -> Result<Self> {
        let acct = cert::parse(cert)
            .map_err(|e| EngineError::new(code::CERT_INVALID, "own certificate refused").with_reason(e.as_str()))?
            .payload
            .acct;
        let verifier = Verifier { authorities: &authorities, acct: &acct, revoked: &revoked };
        let payload = verifier
            .verify_peer(cert, role, device, now)
            .map_err(|e| EngineError::new(code::CERT_INVALID, "own certificate refused").with_reason(e.as_str()))?;
        Ok(Self { cert: cert.to_owned(), payload, authorities, revoked, discovery_key })
    }

    pub fn verifier(&self) -> Verifier<'_> {
        Verifier { authorities: &self.authorities, acct: &self.payload.acct, revoked: &self.revoked }
    }
}

/// The QUIC close code for a refused certificate: 3 revoked, 4 expired (or
/// not yet valid), 2 anything else.
pub fn close_code(e: CertError) -> u32 {
    match e {
        CertError::Revoked => close::REVOKED,
        CertError::NotValidNow => close::EXPIRED,
        _ => close::CERTIFICATE,
    }
}

/// The `stream_closed` reason of a live session whose peer no longer passes.
pub fn close_reason(e: CertError) -> &'static str {
    match e {
        CertError::Revoked => "revoked",
        CertError::NotValidNow => "expired",
        _ => "certificate",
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

    /// The QUIC close code this failure ends the connection with.
    pub fn close_code(self) -> u32 {
        match self {
            ExchangeError::Cert(e) => close_code(e),
            ExchangeError::Timeout => close::TIMEOUT,
            _ => close::CERTIFICATE,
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

/// `"cavcode-local/1 bind " || role || 0x00 || X`.
pub fn bind_message(role: Role, exporter: &[u8; EXPORTER_LEN]) -> Vec<u8> {
    let mut m = Vec::with_capacity(BIND_PREFIX.len() + 7 + EXPORTER_LEN);
    m.extend_from_slice(BIND_PREFIX);
    m.extend_from_slice(role.as_str().as_bytes());
    m.push(0);
    m.extend_from_slice(exporter);
    m
}

/// The `bind` of `role` on the connection with exporter `X`, base64url.
pub fn sign_bind(device: &SecretKey, role: Role, exporter: &[u8; EXPORTER_LEN]) -> String {
    b64url(&device.sign(&bind_message(role, exporter)).to_bytes())
}

/// Checks a `bind` with the certificate's `key`.
pub fn verify_bind(key: &[u8; 32], role: Role, exporter: &[u8; EXPORTER_LEN], bind: &str) -> Result<(), CertError> {
    let sig: [u8; Signature::LENGTH] = b64url_decode(bind).and_then(|b| b.try_into().ok()).ok_or(CertError::BadBind)?;
    let key = PublicKey::from_bytes(key).map_err(|_| CertError::BadKey)?;
    key.verify(&bind_message(role, exporter), &Signature::from_bytes(&sig)).map_err(|_| CertError::BadBind)
}

/// X of this connection: `export_keying_material(32, "EXPORTER-cavcode-local/1", "")`.
pub fn exporter(conn: &Connection) -> Result<[u8; EXPORTER_LEN], ExchangeError> {
    let mut x = [0u8; EXPORTER_LEN];
    conn.export_keying_material(&mut x, EXPORTER_LABEL, b"").map_err(|_| ExchangeError::Protocol)?;
    Ok(x)
}

#[derive(Serialize)]
struct CertMessage<'a> {
    t: &'a str,
    v: u32,
    cert: &'a str,
    bind: &'a str,
}

/// The `path.cert` message of `role`, bound to the connection with exporter `X`.
pub fn cert_message(cert: &str, device: &SecretKey, role: Role, exporter: &[u8; EXPORTER_LEN]) -> Vec<u8> {
    let bind = sign_bind(device, role, exporter);
    serde_json::to_vec(&CertMessage { t: "path.cert", v: 1, cert, bind: &bind }).unwrap_or_default()
}

/// A peer that passed: its payload and certificate (kept to check it again
/// when the revocation list or this device's identity changes).
#[derive(Debug, Clone)]
pub struct Verified {
    pub payload: CertPayload,
    pub cert: String,
}

/// Checks a `path.cert` message from a peer in `role` on the connection with
/// exporter `X`: the certificate (§5.2), then its `bind`.
pub fn check_cert_message(
    verifier: &Verifier<'_>,
    message: &[u8],
    role: Role,
    exporter: &[u8; EXPORTER_LEN],
    now: i64,
) -> Result<Verified, ExchangeError> {
    let (cert, bind) = parse_cert_message(message)?;
    let payload = verifier.verify(&cert, role, now).map_err(ExchangeError::Cert)?;
    let key = cert_key(&payload).ok_or(ExchangeError::Cert(CertError::BadKey))?;
    verify_bind(&key, role, exporter, &bind).map_err(ExchangeError::Cert)?;
    Ok(Verified { payload, cert })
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

/// The certificate and bind of a `path.cert` message.
fn parse_cert_message(bytes: &[u8]) -> Result<(String, String), ExchangeError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| ExchangeError::Protocol)?;
    if v.get("t").and_then(Value::as_str) != Some("path.cert") || v.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(ExchangeError::Protocol);
    }
    let field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned).ok_or(ExchangeError::Protocol);
    Ok((field("cert")?, field("bind")?))
}

/// Host side: accept the stream, check the client's `path.cert`, and only
/// then answer with ours. `now` gives the wall clock at the moment of the
/// check.
pub async fn host_exchange(
    conn: &Connection,
    identity: &LocalIdentity,
    device: &SecretKey,
    now: impl Fn() -> i64,
) -> Result<(SendStream, RecvStream, Verified), ExchangeError> {
    let x = exporter(conn)?;
    let (mut send, mut recv) = conn.accept_bi().await.map_err(|_| ExchangeError::Io)?;
    let theirs = read_message(&mut recv, CERT_MESSAGE_MAX).await?;
    let peer = check_cert_message(&identity.verifier(), &theirs, Role::Client, &x, now())?;
    write_message(&mut send, &cert_message(&identity.cert, device, Role::Host, &x)).await?;
    Ok((send, recv, peer))
}

/// Client side: open the stream, send our `path.cert`, check the host's.
pub async fn client_exchange(
    conn: &Connection,
    identity: &LocalIdentity,
    device: &SecretKey,
    now: impl Fn() -> i64,
) -> Result<(SendStream, RecvStream, Verified), ExchangeError> {
    let x = exporter(conn)?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|_| ExchangeError::Io)?;
    write_message(&mut send, &cert_message(&identity.cert, device, Role::Client, &x)).await?;
    let theirs = read_message(&mut recv, CERT_MESSAGE_MAX).await?;
    let peer = check_cert_message(&identity.verifier(), &theirs, Role::Host, &x, now())?;
    Ok((send, recv, peer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::testing::TestCa;

    const X: [u8; 32] = [7u8; 32];

    #[test]
    fn cert_messages_round_trip() {
        let key = SecretKey::from_bytes(&[1u8; 32]);
        let m = cert_message("abc.def", &key, Role::Client, &X);
        let v: Value = serde_json::from_slice(&m).unwrap();
        assert_eq!(v["t"], "path.cert");
        assert_eq!(v["v"], 1);
        assert_eq!(v["cert"], "abc.def");
        let (cert, bind) = parse_cert_message(&m).unwrap();
        assert_eq!(cert, "abc.def");
        assert!(verify_bind(key.public().as_bytes(), Role::Client, &X, &bind).is_ok());
        assert_eq!(parse_cert_message(br#"{"t":"path.info","v":1}"#), Err(ExchangeError::Protocol));
        assert_eq!(
            parse_cert_message(br#"{"t":"path.cert","v":2,"cert":"x","bind":"y"}"#),
            Err(ExchangeError::Protocol)
        );
        // Without a bind: refused (a pre-bind peer).
        assert_eq!(parse_cert_message(br#"{"t":"path.cert","v":1,"cert":"x"}"#), Err(ExchangeError::Protocol));
        assert_eq!(parse_cert_message(b"[]"), Err(ExchangeError::Protocol));
    }

    #[test]
    fn binds_hold_only_for_their_key_role_and_connection() {
        let key = SecretKey::from_bytes(&[2u8; 32]);
        let other = SecretKey::from_bytes(&[3u8; 32]);
        let bind = sign_bind(&key, Role::Host, &X);
        let pk = *key.public().as_bytes();
        assert_eq!(verify_bind(&pk, Role::Host, &X, &bind), Ok(()));
        assert_eq!(verify_bind(&pk, Role::Client, &X, &bind), Err(CertError::BadBind));
        assert_eq!(verify_bind(&pk, Role::Host, &[8u8; 32], &bind), Err(CertError::BadBind));
        assert_eq!(verify_bind(other.public().as_bytes(), Role::Host, &X, &bind), Err(CertError::BadBind));
        assert_eq!(verify_bind(&pk, Role::Host, &X, "short"), Err(CertError::BadBind));
        let mut msg = BIND_PREFIX.to_vec();
        msg.extend_from_slice(b"host\0");
        msg.extend_from_slice(&X);
        assert_eq!(bind_message(Role::Host, &X), msg);
    }

    #[test]
    fn a_whole_message_needs_a_valid_certificate_and_its_bind() {
        let ca = TestCa::new("ca1");
        let device = SecretKey::from_bytes(&[4u8; 32]);
        let thief = SecretKey::from_bytes(&[5u8; 32]);
        let now = 1_766_100_000;
        let cert = ca.issue("acct_a", "s1", Role::Client, &device.public(), now, now + 3600);
        let auth = ca.authorities();
        let none = HashSet::new();
        let v = Verifier { authorities: &auth, acct: "acct_a", revoked: &none };
        let good = cert_message(&cert, &device, Role::Client, &X);
        assert_eq!(check_cert_message(&v, &good, Role::Client, &X, now).unwrap().payload.sid, "s1");
        // Replayed on another connection, or bound by someone without the device key.
        let e = check_cert_message(&v, &good, Role::Client, &[0u8; 32], now).unwrap_err();
        assert_eq!(e, ExchangeError::Cert(CertError::BadBind));
        let stolen = cert_message(&cert, &thief, Role::Client, &X);
        assert_eq!(check_cert_message(&v, &stolen, Role::Client, &X, now).unwrap_err().reason(), "bad_bind");
        // The certificate is checked first.
        let late = check_cert_message(&v, &good, Role::Client, &X, now + 3601).unwrap_err();
        assert_eq!((late.reason(), late.close_code()), ("not_valid_now", close::EXPIRED));
        let revoked: HashSet<String> = ["s1".to_owned()].into();
        let rv = Verifier { authorities: &auth, acct: "acct_a", revoked: &revoked };
        let e = check_cert_message(&rv, &good, Role::Client, &X, now).unwrap_err();
        assert_eq!((e.reason(), e.close_code()), ("revoked", close::REVOKED));
        assert_eq!(ExchangeError::Cert(CertError::WrongAccount).close_code(), close::CERTIFICATE);
    }
}
