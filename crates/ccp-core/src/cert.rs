//! Account certificates (DIRECT.md §5.2): parsing and the checks a device runs
//! on a peer's certificate before a local session.
//!
//! A certificate is `<payload>.<signature>`: the payload is unpadded base64url
//! of a JSON object, the signature ECDSA P-256 / SHA-256 by an account
//! authority over the ASCII of the payload part, as 64-byte `r||s`.
//!
//! Pure: the time is a parameter, the revocation list and the pinned
//! authorities are given by the caller.

use std::collections::HashSet;

use iroh::EndpointId;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{EngineError, Result};
use crate::util::{b64url, b64url_decode, ct_eq};

/// A certificate is accepted this many seconds before its `iat`.
pub const SKEW_SECS: i64 = 300;
/// Longest certificate accepted (they are about 450 characters).
pub const MAX_CERT_LEN: usize = 4096;
/// Pinned authorities at most.
pub const MAX_AUTHORITIES: usize = 8;
/// Revoked session ids kept at most.
pub const MAX_REVOKED: usize = 4096;

const P256_POINT: usize = 65;
const SIGNATURE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Host,
    Client,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Host => "host",
            Role::Client => "client",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "host" => Some(Role::Host),
            "client" => Some(Role::Client),
            _ => None,
        }
    }

    pub fn other(self) -> Self {
        match self {
            Role::Host => Role::Client,
            Role::Client => Role::Host,
        }
    }
}

/// The signed part of a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertPayload {
    pub v: i64,
    pub kid: String,
    pub acct: String,
    pub dev: String,
    pub sid: String,
    pub role: String,
    pub key: String,
    pub iat: i64,
    pub exp: i64,
}

/// Why a certificate was refused. The string form is the `reason` callers see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertError {
    Malformed,
    UnknownAuthority,
    BadSignature,
    Version,
    NotValidNow,
    WrongRole,
    WrongAccount,
    BadKey,
    WrongKey,
    Revoked,
    /// The `bind` of a local session does not verify with the certificate's
    /// key, role and this connection (DIRECT.md §5.4 step 4).
    BadBind,
}

impl CertError {
    pub fn as_str(self) -> &'static str {
        match self {
            CertError::Malformed => "malformed",
            CertError::UnknownAuthority => "unknown_authority",
            CertError::BadSignature => "bad_signature",
            CertError::Version => "version",
            CertError::NotValidNow => "not_valid_now",
            CertError::WrongRole => "wrong_role",
            CertError::WrongAccount => "wrong_account",
            CertError::BadKey => "bad_key",
            CertError::WrongKey => "wrong_key",
            CertError::Revoked => "revoked",
            CertError::BadBind => "bad_bind",
        }
    }
}

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One pinned authority: its `kid` and uncompressed P-256 point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    pub kid: String,
    point: Vec<u8>,
}

impl Authority {
    pub fn new(kid: &str, public_key_b64url: &str) -> Result<Self> {
        let point = b64url_decode(public_key_b64url)
            .filter(|p| p.len() == P256_POINT && p[0] == 0x04)
            .ok_or_else(|| EngineError::invalid("an authority public_key is a 65-byte P-256 point in base64url"))?;
        if kid.is_empty() || kid.len() > 64 {
            return Err(EngineError::invalid("an authority kid is 1 to 64 characters"));
        }
        Ok(Self { kid: kid.to_owned(), point })
    }
}

/// The authorities pinned by the caller's build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authorities(Vec<Authority>);

impl Authorities {
    pub fn new(list: Vec<Authority>) -> Result<Self> {
        if list.is_empty() || list.len() > MAX_AUTHORITIES {
            return Err(EngineError::invalid("authorities: 1 to 8 entries"));
        }
        Ok(Self(list))
    }

    /// From `[{"kid":"ca1","public_key":"…"}]`.
    pub fn from_json(v: &Value) -> Result<Self> {
        let list = v.as_array().ok_or_else(|| EngineError::invalid("authorities must be a list"))?;
        let mut out = Vec::with_capacity(list.len());
        for a in list {
            let kid = a.get("kid").and_then(Value::as_str).unwrap_or_default();
            let key = a.get("public_key").and_then(Value::as_str).unwrap_or_default();
            out.push(Authority::new(kid, key)?);
        }
        Self::new(out)
    }

    fn get(&self, kid: &str) -> Option<&Authority> {
        self.0.iter().find(|a| a.kid == kid)
    }
}

/// A certificate split into its parts, signature not yet checked.
#[derive(Debug, Clone)]
pub struct ParsedCert<'a> {
    pub payload: CertPayload,
    pub signing_input: &'a str,
    pub signature: [u8; SIGNATURE],
}

pub fn parse(cert: &str) -> Result<ParsedCert<'_>, CertError> {
    if cert.len() > MAX_CERT_LEN {
        return Err(CertError::Malformed);
    }
    let (payload, sig) = cert.split_once('.').ok_or(CertError::Malformed)?;
    if sig.contains('.') {
        return Err(CertError::Malformed);
    }
    let json = b64url_decode(payload).ok_or(CertError::Malformed)?;
    let signature: [u8; SIGNATURE] = b64url_decode(sig).and_then(|s| s.try_into().ok()).ok_or(CertError::Malformed)?;
    let payload: CertPayload = serde_json::from_slice(&json).map_err(|_| CertError::Malformed)?;
    Ok(ParsedCert { payload, signing_input: payload_part(cert), signature })
}

fn payload_part(cert: &str) -> &str {
    cert.split_once('.').map_or(cert, |(p, _)| p)
}

/// What a checker knows: the pinned authorities, its own `acct` and its
/// revocation list.
#[derive(Debug, Clone, Copy)]
pub struct Verifier<'a> {
    pub authorities: &'a Authorities,
    pub acct: &'a str,
    pub revoked: &'a HashSet<String>,
}

impl Verifier<'_> {
    /// Every check of §5.2 on the certificate itself (a local session also
    /// checks its `bind`, in `local.rs`): signature under the pinned authority of its `kid`, `v` is 1, now
    /// within `[iat − 5 min, exp]`, the expected role, the checker's `acct`,
    /// a 32-byte Ed25519 key, `sid` not revoked.
    pub fn verify(&self, cert: &str, role: Role, now: i64) -> Result<CertPayload, CertError> {
        let parsed = parse(cert)?;
        let ca = self.authorities.get(&parsed.payload.kid).ok_or(CertError::UnknownAuthority)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &ca.point)
            .verify(parsed.signing_input.as_bytes(), &parsed.signature)
            .map_err(|_| CertError::BadSignature)?;
        let p = parsed.payload;
        if p.v != 1 {
            return Err(CertError::Version);
        }
        if now < p.iat.saturating_sub(SKEW_SECS) || now > p.exp {
            return Err(CertError::NotValidNow);
        }
        if p.role != role.as_str() {
            return Err(CertError::WrongRole);
        }
        if self.acct.is_empty() || !ct_eq(p.acct.as_bytes(), self.acct.as_bytes()) {
            return Err(CertError::WrongAccount);
        }
        if cert_key(&p).is_none() {
            return Err(CertError::BadKey);
        }
        if self.revoked.contains(&p.sid) {
            return Err(CertError::Revoked);
        }
        Ok(p)
    }

    /// [`Verifier::verify`] plus `key` == `peer` (the device's own
    /// certificate against its device key).
    pub fn verify_peer(&self, cert: &str, role: Role, peer: &EndpointId, now: i64) -> Result<CertPayload, CertError> {
        let p = self.verify(cert, role, now)?;
        match cert_key(&p) {
            Some(k) if ct_eq(&k, peer.as_bytes()) => Ok(p),
            _ => Err(CertError::WrongKey),
        }
    }
}

/// The 32-byte key a payload names, if well formed.
pub fn cert_key(p: &CertPayload) -> Option<[u8; 32]> {
    b64url_decode(&p.key).and_then(|k| k.try_into().ok())
}

/// The base64url form of an endpoint key, as certificates carry it.
pub fn key_b64(id: &EndpointId) -> String {
    b64url(id.as_bytes())
}

/// What the proof of possession signs:
/// `"cavcode-cert/1|" || session id || "|" || role || "|" || public_key`.
pub fn proof_input(session_id: &str, role: Role, public_key_b64: &str) -> String {
    format!("cavcode-cert/1|{session_id}|{}|{public_key_b64}", role.as_str())
}

#[cfg(test)]
pub(crate) mod testing {
    //! A throwaway authority that issues certificates (tests only).
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;

    pub struct TestCa {
        pub kid: String,
        key: EcdsaKeyPair,
    }

    impl TestCa {
        pub fn new(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
            Self { kid: kid.to_owned(), key }
        }

        pub fn public_key(&self) -> String {
            b64url(self.key.public_key().as_ref())
        }

        pub fn authorities(&self) -> Authorities {
            Authorities::new(vec![Authority::new(&self.kid, &self.public_key()).unwrap()]).unwrap()
        }

        pub fn sign_payload(&self, payload: &CertPayload) -> String {
            let part = b64url(&serde_json::to_vec(payload).unwrap());
            let sig = self.key.sign(&SystemRandom::new(), part.as_bytes()).unwrap();
            format!("{part}.{}", b64url(sig.as_ref()))
        }

        #[allow(clippy::too_many_arguments)]
        pub fn issue(&self, acct: &str, sid: &str, role: Role, key: &EndpointId, iat: i64, exp: i64) -> String {
            self.sign_payload(&CertPayload {
                v: 1,
                kid: self.kid.clone(),
                acct: acct.to_owned(),
                dev: format!("dev_{sid}"),
                sid: sid.to_owned(),
                role: role.as_str().to_owned(),
                key: key_b64(key),
                iat,
                exp,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TestCa;
    use super::*;

    const NOW: i64 = 1_766_100_000;
    const WEEK: i64 = 7 * 24 * 3600;

    fn key(n: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[n; 32]).public()
    }

    #[test]
    fn valid_certificate_passes_every_check() {
        let ca = TestCa::new("ca1");
        let auth = ca.authorities();
        let revoked = HashSet::new();
        let v = Verifier { authorities: &auth, acct: "acct_a", revoked: &revoked };
        let cert = ca.issue("acct_a", "ses_1", Role::Client, &key(1), NOW, NOW + WEEK);
        let p = v.verify_peer(&cert, Role::Client, &key(1), NOW).unwrap();
        assert_eq!(p.sid, "ses_1");
        assert_eq!(v.verify_peer(&cert, Role::Client, &key(1), NOW - SKEW_SECS).unwrap().sid, "ses_1");
        assert!(v.verify_peer(&cert, Role::Client, &key(1), NOW + WEEK).is_ok());
    }

    #[test]
    fn every_failure_has_its_reason() {
        let ca = TestCa::new("ca1");
        let other_ca = TestCa::new("ca1");
        let auth = ca.authorities();
        let none = HashSet::new();
        let v = Verifier { authorities: &auth, acct: "acct_a", revoked: &none };
        let good = ca.issue("acct_a", "ses_1", Role::Client, &key(1), NOW, NOW + WEEK);
        let check = |cert: &str, role: Role, peer: u8, now: i64| v.verify_peer(cert, role, &key(peer), now);

        assert_eq!(check(&good, Role::Host, 1, NOW), Err(CertError::WrongRole));
        assert_eq!(check(&good, Role::Client, 2, NOW), Err(CertError::WrongKey));
        assert_eq!(check(&good, Role::Client, 1, NOW - SKEW_SECS - 1), Err(CertError::NotValidNow));
        assert_eq!(check(&good, Role::Client, 1, NOW + WEEK + 1), Err(CertError::NotValidNow));
        let other_acct = ca.issue("acct_b", "ses_1", Role::Client, &key(1), NOW, NOW + WEEK);
        assert_eq!(check(&other_acct, Role::Client, 1, NOW), Err(CertError::WrongAccount));
        let forged = other_ca.issue("acct_a", "ses_1", Role::Client, &key(1), NOW, NOW + WEEK);
        assert_eq!(check(&forged, Role::Client, 1, NOW), Err(CertError::BadSignature));
        let mut tampered = good.clone().into_bytes();
        tampered[10] ^= 1;
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(matches!(check(&tampered, Role::Client, 1, NOW), Err(CertError::BadSignature | CertError::Malformed)));
        let unknown = TestCa::new("ca2").issue("acct_a", "ses_1", Role::Client, &key(1), NOW, NOW + WEEK);
        assert_eq!(check(&unknown, Role::Client, 1, NOW), Err(CertError::UnknownAuthority));
        let mut p = parse(&good).unwrap().payload;
        p.v = 2;
        assert_eq!(check(&ca.sign_payload(&p), Role::Client, 1, NOW), Err(CertError::Version));
        let mut p = parse(&good).unwrap().payload;
        p.key.truncate(40);
        assert_eq!(check(&ca.sign_payload(&p), Role::Client, 1, NOW), Err(CertError::BadKey));
        assert_eq!(check("nodot", Role::Client, 1, NOW), Err(CertError::Malformed));
        assert_eq!(check("a.b.c", Role::Client, 1, NOW), Err(CertError::Malformed));

        let revoked: HashSet<String> = ["ses_x".to_string(), "ses_1".to_string()].into();
        let v = Verifier { authorities: &auth, acct: "acct_a", revoked: &revoked };
        assert_eq!(v.verify_peer(&good, Role::Client, &key(1), NOW), Err(CertError::Revoked));
        let v = Verifier { authorities: &auth, acct: "", revoked: &none };
        assert_eq!(v.verify_peer(&good, Role::Client, &key(1), NOW), Err(CertError::WrongAccount));
    }

    #[test]
    fn proof_input_layout() {
        assert_eq!(proof_input("ses_1", Role::Host, "AAAA"), "cavcode-cert/1|ses_1|host|AAAA");
    }

    #[test]
    fn production_authority_parses() {
        let ca1 = "BG46ZqI8a1XQtZyy5DHTMTAdogKoyMlXQfdNM_qOPH6Pxks_dFi2Gsp95_B17YIO8oIQtIvlXO7NiKHDrY98KDs";
        assert!(Authority::new("ca1", ca1).is_ok());
        assert!(Authority::new("ca1", &ca1[..40]).is_err());
    }
}
