//! DNS-SD record cryptography (DIRECT.md §5.3): the hourly instance name and
//! the encrypted TXT field `n`. Pure.

use std::collections::HashMap;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::{hkdf, hmac};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util::{b64url, b64url_decode, hex};

/// The service type, in `local.`.
pub const SERVICE_TYPE: &str = "_cavcode._udp.local.";
pub const NAME_INFO: &[u8] = b"cavcode-discovery/1 name";
pub const MAX_NAME_CHARS: usize = 60;
pub const NONCE_LEN: usize = 12;
/// Characters of `n` per TXT string (keys `n`, `n1`, `n2`, `n3`), so that the
/// key, `=` and the chunk stay within DNS-SD's 255 bytes per string.
pub const TXT_CHUNK: usize = 250;
pub const MAX_TXT_CHUNKS: usize = 4;
const MAX_DEV_CHARS: usize = 256;
const INSTANCE_PREFIX: &str = "cc-";
const TAG_LEN: usize = 32;

/// `floor(unix seconds / 3600)`.
pub fn epoch(unix: i64) -> i64 {
    unix.div_euclid(3600)
}

/// `"cc-"` and the first 16 hex digits of
/// `HMAC-SHA256(discovery_key, "cavcode-discovery/1|" || epoch)`.
pub fn instance_name(discovery_key: &[u8; 32], epoch: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, discovery_key);
    let tag = hmac::sign(&key, format!("cavcode-discovery/1|{epoch}").as_bytes());
    format!("{INSTANCE_PREFIX}{}", hex(&tag.as_ref()[..8]))
}

/// The epoch among `now − 1`, `now`, `now + 1` whose instance name is
/// `instance` (case-insensitive), if any.
pub fn match_epoch(discovery_key: &[u8; 32], instance: &str, now_epoch: i64) -> Option<i64> {
    [now_epoch, now_epoch - 1, now_epoch + 1]
        .into_iter()
        .find(|e| instance_name(discovery_key, *e).eq_ignore_ascii_case(instance))
}

/// `HKDF-SHA256(ikm = discovery_key, salt = epoch (decimal ASCII), info = "cavcode-discovery/1 name", L = 32)`.
pub fn name_key(discovery_key: &[u8; 32], epoch: i64) -> [u8; 32] {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, epoch.to_string().as_bytes());
    let prk = salt.extract(discovery_key);
    let mut out = [0u8; 32];
    // L = 32 is the digest length: expand and fill cannot fail.
    if let Ok(okm) = prk.expand(&[NAME_INFO], hkdf::HKDF_SHA256) {
        let _ = okm.fill(&mut out);
    }
    out
}

/// What the TXT record carries, encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub name: String,
    pub dev: String,
    pub endpoint_id: String,
}

impl Record {
    pub fn is_valid(&self) -> bool {
        self.name.chars().count() <= MAX_NAME_CHARS
            && !self.dev.is_empty()
            && self.dev.chars().count() <= MAX_DEV_CHARS
            && self.endpoint_id.len() == TAG_LEN * 2
            && self.endpoint_id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    }

    /// Cuts the name to at most 60 characters, at a character boundary.
    pub fn fit(mut self) -> Self {
        if self.name.chars().count() > MAX_NAME_CHARS {
            self.name = self.name.chars().take(MAX_NAME_CHARS).collect();
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryError;

fn aead(key: &[u8; 32]) -> LessSafeKey {
    // A 32-byte key is always a valid AES-256 key.
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("32-byte AES-256 key"))
}

/// `n` = base64url of `nonce || AES-256-GCM(key, nonce, aad = none, JSON of record)`.
pub fn seal(
    discovery_key: &[u8; 32],
    epoch: i64,
    nonce: [u8; NONCE_LEN],
    record: &Record,
) -> Result<String, DiscoveryError> {
    if !record.is_valid() {
        return Err(DiscoveryError);
    }
    let mut buf = serde_json::to_vec(record).map_err(|_| DiscoveryError)?;
    aead(&name_key(discovery_key, epoch))
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf)
        .map_err(|_| DiscoveryError)?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&buf);
    let n = b64url(&out);
    if n.len() > MAX_TXT_CHUNKS * TXT_CHUNK {
        return Err(DiscoveryError);
    }
    Ok(n)
}

/// Decrypts `n` without interpreting the plaintext.
pub fn open_raw(discovery_key: &[u8; 32], epoch: i64, n: &str) -> Result<Vec<u8>, DiscoveryError> {
    if n.len() > MAX_TXT_CHUNKS * TXT_CHUNK {
        return Err(DiscoveryError);
    }
    let raw = b64url_decode(n).ok_or(DiscoveryError)?;
    if raw.len() < NONCE_LEN + AES_256_GCM.tag_len() {
        return Err(DiscoveryError);
    }
    let nonce: [u8; NONCE_LEN] = raw[..NONCE_LEN].try_into().map_err(|_| DiscoveryError)?;
    let mut buf = raw[NONCE_LEN..].to_vec();
    let plain = aead(&name_key(discovery_key, epoch))
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf)
        .map_err(|_| DiscoveryError)?;
    Ok(plain.to_vec())
}

/// Decrypts and validates `n`.
pub fn open(discovery_key: &[u8; 32], epoch: i64, n: &str) -> Result<Record, DiscoveryError> {
    let plain = open_raw(discovery_key, epoch, n)?;
    let value: Value = serde_json::from_slice(&plain).map_err(|_| DiscoveryError)?;
    if !value.is_object() {
        return Err(DiscoveryError);
    }
    let record: Record = serde_json::from_value(value).map_err(|_| DiscoveryError)?;
    if !record.is_valid() {
        return Err(DiscoveryError);
    }
    Ok(record)
}

fn txt_key(i: usize) -> String {
    if i == 0 { "n".to_owned() } else { format!("n{i}") }
}

/// The TXT strings that carry `n`: `v=1`, then `n` in pieces of at most 250
/// characters under `n`, `n1`, `n2`, `n3`.
pub fn txt(n: &str) -> Vec<(String, String)> {
    let mut out = vec![("v".to_owned(), "1".to_owned())];
    let mut rest = n;
    let mut i = 0;
    while !rest.is_empty() {
        let c = rest.len().min(TXT_CHUNK);
        out.push((txt_key(i), rest[..c].to_owned()));
        rest = &rest[c..];
        i += 1;
    }
    out
}

/// Reads `n` back from a TXT record: `v` is 1, `n` is required, `n1`… follow
/// while present, every piece but the last has exactly 250 characters.
pub fn join_txt(txt: &HashMap<String, String>) -> Result<String, DiscoveryError> {
    if txt.get("v").map(String::as_str) != Some("1") {
        return Err(DiscoveryError);
    }
    let mut out = String::new();
    for i in 0..MAX_TXT_CHUNKS {
        let Some(c) = txt.get(&txt_key(i)) else {
            if i == 0 {
                return Err(DiscoveryError);
            }
            break;
        };
        if c.is_empty() || c.len() > TXT_CHUNK || out.len() != i * TXT_CHUNK {
            return Err(DiscoveryError);
        }
        out.push_str(c);
    }
    if txt.contains_key(&txt_key(MAX_TXT_CHUNKS)) {
        return Err(DiscoveryError);
    }
    Ok(out)
}

/// TXT strings as DNS-SD gives them (`"k=v"`) into a map; the first of a
/// repeated key wins (RFC 6763 §6.4).
pub fn txt_map<'a>(strings: impl IntoIterator<Item = &'a str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for s in strings.into_iter().take(16) {
        let (k, v) = s.split_once('=').unwrap_or((s, ""));
        map.entry(k.to_ascii_lowercase()).or_insert_with(|| v.to_owned());
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [9u8; 32];

    fn record(name: &str) -> Record {
        Record { name: name.into(), dev: "dev_1".into(), endpoint_id: "ab".repeat(32) }
    }

    #[test]
    fn epoch_floors() {
        assert_eq!(epoch(0), 0);
        assert_eq!(epoch(3599), 0);
        assert_eq!(epoch(3600), 1);
        assert_eq!(epoch(-1), -1);
        assert_eq!(epoch(1_766_101_234), 490_583);
    }

    #[test]
    fn names_rotate_and_match_neighbouring_epochs() {
        let a = instance_name(&KEY, 100);
        assert!(a.starts_with("cc-") && a.len() == 19);
        assert_ne!(a, instance_name(&KEY, 101));
        assert_ne!(a, instance_name(&[8u8; 32], 100));
        assert_eq!(match_epoch(&KEY, &a, 100), Some(100));
        assert_eq!(match_epoch(&KEY, &a, 101), Some(100));
        assert_eq!(match_epoch(&KEY, &a.to_uppercase(), 99), Some(100));
        assert_eq!(match_epoch(&KEY, &a, 102), None);
        assert_eq!(match_epoch(&[8u8; 32], &a, 100), None);
    }

    #[test]
    fn seal_open_round_trip_and_wrong_key_or_epoch_fail() {
        let r = record("MacBook de Ana");
        let n = seal(&KEY, 7, [1u8; 12], &r).unwrap();
        assert_eq!(open(&KEY, 7, &n).unwrap(), r);
        assert!(open(&KEY, 8, &n).is_err());
        assert!(open(&[8u8; 32], 7, &n).is_err());
        let mut bad = n.into_bytes();
        let last = bad.len() - 2;
        bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
        assert!(open(&KEY, 7, std::str::from_utf8(&bad).unwrap()).is_err());
    }

    #[test]
    fn invalid_records_are_refused() {
        assert!(seal(&KEY, 7, [1u8; 12], &record(&"x".repeat(61))).is_err());
        let mut r = record("a");
        r.endpoint_id = "AB".repeat(32);
        assert!(seal(&KEY, 7, [1u8; 12], &r).is_err());
        let fitted = record(&"ñ".repeat(70)).fit();
        assert_eq!(fitted.name.chars().count(), 60);
    }

    #[test]
    fn txt_chunks_round_trip() {
        let n = "x".repeat(600);
        let t = txt(&n);
        assert_eq!(t[0], ("v".into(), "1".into()));
        assert_eq!(t.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["v", "n", "n1", "n2"]);
        let map: HashMap<String, String> = t.into_iter().collect();
        assert_eq!(join_txt(&map).unwrap(), n);

        let mut bad = map.clone();
        bad.insert("v".into(), "2".into());
        assert!(join_txt(&bad).is_err());
        let mut bad = map.clone();
        bad.insert("n".into(), "short".into());
        assert!(join_txt(&bad).is_err());
        let mut bad = map;
        bad.insert("n4".into(), "x".into());
        assert!(join_txt(&bad).is_err());
        let strings = ["v=1", "N=abc", "n=ignored"];
        assert_eq!(join_txt(&txt_map(strings)).unwrap(), "abc");
    }
}
