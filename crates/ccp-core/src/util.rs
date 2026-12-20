//! Small shared helpers: encodings, ids, constant-time comparison.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD, URL_SAFE_NO_PAD};
use iroh::EndpointId;

use crate::error::{EngineError, Result};

/// Unpadded base64url, strict: the wire form of binary values (DIRECT.md).
pub fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Strict unpadded base64url decoding (certificates, discovery records).
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// Lenient decoding of caller input: base64url or standard base64, with or
/// without padding.
pub fn b64_decode_lenient(s: &str) -> Option<Vec<u8>> {
    const LENIENT: GeneralPurposeConfig =
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
    const URL: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, LENIENT);
    const STD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT);
    URL.decode(s).or_else(|_| STD.decode(s)).ok()
}

/// Standard padded base64 (stream bytes in the sidecar).
pub fn b64std(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.as_bytes().chunks(2).map(|p| Some(nibble(p[0])? << 4 | nibble(p[1])?)).collect()
}

/// Constant-time equality of two byte strings (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// An endpoint id as iroh prints it: 64 lowercase hex digits.
pub fn parse_endpoint_id(s: &str) -> Result<EndpointId> {
    let ok = s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    let bytes = ok.then(|| hex_decode(s)).flatten().filter(|b| b.len() == 32);
    let bytes: [u8; 32] = bytes
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| EngineError::invalid("endpoint_id must be 64 lowercase hex digits"))?;
    EndpointId::from_bytes(&bytes).map_err(|_| EngineError::invalid("endpoint_id is not an Ed25519 public key"))
}

/// The short form used in logs (first 5 bytes, hex).
pub fn short(id: &EndpointId) -> String {
    id.fmt_short().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_endpoint_ids() {
        assert_eq!(hex(&[0, 1, 0xab, 0xff]), "0001abff");
        assert_eq!(hex_decode("0001ABff").unwrap(), vec![0, 1, 0xab, 0xff]);
        assert!(hex_decode("abc").is_none());
        let id = iroh::SecretKey::from_bytes(&[3u8; 32]).public();
        let text = id.to_string();
        assert_eq!(text.len(), 64);
        assert_eq!(parse_endpoint_id(&text).unwrap(), id);
        assert!(parse_endpoint_id(&text.to_uppercase()).is_err());
        assert!(parse_endpoint_id(&text[..62]).is_err());
    }

    #[test]
    fn lenient_base64_accepts_both_alphabets() {
        let data = [0xfbu8, 0xff, 0x01];
        assert_eq!(b64_decode_lenient(&b64url(&data)).unwrap(), data);
        assert_eq!(b64_decode_lenient(&b64std(&data)).unwrap(), data);
        assert!(b64url_decode("+/8B").is_none());
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
