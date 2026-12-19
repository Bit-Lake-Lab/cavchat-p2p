//! The cross-language vectors of DIRECT.md §7 (`tests/vectors/direct-vectors.json`,
//! a copy of `docs/direct-vectors.json` in cavchat-cloud, computed by the Go
//! reference `backend/internal/directcrypto`): certificate checks and
//! discovery records, plus the engine end to end with the vectors' device
//! keys and certificates.

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::json;

use super::*;
use crate::cert::{Authorities, Authority, Role, Verifier, key_b64, proof_input};
use crate::clock::ManualClock;
use crate::discovery::crypto;
use crate::util::{b64url, hex, hex_decode};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../../tests/vectors/direct-vectors.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn authorities(v: &Value) -> Authorities {
    let a = &v["certificates"]["authority"];
    Authorities::new(vec![Authority::new(s(&a["kid"]), s(&a["public_key"])).unwrap()]).unwrap()
}

#[test]
fn certificate_checks() {
    let v = vectors();
    let auth = authorities(&v);
    let checks = v["certificates"]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 14);
    for c in checks {
        let revoked: HashSet<String> = c["revoked"].as_array().unwrap().iter().map(|r| s(r).to_owned()).collect();
        let verifier = Verifier { authorities: &auth, acct: s(&c["acct"]), revoked: &revoked };
        let role = Role::parse(s(&c["role"])).unwrap();
        let got = verifier.verify(s(&c["certificate"]), role, c["now"].as_i64().unwrap());
        assert_eq!(got.is_ok(), c["valid"].as_bool().unwrap(), "{}: {got:?}", s(&c["description"]));
    }
}

#[test]
fn issued_certificates_and_proofs() {
    let v = vectors();
    let c = &v["certificates"];
    let auth = authorities(&v);
    let none = HashSet::new();
    let verifier = Verifier { authorities: &auth, acct: s(&c["acct"]), revoked: &none };
    for (req, cert) in c["requests"].as_array().unwrap().iter().zip(c["certificates"].as_array().unwrap()) {
        let role = Role::parse(s(&req["role"])).unwrap();
        // The device key: the endpoint id is the hex, the certificate the base64url, of one key.
        let seed: [u8; 32] = hex_decode(s(&req["device_seed_hex"])).unwrap().try_into().unwrap();
        let key = iroh::SecretKey::from_bytes(&seed);
        let id = key.public();
        assert_eq!(id.to_string(), s(&req["public_key_hex"]));
        assert_eq!(key_b64(&id), s(&req["public_key"]));
        // The proof of possession the engine signs (`cert_proof`).
        let input = proof_input(s(&req["session_id"]), role, &key_b64(&id));
        assert_eq!(input, s(&req["proof_input"]));
        assert_eq!(b64url(&key.sign(input.as_bytes()).to_bytes()), s(&req["proof"]));
        // The certificate: parts, payload and signature.
        let text = s(&cert["certificate"]);
        let parsed = crate::cert::parse(text).unwrap();
        assert_eq!(parsed.signing_input, s(&cert["signing_input"]));
        assert_eq!(b64url(s(&cert["payload_json"]).as_bytes()), s(&cert["payload"]));
        assert_eq!(hex(&parsed.signature), s(&cert["signature_hex"]));
        let p = parsed.payload;
        let now = p.iat;
        let checked = verifier.verify_peer(text, role, &id, now).unwrap();
        assert_eq!(checked.sid, s(&req["session_id"]));
        assert_eq!(checked.dev, s(&req["device_id"]));
        assert_eq!(checked.exp - checked.iat, 7 * 24 * 3600);
        // Bound to that key and no other.
        let other = iroh::SecretKey::from_bytes(&[1u8; 32]).public();
        assert_eq!(verifier.verify_peer(text, role, &other, now).unwrap_err().as_str(), "wrong_key");
    }
}

#[test]
fn discovery_names_records_and_fitting() {
    let v = vectors();
    let d = &v["discovery"];
    assert_eq!(format!("{}.local.", s(&d["service"])), crypto::SERVICE_TYPE);
    let key: [u8; 32] = hex_decode(s(&d["discovery_key_hex"])).unwrap().try_into().unwrap();
    let now = d["now"].as_i64().unwrap();
    for n in d["names"].as_array().unwrap() {
        let epoch = n["epoch"].as_i64().unwrap();
        assert_eq!(crypto::instance_name(&key, epoch), s(&n["instance"]));
        assert_eq!(crypto::match_epoch(&key, s(&n["instance"]), crypto::epoch(now)), Some(epoch));
    }
    let records = d["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    for r in records {
        let epoch = r["epoch"].as_i64().unwrap();
        assert_eq!(hex(&crypto::name_key(&key, epoch)), s(&r["key_hex"]));
        let record: crypto::Record = serde_json::from_str(s(&r["plaintext"])).unwrap();
        let nonce: [u8; 12] = hex_decode(s(&r["nonce_hex"])).unwrap().try_into().unwrap();
        assert_eq!(crypto::seal(&key, epoch, nonce, &record).unwrap(), s(&r["n"]));
        let txt: Vec<String> = crypto::txt(s(&r["n"])).into_iter().map(|(k, v)| format!("{k}={v}")).collect();
        let expected: Vec<&str> = r["txt"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(txt, expected);
        let joined = crypto::join_txt(&crypto::txt_map(expected.iter().copied())).unwrap();
        assert_eq!(joined, s(&r["n"]));
        assert_eq!(crypto::open(&key, epoch, &joined).unwrap(), record);
        assert_eq!(crypto::open_raw(&key, epoch, &joined).unwrap(), s(&r["plaintext"]).as_bytes());
    }
    for f in d["fit"].as_array().unwrap() {
        let r = crypto::Record { name: s(&f["name"]).into(), dev: "d".into(), endpoint_id: "0".repeat(64) };
        assert_eq!(r.fit().name, s(&f["fitted"]));
    }
}

/// The two devices of the vectors run a local session with the Go
/// authority's certificates, and the client finds the host's records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn engines_with_the_vector_devices() {
    let v = vectors();
    let c = &v["certificates"];
    let auth = json!([{ "kid": c["authority"]["kid"], "public_key": c["authority"]["public_key"] }]);
    let req = |i: usize| &c["requests"][i];
    let seed = |i: usize| b64url(&hex_decode(s(&req(i)["device_seed_hex"])).unwrap());
    // Both certificates are valid an hour after the host's iat; discovery's
    // `now` is within that hour.
    let now = v["discovery"]["now"].as_i64().unwrap();
    let clock = Arc::new(ManualClock::new(now));
    let host = Dev::start_with("host", Net::Loopback, json!({ "secret_key": seed(0) }), clock.clone()).await;
    let client = Dev::start_with("client", Net::Loopback, json!({ "secret_key": seed(1) }), clock.clone()).await;
    assert_eq!(host.id, s(&req(0)["public_key_hex"]));
    assert_eq!(client.id, s(&req(1)["public_key_hex"]));

    // cert_proof signs exactly the vectors' proofs.
    let p = host.ok("cert_proof", json!({ "session_id": req(0)["session_id"] })).await;
    assert_eq!(p["proof"], req(0)["proof"]);
    assert_eq!(p["public_key"], req(0)["public_key"]);
    let p = client.ok("cert_proof", json!({ "session_id": req(1)["session_id"] })).await;
    assert_eq!(p["proof"], req(1)["proof"]);

    let dk = s(&c["discovery_key"]);
    let h = host
        .ok(
            "local_config",
            json!({ "certificate": c["certificates"][0]["certificate"], "authorities": auth, "discovery_key": dk }),
        )
        .await;
    assert_eq!(h["acct"], c["acct"]);
    client
        .ok(
            "local_config",
            json!({ "certificate": c["certificates"][1]["certificate"], "authorities": auth, "discovery_key": dk }),
        )
        .await;

    let r = client.ok("dial_local", json!({ "endpoint_id": host.id, "addrs": [host.loopback()] })).await;
    assert_eq!(r["peer"]["sid"], req(0)["session_id"]);
    let opened = host.event(kind("stream_opened")).await;
    assert_eq!(opened.json["peer"]["dev"], req(1)["device_id"]);

    // The vectors' records, handed in as an iOS NWBrowser would.
    let d = &v["discovery"];
    for (i, rec) in d["records"].as_array().unwrap().iter().enumerate() {
        let epoch = rec["epoch"].as_i64().unwrap();
        let instance = d["names"].as_array().unwrap().iter().find(|n| n["epoch"] == epoch).unwrap()["instance"].clone();
        let found = client
            .ok(
                "discovery_feed",
                json!({ "instance": instance, "txt": rec["txt"], "addrs": ["192.168.0.62"], "port": 51820 }),
            )
            .await;
        let record: Value = serde_json::from_str(s(&rec["plaintext"])).unwrap();
        assert_eq!(found["found"]["endpoint_id"], record["endpoint_id"]);
        assert_eq!(found["found"]["name"], record["name"]);
        assert_eq!(found["found"]["addrs"], json!(["192.168.0.62:51820"]));
        if i == 0 {
            let ev = client.event(kind("peer_found")).await;
            assert_eq!(ev.json["endpoint_id"], record["endpoint_id"]);
        }
    }
    // A broken split record is ignored.
    let rec = &d["records"][1];
    let broken: Vec<&str> = rec["txt"].as_array().unwrap().iter().map(s).filter(|t| !t.starts_with("n1=")).collect();
    let instance = &d["names"][1]["instance"];
    let found = client
        .ok("discovery_feed", json!({ "instance": instance, "txt": broken, "addrs": ["192.168.0.62"], "port": 1 }))
        .await;
    assert!(found["found"].is_null());
    assert_eq!(client.ok("discovered", json!({})).await["peers"].as_array().unwrap().len(), 1);
    client.ok("discovery_lost", json!({ "instance": instance })).await;
    assert_eq!(client.event(kind("peer_lost")).await.json["endpoint_id"], host.id);
}
