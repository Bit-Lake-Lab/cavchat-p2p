//! The cross-language vectors of DIRECT.md §7 (`tests/vectors/direct-vectors.json`,
//! a copy of `docs/direct-vectors.json` in cavchat-cloud, computed by the Go
//! reference `backend/internal/directcrypto`): certificate checks, discovery
//! records and their reads, local binds and `path.cert` checks, private
//! addresses; the bind over a real TLS exporter; and the engine end to end
//! with the vectors' device keys and certificates.

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::json;

use super::*;
use crate::cert::{Authorities, Authority, Role, Verifier, key_b64, proof_input};
use crate::clock::ManualClock;
use crate::discovery::crypto;
use crate::local;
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
fn discovery_names_records_reads_and_fitting() {
    let v = vectors();
    let d = &v["discovery"];
    assert_eq!(format!("{}.local.", s(&d["service"])), crypto::SERVICE_TYPE);
    // Names are random: the vectors give their form only.
    assert_eq!(s(&d["name_pattern"]), "^cc-[0-9a-f]{16}$");
    for _ in 0..8 {
        assert!(crypto::is_name(&crypto::random_name().unwrap()));
    }
    assert_eq!(d["max_records"].as_u64().unwrap() as usize, crypto::MAX_RECORDS);
    let key: [u8; 32] = hex_decode(s(&d["discovery_key_hex"])).unwrap().try_into().unwrap();
    let records = d["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    for r in records {
        let epoch = r["epoch"].as_i64().unwrap();
        assert_eq!(s(&r["salt_hex"]), hex(epoch.to_string().as_bytes()));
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
    let reads = d["reads"].as_array().unwrap();
    assert_eq!(reads.len(), 8);
    for rd in reads {
        let what = s(&rd["description"]);
        let rkey: [u8; 32] = hex_decode(s(&rd["discovery_key_hex"])).unwrap().try_into().unwrap();
        let now_epoch = crypto::epoch(rd["reader_now"].as_i64().unwrap());
        assert_eq!(now_epoch, rd["reader_epoch"].as_i64().unwrap(), "{what}");
        let tried: Vec<i64> = rd["tried_epochs"].as_array().unwrap().iter().map(|e| e.as_i64().unwrap()).collect();
        assert_eq!(tried, crypto::reader_epochs(now_epoch), "{what}");
        let keys: Vec<String> = tried.iter().map(|e| hex(&crypto::name_key(&rkey, *e))).collect();
        let expected: Vec<&str> = rd["tried_keys_hex"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(keys, expected, "{what}");
        let rec = &records[rd["record"].as_u64().unwrap() as usize];
        let got = crypto::try_open(&rkey, now_epoch, s(&rec["n"]));
        assert_eq!(got.is_some(), rd["opens"].as_bool().unwrap(), "{what}");
        if let Some((epoch, _)) = got {
            assert_eq!(epoch, rd["opened_epoch"].as_i64().unwrap(), "{what}");
        }
    }
    for f in d["fit"].as_array().unwrap() {
        let r = crypto::Record { name: s(&f["name"]).into(), dev: "d".into(), endpoint_id: "0".repeat(64) };
        assert_eq!(r.fit().name, s(&f["fitted"]));
    }
}

fn exporter_of(v: &Value) -> [u8; 32] {
    hex_decode(s(v)).unwrap().try_into().unwrap()
}

#[test]
fn local_binds_and_path_certs() {
    let v = vectors();
    let lb = &v["local_bind"];
    assert_eq!(s(&lb["prefix"]).as_bytes(), local::BIND_PREFIX);
    assert_eq!(s(&lb["exporter_label"]).as_bytes(), local::EXPORTER_LABEL);
    assert_eq!(s(&lb["exporter_context_hex"]), "");
    assert_eq!(lb["exporter_length"].as_u64().unwrap() as usize, local::EXPORTER_LEN);
    let certs = v["certificates"]["certificates"].as_array().unwrap();
    for b in lb["binds"].as_array().unwrap() {
        let role = Role::parse(s(&b["role"])).unwrap();
        let seed: [u8; 32] = hex_decode(s(&b["device_seed_hex"])).unwrap().try_into().unwrap();
        let device = iroh::SecretKey::from_bytes(&seed);
        assert_eq!(device.public().to_string(), s(&b["public_key_hex"]));
        assert_eq!(key_b64(&device.public()), s(&b["public_key"]));
        let x = exporter_of(&b["exporter_hex"]);
        assert_eq!(hex(&local::bind_message(role, &x)), s(&b["message_hex"]));
        let bind = local::sign_bind(&device, role, &x);
        assert_eq!(bind, s(&b["bind"]));
        assert_eq!(hex(&crate::util::b64url_decode(&bind).unwrap()), s(&b["bind_hex"]));
        let cert = certs.iter().find(|c| c["role"] == b["role"]).unwrap();
        let msg = local::cert_message(s(&cert["certificate"]), &device, role, &x);
        assert_eq!(std::str::from_utf8(&msg).unwrap(), s(&b["path_cert"]), "{role:?}");
    }
    let checks = lb["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 5);
    for c in checks {
        let key: [u8; 32] = crate::util::b64url_decode(s(&c["public_key"])).unwrap().try_into().unwrap();
        let role = Role::parse(s(&c["role"])).unwrap();
        let got = local::verify_bind(&key, role, &exporter_of(&c["exporter_hex"]), s(&c["bind"]));
        assert_eq!(got.is_ok(), c["valid"].as_bool().unwrap(), "{}: {got:?}", s(&c["description"]));
    }
    let auth = authorities(&v);
    let none = HashSet::new();
    let checks = lb["path_cert_checks"].as_array().unwrap();
    assert_eq!(checks.len(), 7);
    for c in checks {
        let verifier = Verifier { authorities: &auth, acct: s(&c["acct"]), revoked: &none };
        let role = Role::parse(s(&c["role"])).unwrap();
        let got = local::check_cert_message(
            &verifier,
            s(&c["path_cert"]).as_bytes(),
            role,
            &exporter_of(&c["exporter_hex"]),
            c["now"].as_i64().unwrap(),
        );
        assert_eq!(got.is_ok(), c["valid"].as_bool().unwrap(), "{}: {got:?}", s(&c["description"]));
    }
}

#[test]
fn private_addresses() {
    let v = vectors();
    let cases = v["private_addresses"].as_array().unwrap();
    assert_eq!(cases.len(), 32);
    for c in cases {
        let ip: std::net::IpAddr = s(&c["addr"]).parse().unwrap();
        let private = crate::path::classify(ip) == crate::path::Network::Private;
        assert_eq!(private, c["private"].as_bool().unwrap(), "{ip}");
        // The same rule admits a local connection from that address.
        let sa = std::net::SocketAddr::new(ip, 4433);
        assert_eq!(crate::admission::is_private(&iroh::endpoint::IncomingAddr::Ip(sa)), private, "{ip}");
    }
}

/// X has no vector: it comes from each side's TLS. Two endpoints on
/// loopback get the same exporter, and the vector devices' `path.cert`s
/// bound to it verify, there and nowhere else (Go: `TestPathCertOverTLS`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_certs_bind_to_a_real_connection() {
    use iroh::endpoint::presets;
    use iroh::{Endpoint, EndpointAddr, RelayMode, TransportAddr};

    let v = vectors();
    let c = &v["certificates"];
    let seed = |i: usize| -> iroh::SecretKey {
        iroh::SecretKey::from_bytes(&hex_decode(s(&c["requests"][i]["device_seed_hex"])).unwrap().try_into().unwrap())
    };
    let (host_dev, client_dev) = (seed(0), seed(1));
    let cert = |i: usize| s(&c["certificates"][i]["certificate"]).to_owned();
    let now = v["local_bind"]["path_cert_checks"][0]["now"].as_i64().unwrap();
    let auth = authorities(&v);
    let none = HashSet::new();
    let verifier = Verifier { authorities: &auth, acct: s(&c["acct"]), revoked: &none };

    let server = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![crate::gate::ALPN_LOCAL.to_vec()])
        .bind()
        .await
        .unwrap();
    let dialer = Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled).bind().await.unwrap();
    let port = server.bound_sockets().iter().find(|s| s.is_ipv4()).unwrap().port();
    let addr = EndpointAddr::from_parts(server.id(), [TransportAddr::Ip(([127, 0, 0, 1], port).into())]);
    let accept = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await.unwrap().await.unwrap() }
    });
    let client_conn = dialer.connect(addr.clone(), crate::gate::ALPN_LOCAL).await.unwrap();
    let host_conn = accept.await.unwrap();
    let x_client = local::exporter(&client_conn).unwrap();
    let x_host = local::exporter(&host_conn).unwrap();
    assert_eq!(x_client, x_host, "both sides derive the same X");

    let from_client = local::cert_message(&cert(1), &client_dev, Role::Client, &x_client);
    let peer = local::check_cert_message(&verifier, &from_client, Role::Client, &x_host, now).unwrap();
    assert_eq!(peer.payload.sid, s(&c["requests"][1]["session_id"]));
    let from_host = local::cert_message(&cert(0), &host_dev, Role::Host, &x_host);
    let peer = local::check_cert_message(&verifier, &from_host, Role::Host, &x_client, now).unwrap();
    assert_eq!(peer.payload.sid, s(&c["requests"][0]["session_id"]));

    // Another connection has another X: the same messages do not verify there.
    let accept = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await.unwrap().await.unwrap() }
    });
    let other = dialer.connect(addr, crate::gate::ALPN_LOCAL).await.unwrap();
    let other_host = accept.await.unwrap();
    let x_other = local::exporter(&other_host).unwrap();
    assert_eq!(x_other, local::exporter(&other).unwrap());
    assert_ne!(x_other, x_host);
    let e = local::check_cert_message(&verifier, &from_client, Role::Client, &x_other, now).unwrap_err();
    assert_eq!(e.reason(), "bad_bind");
    dialer.close().await;
    server.close().await;
}

/// The two devices of the vectors run a local session with the Go
/// authority's certificates, and the client opens the vectors' records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn engines_with_the_vector_devices() {
    let v = vectors();
    let c = &v["certificates"];
    let auth = json!([{ "kid": c["authority"]["kid"], "public_key": c["authority"]["public_key"] }]);
    let req = |i: usize| &c["requests"][i];
    let seed = |i: usize| b64url(&hex_decode(s(&req(i)["device_seed_hex"])).unwrap());
    // Both certificates are valid at the bind checks' `now`, an hour after
    // the host's iat; the records open one epoch later.
    let now = v["local_bind"]["path_cert_checks"][0]["now"].as_i64().unwrap();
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

    let (local_id, port) = host.local_endpoint().await;
    let r = client.ok("dial_local", json!({ "endpoint_id": local_id, "addrs": [format!("127.0.0.1:{port}")] })).await;
    assert_eq!(r["peer"]["sid"], req(0)["session_id"]);
    let opened = host.event(kind("stream_opened")).await;
    assert_eq!(opened.json["peer"]["dev"], req(1)["device_id"]);

    // The vectors' records, handed in as an iOS NWBrowser would, under
    // names that mean nothing.
    let d = &v["discovery"];
    for (i, rec) in d["records"].as_array().unwrap().iter().enumerate() {
        let instance = format!("cc-{:016x}", i + 1);
        let found = client
            .ok(
                "discovery_feed",
                json!({ "instance": instance, "txt": rec["txt"], "addrs": ["192.168.0.62", "8.8.8.8"], "port": 51820 }),
            )
            .await;
        let record: Value = serde_json::from_str(s(&rec["plaintext"])).unwrap();
        assert_eq!(found["found"]["endpoint_id"], record["endpoint_id"]);
        assert_eq!(found["found"]["name"], record["name"]);
        // Public addresses are dropped.
        assert_eq!(found["found"]["addrs"], json!(["192.168.0.62:51820"]));
        if i == 0 {
            let ev = client.event(kind("peer_found")).await;
            assert_eq!(ev.json["endpoint_id"], record["endpoint_id"]);
        }
    }
    // A broken split record is ignored.
    let rec = &d["records"][1];
    let broken: Vec<&str> = rec["txt"].as_array().unwrap().iter().map(s).filter(|t| !t.starts_with("n1=")).collect();
    let found = client
        .ok(
            "discovery_feed",
            json!({ "instance": "cc-00000000000000ff", "txt": broken, "addrs": ["192.168.0.62"], "port": 1 }),
        )
        .await;
    assert!(found["found"].is_null());
    let peers = client.ok("discovered", json!({})).await["peers"].clone();
    assert_eq!(peers.as_array().unwrap().len(), 1);
    // Both records name one endpoint: it is lost when the last goes.
    client.ok("discovery_lost", json!({ "instance": "cc-0000000000000001" })).await;
    client.no_event(std::time::Duration::from_millis(200), kind("peer_lost")).await;
    client.ok("discovery_lost", json!({ "instance": "cc-0000000000000002" })).await;
    assert_eq!(client.event(kind("peer_lost")).await.json["endpoint_id"], peers[0]["endpoint_id"]);
}
