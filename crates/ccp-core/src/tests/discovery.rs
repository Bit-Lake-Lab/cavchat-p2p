//! Discovery over real multicast DNS on this machine, and the whole offline
//! flow: find the host, open a local session with its record.

use std::time::Duration;

use serde_json::json;

use super::*;
use crate::cert::Role;
use crate::cert::testing::TestCa;
use crate::util::b64url;

const WEEK: i64 = 7 * 24 * 3600;

async fn configured(role: &str, ca: &TestCa, sid: &str, discovery_key: &str) -> Dev {
    let dev = Dev::start(role, Net::Loopback).await;
    let now = SystemClock.unix();
    let r = Role::parse(role).unwrap();
    let cert = ca.issue("acct_a", sid, r, &dev.id.parse().unwrap(), now - 10, now + WEEK);
    let auth = json!([{ "kid": ca.kid, "public_key": ca.public_key() }]);
    dev.ok("local_config", json!({ "certificate": cert, "authorities": auth, "discovery_key": discovery_key })).await;
    dev
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mdns_round_trip_then_local_session() {
    let ca = TestCa::new("ca1");
    let key = b64url(&rand_key());
    let host = configured("host", &ca, "ses_h", &key).await;
    let client = configured("client", &ca, "ses_c", &key).await;
    // A host of another account on the same network.
    let stranger = configured("host", &ca, "ses_x", &b64url(&rand_key())).await;
    assert_eq!(host.req("browse_start", json!({})).await["code"], "WRONG_ROLE");
    assert_eq!(client.req("advertise_start", json!({ "dev": "d" })).await["code"], "WRONG_ROLE");

    let (local_id, local_port) = host.local_endpoint().await;
    let adv = host.ok("advertise_start", json!({ "name": "Workstation de prueba", "dev": "dev_h" })).await;
    let instance = adv["instance"].as_str().unwrap().to_owned();
    assert!(crate::discovery::crypto::is_name(&instance), "{instance}");
    // The record points at the local endpoint, never the device key.
    assert_eq!(adv["port"], local_port);
    assert_eq!(adv["endpoint_id"], local_id);
    assert_ne!(local_id, host.id);
    let st = host.ok("status", json!({})).await;
    assert_eq!(st["advertising"], instance);
    let other = stranger.ok("advertise_start", json!({ "name": "Not yours", "dev": "dev_x" })).await;
    // Names are random per host: nothing links two hosts of one account or
    // of different ones.
    assert_ne!(other["instance"], instance);
    client.ok("browse_start", json!({})).await;

    let found = client.event_within(Duration::from_secs(20), |e| e.kind() == "peer_found").await;
    let found = found.expect("no peer_found over loopback mDNS (is multicast available here?)");
    assert_eq!(found.json["endpoint_id"], local_id);
    assert_eq!(found.json["name"], "Workstation de prueba");
    assert_eq!(found.json["dev"], "dev_h");
    let addrs = found.json["addrs"].clone();
    for a in addrs.as_array().unwrap() {
        let a: std::net::SocketAddr = a.as_str().unwrap().parse().unwrap();
        assert_eq!(a.port(), local_port);
        assert_eq!(crate::path::classify(a.ip()), crate::path::Network::Private, "{a}");
    }
    // The stranger's record never shows up.
    client
        .no_event(Duration::from_secs(2), |e| e.kind() == "peer_found" && e.json["endpoint_id"] == other["endpoint_id"])
        .await;

    // Offline flow: dial the host with the record's addresses.
    let r = client.ok("dial_local", json!({ "endpoint_id": found.json["endpoint_id"], "addrs": addrs })).await;
    assert_eq!(r["peer"]["dev"], format!("dev_{}", "ses_h"));
    host.event(kind("stream_opened")).await;

    host.ok("advertise_stop", json!({})).await;
    let lost = client.event_within(Duration::from_secs(20), |e| e.kind() == "peer_lost").await;
    assert_eq!(lost.expect("no peer_lost after the host stopped").json["endpoint_id"], local_id);
    client.ok("browse_stop", json!({})).await;
}

fn rand_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut k).unwrap();
    k
}
