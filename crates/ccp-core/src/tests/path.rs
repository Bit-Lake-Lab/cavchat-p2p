//! `cavcode/path/1`: allowlist in the handshake, streams, back-pressure,
//! path reporting.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use iroh::endpoint::{ConnectionError, presets};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr};
use serde_json::json;

use super::*;
use crate::clock::ManualClock;
use crate::gate::{ALPN_PATH, close};

async fn pair() -> (Dev, Dev) {
    (Dev::start("host", Net::Loopback).await, Dev::start("client", Net::Loopback).await)
}

async fn dial(client: &Dev, host: &Dev) -> Value {
    client.req("dial_path", json!({ "endpoint_id": host.id, "direct_addrs": [host.loopback()], "tag": "t1" })).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowlisted_dial_carries_bytes_both_ways() {
    let (host, client) = pair().await;
    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "offer-1", "channel": "ch_1" })).await;
    let r = dial(&client, &host).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["dialed"], true);
    assert_eq!(r["alpn"], "path");
    assert_eq!(r["path"], "direct");
    assert_eq!(r["network"], "private");
    let c = sid(&r);
    // The client's own stream_opened comes first in its stream lane, with the tag.
    let opened = client.event(stream_event("stream_opened", c)).await;
    assert_eq!(opened.json["tag"], "t1");

    // The host sees the stream once the client writes (QUIC opens streams lazily).
    client.write(c, b"CVP1\x03hello").await;
    let opened = host.event(kind("stream_opened")).await;
    assert_eq!(opened.json["endpoint_id"], client.id);
    assert_eq!(opened.json["dialed"], false);
    assert_eq!(opened.json["offers"], json!(["offer-1"]));
    let h = sid(&opened.json);
    assert_eq!(host.read(h, 10).await, b"CVP1\x03hello");

    host.write(h, b"pong").await;
    assert_eq!(client.read(c, 4).await, b"pong");

    // Finishing one side is seen as stream_end; closing ends both.
    client.ok("finish", json!({ "stream_id": c })).await;
    host.event(stream_event("stream_end", h)).await;
    host.ok("close", json!({ "stream_id": h, "code": 42 })).await;
    let closed = host.event(stream_event("stream_closed", h)).await;
    assert_eq!(closed.json["reason"], "closed");
    let closed = client.event(stream_event("stream_closed", c)).await;
    assert_eq!(closed.json["reason"], "peer_closed");
    assert_eq!(closed.json["code"], 42);
    assert_eq!(client.req("write", json!({ "stream_id": c, "data": "AA" })).await["code"], "NO_STREAM");
}

/// An entry for someone else, so the path endpoint keeps offering its ALPN
/// and a refusal happens in the gate.
async fn open_offer_for_a_stranger(host: &Dev) {
    let stranger = SecretKey::generate().public().to_string();
    host.ok("allow", json!({ "endpoint_id": stranger, "offer": "other", "expires_in_ms": 300_000 })).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoint_not_in_the_allowlist_is_refused_in_the_handshake() {
    let (host, client) = pair().await;
    open_offer_for_a_stranger(&host).await;
    let r = dial(&client, &host).await;
    // The handshake completes on the client's side before the host's hook
    // closes it, so the dial may still return; the stream dies either way.
    if r["ok"] == true {
        let c = sid(&r);
        let _ = client.engine.write(c, Bytes::from_static(b"x")).await;
        let closed = client.event(stream_event("stream_closed", c)).await;
        assert_eq!(closed.json["code"], close::NOT_ALLOWED);
    } else {
        assert_eq!(r["code"], "UNREACHABLE", "{r}");
    }
    let rejected = host.event(kind("rejected")).await;
    assert_eq!(rejected.json["endpoint_id"], client.id);
    assert_eq!(rejected.json["alpn"], "path");
    assert_eq!(rejected.json["reason"], "not_allowed");
    host.no_event(Duration::from_millis(500), kind("stream_opened")).await;
}

/// DIRECT.md §5.1: without an open offer the path endpoint offers no ALPN,
/// so a prober's handshake ends at ALPN negotiation, before the host's
/// certificate (its device key) is sent; open connections outlive the
/// change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_path_alpn_is_offered_only_while_an_offer_is_open() {
    let (host, client) = pair().await;
    let raw = raw_endpoint().await;
    let target: iroh::EndpointId = host.id.parse().unwrap();
    let addr = EndpointAddr::from_parts(target, [TransportAddr::Ip(host.loopback().parse().unwrap())]);
    // No offer: a TLS alert (no_application_protocol) while the server reads
    // the ClientHello. Had the server sent its certificate, the hook would
    // close with application code 1 instead.
    let e = raw.connect(addr.clone(), ALPN_PATH).await.expect_err("no offer is open");
    assert_eq!(transport_code(&e), Some(NO_ALPN), "{e:?}");
    host.no_event(Duration::from_millis(300), kind("rejected")).await;

    // An offer opens the protocol, for the allowlisted endpoint.
    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o1" })).await;
    let c = sid(&client.ok("dial_path", json!({ "endpoint_id": host.id, "direct_addrs": [host.loopback()] })).await);
    client.write(c, b"before").await;
    let h = sid(&host.event(kind("stream_opened")).await.json);
    assert_eq!(host.read(h, 6).await, b"before");

    // The offer is used: the protocol closes to new handshakes, the open
    // stream keeps going both ways.
    assert_eq!(host.ok("disallow", json!({ "offer": "o1" })).await["entries"], 0);
    let e = raw.connect(addr.clone(), ALPN_PATH).await.expect_err("the offer was used");
    assert_eq!(transport_code(&e), Some(NO_ALPN), "{e:?}");
    client.write(c, b"after").await;
    assert_eq!(host.read(h, 5).await, b"after");
    host.write(h, b"ok").await;
    assert_eq!(client.read(c, 2).await, b"ok");

    // Expiry closes it too.
    let clock = Arc::new(ManualClock::new(1_766_100_000));
    let h2 = Dev::start_with("host", Net::Loopback, json!({}), clock.clone()).await;
    h2.ok("allow", json!({ "endpoint_id": client.id, "offer": "o2", "expires_in_ms": 60_000 })).await;
    clock.advance(Duration::from_secs(61));
    let target2: iroh::EndpointId = h2.id.parse().unwrap();
    let addr2 = EndpointAddr::from_parts(target2, [TransportAddr::Ip(h2.loopback().parse().unwrap())]);
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        // Until the next sweep the hook refuses (the handshake may finish on
        // our side first); after it, the ALPN is gone.
        let r = raw.connect(addr2.clone(), ALPN_PATH).await;
        if matches!(&r, Err(e) if transport_code(e) == Some(NO_ALPN)) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the ALPN stayed after expiry: {:?}", r.err());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    raw.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entries_leave_on_expiry_and_on_disallow() {
    let clock = Arc::new(ManualClock::new(1_766_100_000));
    let host = Dev::start_with("host", Net::Loopback, json!({}), clock.clone()).await;
    let client = Dev::start("client", Net::Loopback).await;
    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o1", "expires_in_ms": 60_000 })).await;
    clock.advance(Duration::from_secs(61));
    open_offer_for_a_stranger(&host).await;
    let r = dial(&client, &host).await;
    if r["ok"] == true {
        client.event(stream_event("stream_closed", sid(&r))).await;
    }
    assert_eq!(host.event(kind("rejected")).await.json["reason"], "not_allowed");

    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o2", "channel": "ch_9" })).await;
    let removed = host.ok("disallow", json!({ "channel": "ch_9" })).await;
    assert_eq!(removed["removed"], 1);
    assert_eq!(removed["closed"], 0);
    let r = dial(&client, &host).await;
    if r["ok"] == true {
        client.event(stream_event("stream_closed", sid(&r))).await;
    }
    assert_eq!(host.event(kind("rejected")).await.json["reason"], "not_allowed");

    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o3" })).await;
    assert_eq!(host.ok("status", json!({})).await["allowlist"], 2);
    let r = dial(&client, &host).await;
    assert_eq!(r["ok"], true, "{r}");
    client.write(sid(&r), b"x").await;
    host.event(kind("stream_opened")).await;
}

/// `disallow` leaves open streams alone unless asked: with `close_open`
/// it closes the streams the removed entries admitted (DIRECT.md §1 rule 8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disallow_closes_open_streams_when_asked() {
    let (host, client) = pair().await;
    let other = Dev::start("client", Net::Loopback).await;
    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o1", "channel": "ch_a" })).await;
    host.ok("allow", json!({ "endpoint_id": other.id, "offer": "o2", "channel": "ch_b" })).await;
    let c = sid(&dial(&client, &host).await);
    client.write(c, b"x").await;
    let h = sid(&host.event(kind("stream_opened")).await.json);
    let o = sid(&dial(&other, &host).await);
    other.write(o, b"y").await;
    let ho = sid(&host.event(kind("stream_opened")).await.json);
    assert_eq!(host.ok("stream_info", json!({ "stream_id": h })).await["offers"], json!(["o1"]));

    // Without close_open the stream stays.
    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o3", "channel": "ch_a" })).await;
    let r = host.ok("disallow", json!({ "offer": "o3" })).await;
    assert_eq!((r["removed"].as_u64(), r["closed"].as_u64()), (Some(1), Some(0)));
    host.write(h, b"still").await;
    assert_eq!(client.read(c, 5).await, b"still");

    // By channel, closing: only that channel's stream ends, with code 1.
    let r = host.ok("disallow", json!({ "channel": "ch_a", "close_open": true })).await;
    assert_eq!((r["removed"].as_u64(), r["closed"].as_u64()), (Some(1), Some(1)));
    assert_eq!(host.event(stream_event("stream_closed", h)).await.json["reason"], "disallowed");
    assert_eq!(client.event(stream_event("stream_closed", c)).await.json["code"], close::NOT_ALLOWED);
    host.write(ho, b"z").await;
    assert_eq!(other.read(o, 1).await, b"z");
    assert_eq!(host.req("disallow", json!({ "all": true, "close_open": "yes" })).await["code"], "INVALID_ARGS");
    let r = host.ok("disallow", json!({ "all": true, "close_open": true })).await;
    assert_eq!(r["closed"], 1);
    other.event(stream_event("stream_closed", o)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_accept_nothing_and_roles_are_enforced() {
    let (host, client) = pair().await;
    // A raw iroh endpoint dials the client on the path protocol: the client
    // drops the attempt unanswered.
    let raw = Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled).bind().await.unwrap();
    let target: iroh::EndpointId = client.id.parse().unwrap();
    let addr = EndpointAddr::from_parts(target, [TransportAddr::Ip(client.loopback().parse().unwrap())]);
    let refused = match tokio::time::timeout(Duration::from_secs(3), raw.connect(addr, ALPN_PATH)).await {
        Err(_) | Ok(Err(_)) => true,
        Ok(Ok(conn)) => matches!(
            tokio::time::timeout(WAIT, conn.closed()).await,
            Ok(ConnectionError::ApplicationClosed(_) | ConnectionError::ConnectionClosed(_))
        ),
    };
    assert!(refused);
    assert!(client.ok("status", json!({})).await["incoming"]["ignored"].as_u64().unwrap() >= 1);
    client.no_event(Duration::from_millis(300), kind("stream_opened")).await;
    raw.close().await;

    assert_eq!(client.req("allow", json!({ "endpoint_id": host.id, "offer": "o" })).await["code"], "WRONG_ROLE");
    assert_eq!(
        host.req("dial_path", json!({ "endpoint_id": client.id, "direct_addrs": [client.loopback()] })).await["code"],
        "WRONG_ROLE"
    );
    assert_eq!(client.req("start", json!({ "role": "client" })).await["code"], "ALREADY_STARTED");
    assert_eq!(client.req("nope", json!({})).await["code"], "UNKNOWN_METHOD");
    let r = client.req("dial_path", json!({ "endpoint_id": host.id })).await;
    assert_eq!(r["code"], "INVALID_ARGS", "{r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn back_pressure_holds_writes_until_the_reader_drains() {
    let (host, client) = pair().await;
    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o1" })).await;
    let c = sid(&dial(&client, &host).await);
    const CHUNK: usize = 1024 * 1024;
    const CHUNKS: usize = 48;
    let writer = {
        let engine = client.engine.clone();
        tokio::spawn(async move {
            let mut done = 0usize;
            for i in 0..CHUNKS {
                let data = Bytes::from(vec![(i % 251) as u8; CHUNK]);
                engine.write(c, data).await.unwrap();
                done += 1;
            }
            done
        })
    };
    // Nobody reads the host's events: the writer must stall well before the end.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!writer.is_finished(), "48 MiB went out with nobody reading");
    // Draining lets everything through, in order.
    let opened = host.event(kind("stream_opened")).await;
    let h = sid(&opened.json);
    let mut received = 0usize;
    while received < CHUNK * CHUNKS {
        let e = host.event(stream_event("stream_data", h)).await;
        let blob = e.blob.unwrap();
        for (j, b) in blob.iter().enumerate() {
            let expected = (((received + j) / CHUNK) % 251) as u8;
            assert_eq!(*b, expected, "byte {} out of order", received + j);
        }
        received += blob.len();
    }
    assert_eq!(tokio::time::timeout(WAIT, writer).await.unwrap().unwrap(), CHUNKS);
    assert_eq!(client.req("write", json!({ "stream_id": c, "data": "" })).await["written"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_connection_upgrades_to_direct_and_reports_it() {
    let (_map, url, _server) = iroh::test_utils::run_relay_server().await.unwrap();
    let url = url.to_string();
    let host = Dev::start("host", Net::Relay(url.clone())).await;
    let client = Dev::start("client", Net::Relay(url.clone())).await;
    let addr = host.ok("addr", json!({ "wait_ms": 5000 })).await;
    assert_eq!(addr["relay_url"], url);
    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o1" })).await;
    // Only the relay as a hint: the connection starts on it and holepunching
    // finds the loopback path.
    let r = client.ok("dial_path", json!({ "endpoint_id": host.id, "relay_url": url })).await;
    let c = sid(&r);
    client.write(c, b"hi").await;
    let h = sid(&host.event(kind("stream_opened")).await.json);
    assert_eq!(host.read(h, 2).await, b"hi");
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let info = client.ok("stream_info", json!({ "stream_id": c })).await;
        if info["path"] == "direct" {
            assert_eq!(info["network"], "private");
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "never went direct: {info}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if r["path"] != "direct" {
        let ev = client.event(stream_event("path_changed", c)).await;
        assert_eq!(ev.json["path"], "direct");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_only_connection_is_reported_as_relay() {
    let (_map, url, _server) = iroh::test_utils::run_relay_server().await.unwrap();
    let url = url.to_string();
    let host = Dev::start("host", Net::RelayOnly(url.clone())).await;
    let client = Dev::start("client", Net::Relay(url.clone())).await;
    host.ok("addr", json!({ "wait_ms": 5000 })).await;
    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o1" })).await;
    let r = client.ok("dial_path", json!({ "endpoint_id": host.id, "relay_url": url })).await;
    let c = sid(&r);
    assert_eq!(r["path"], "relay");
    assert!(r["network"].is_null());
    client.write(c, b"hi").await;
    let opened = host.event(kind("stream_opened")).await;
    assert_eq!(opened.json["path"], "relay");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(client.ok("stream_info", json!({ "stream_id": c })).await["path"], "relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_closes_streams_and_allows_a_new_start() {
    let (host, client) = pair().await;
    host.ok("allow", json!({ "endpoint_id": client.id, "offer": "o1" })).await;
    let c = sid(&dial(&client, &host).await);
    client.write(c, b"x").await;
    host.event(kind("stream_opened")).await;
    host.ok("shutdown", json!({})).await;
    client.event(stream_event("stream_closed", c)).await;
    assert_eq!(host.req("status", json!({})).await["started"], false);
    assert_eq!(host.req("allow", json!({ "endpoint_id": client.id, "offer": "o" })).await["code"], "NOT_STARTED");
    let r = host.ok("start", json!({ "role": "host", "no_relays": true })).await;
    assert_ne!(r["endpoint_id"], host.id, "a new key without secret_key");
    assert!(r["secret_key"].is_string());
    host.ok("shutdown", json!({})).await;
}
