//! Floods and half-open handshakes (the security review's probes, as
//! regression tests): attempts never queue in a client's endpoint, a
//! half-open flood cannot take the host's handshake slots, a legitimate
//! client gets through a flood, and `rejected` events stay bounded.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use serde_json::json;
use tokio::net::UdpSocket;

use super::*;
use crate::gate::ALPN_PATH;

/// `n` dials from one raw endpoint, each given `wait`; how many did not
/// connect.
async fn flood(raw: &Endpoint, addr: EndpointAddr, n: usize, wait: Duration) -> usize {
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..n {
        let (raw, addr) = (raw.clone(), addr.clone());
        set.spawn(async move { !matches!(tokio::time::timeout(wait, raw.connect(addr, ALPN_PATH)).await, Ok(Ok(_))) });
    }
    let mut failed = 0;
    while let Some(r) = set.join_next().await {
        failed += usize::from(r.unwrap());
    }
    failed
}

fn path_addr(dev: &Dev, at: &str) -> EndpointAddr {
    let id: EndpointId = dev.id.parse().unwrap();
    EndpointAddr::from_parts(id, [TransportAddr::Ip(at.parse().unwrap())])
}

async fn incoming(dev: &Dev) -> Value {
    dev.ok("status", json!({})).await["incoming"].clone()
}

/// Whether the engine has an IPv6 loopback socket (the per-source tests use
/// `::1` as a second source).
async fn has_v6(dev: &Dev) -> bool {
    let probe = raw_endpoint().await;
    let r = tokio::time::timeout(Duration::from_secs(2), probe.connect(path_addr(dev, &dev.loopback6()), b"x")).await;
    probe.close().await;
    // Any answer (an ALPN alert) means the socket is there; a timeout means not.
    matches!(r, Ok(Err(_)))
}

/// M1: a client serves nothing, and its endpoint drops every attempt at
/// once instead of leaving it queued in iroh (where up to 65,536 would wait
/// with no timeout).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_endpoints_drain_every_attempt() {
    let client = Dev::start("client", Net::Loopback).await;
    let raw = raw_endpoint().await;
    const N: usize = 2000;
    let failed = flood(&raw, path_addr(&client, &client.loopback()), N, Duration::from_millis(1500)).await;
    assert_eq!(failed, N, "a client accepted a connection");
    let deadline = Instant::now() + WAIT;
    loop {
        let st = incoming(&client).await;
        if st["ignored"].as_u64().unwrap() >= N as u64 {
            assert_eq!(st["accepted"], 0);
            assert_eq!(st["handshakes"], 0);
            break;
        }
        assert!(Instant::now() < deadline, "attempts still queued: {st}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Nothing reached the caller.
    client.no_event(Duration::from_millis(200), |e| e.kind() != "addr_changed").await;
    raw.close().await;
}

/// A UDP relay that forwards datagrams to `to` and drops every answer: each
/// handshake through it stays half open.
async fn half_open_proxy(to: SocketAddr) -> SocketAddr {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = front.local_addr().unwrap();
    tokio::spawn({
        let back = back.clone();
        async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, _)) = front.recv_from(&mut buf).await {
                let _ = back.send_to(&buf[..n], to).await;
            }
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while back.recv_from(&mut buf).await.is_ok() {}
    });
    addr
}

/// M2: 70 half-open handshakes from one source hold at most that source's
/// share of the slots (the rest must prove their address with a Retry,
/// which the proxy drops); an allowlisted client from elsewhere connects at
/// once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_open_handshakes_cannot_take_the_host_slots() {
    let host = Dev::start("host", Net::Loopback).await;
    if !has_v6(&host).await {
        eprintln!("no IPv6 loopback here: skipped");
        return;
    }
    let legit = raw_endpoint().await;
    host.ok("allow", json!({ "endpoint_id": legit.id().to_string(), "offer": "o1" })).await;
    let proxy = half_open_proxy(host.loopback().parse().unwrap()).await;
    let attacker = raw_endpoint().await;
    let mut stalls = Vec::new();
    for _ in 0..70 {
        let (a, addr) = (attacker.clone(), path_addr(&host, &proxy.to_string()));
        stalls.push(tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(20), a.connect(addr, ALPN_PATH)).await;
        }));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let st = incoming(&host).await;
    assert!(st["handshakes"].as_u64().unwrap() <= crate::admission::PATH.per_source as u64, "{st}");
    assert!(st["retried"].as_u64().unwrap() > 0, "{st}");

    let t0 = Instant::now();
    let conn =
        tokio::time::timeout(Duration::from_secs(4), legit.connect(path_addr(&host, &host.loopback6()), ALPN_PATH))
            .await
            .expect("the legitimate dial timed out")
            .expect("the legitimate dial failed");
    assert!(t0.elapsed() < Duration::from_secs(2), "took {:?}", t0.elapsed());
    drop(conn);

    // Half-open handshakes end after 3 s; the slots come back.
    for s in &stalls {
        s.abort();
    }
    attacker.close().await;
    let deadline = Instant::now() + WAIT;
    while incoming(&host).await["handshakes"] != 0 {
        assert!(Instant::now() < deadline, "handshake slots not released");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    legit.close().await;
}

/// A flood of dials from strangers (completed handshakes the gate refuses)
/// neither stops an allowlisted client from another source nor floods the
/// caller with `rejected` events: they are rate-limited and the rest
/// counted in `rejected_suppressed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_legitimate_client_gets_through_a_flood() {
    let host = Dev::start("host", Net::Loopback).await;
    if !has_v6(&host).await {
        eprintln!("no IPv6 loopback here: skipped");
        return;
    }
    let legit = raw_endpoint().await;
    host.ok("allow", json!({ "endpoint_id": legit.id().to_string(), "offer": "o1" })).await;
    let flooder = raw_endpoint().await;
    let addr = path_addr(&host, &host.loopback());
    let flood = tokio::spawn({
        let flooder = flooder.clone();
        async move {
            for _ in 0..3 {
                flood(&flooder, addr.clone(), 1000, Duration::from_millis(1500)).await;
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..3 {
        let t0 = Instant::now();
        let r =
            tokio::time::timeout(Duration::from_secs(4), legit.connect(path_addr(&host, &host.loopback6()), ALPN_PATH))
                .await;
        assert!(matches!(r, Ok(Ok(_))), "legitimate dial during the flood: {r:?}");
        assert!(t0.elapsed() < Duration::from_secs(2), "took {:?}", t0.elapsed());
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    flood.await.unwrap();
    // Events: at most REJECTED_PER_SEC per second, the rest counted.
    let mut rejected = 0u64;
    let mut suppressed = 0u64;
    while let Some(e) = host.event_within(Duration::from_millis(1500), |_| true).await {
        match e.kind() {
            "rejected" => rejected += 1,
            "rejected_suppressed" => suppressed += e.json["count"].as_u64().unwrap(),
            _ => {}
        }
    }
    let st = incoming(&host).await;
    assert!(suppressed > 0, "no suppression under a flood: {rejected} rejected, {st}");
    assert!(rejected <= 20 * 12, "{rejected} rejected events");
    flooder.close().await;
    legit.close().await;
}
