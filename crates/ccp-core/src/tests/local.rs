//! `cavcode/local/1`: separate local endpoints, the bound certificate
//! exchange and its failures, the source throttle and caps, revocation,
//! renewal and expiry of live sessions, rotation of the local endpoint.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, TransportAddr};
use serde_json::json;

use super::*;
use crate::cert::testing::TestCa;
use crate::cert::{CertPayload, Role, key_b64};
use crate::clock::ManualClock;
use crate::gate::{ALPN_LOCAL, ALPN_PATH, close};
use crate::local::{cert_message, exporter, read_message, write_message};

const WEEK: i64 = 7 * 24 * 3600;

fn now() -> i64 {
    SystemClock.unix()
}

fn id(dev: &Dev) -> EndpointId {
    dev.id.parse().unwrap()
}

fn authorities(ca: &TestCa) -> Value {
    json!([{ "kid": ca.kid, "public_key": ca.public_key() }])
}

async fn configure(dev: &Dev, ca: &TestCa, acct: &str, sid: &str, role: Role, exp: i64) -> Value {
    let cert = ca.issue(acct, sid, role, &id(dev), now() - 10, exp);
    dev.ok("local_config", json!({ "certificate": cert, "authorities": authorities(ca) })).await
}

/// Host and client of one account, configured.
async fn account() -> (TestCa, Dev, Dev) {
    let ca = TestCa::new("ca1");
    let host = Dev::start("host", Net::Loopback).await;
    let client = Dev::start("client", Net::Loopback).await;
    configure(&host, &ca, "acct_a", "ses_host", Role::Host, now() + WEEK).await;
    configure(&client, &ca, "acct_a", "ses_client", Role::Client, now() + WEEK).await;
    (ca, host, client)
}

/// Where a host takes local sessions: its local endpoint on IPv4 or IPv6
/// loopback (two sources, for the per-source rules).
#[derive(Clone, Copy)]
struct Target {
    id: EndpointId,
    addr: SocketAddr,
}

async fn target(host: &Dev) -> Target {
    let (id, port) = host.local_endpoint().await;
    Target { id: id.parse().unwrap(), addr: SocketAddr::from(([127, 0, 0, 1], port)) }
}

async fn target6(host: &Dev) -> Target {
    let (id, port) = host.local_endpoint().await;
    Target { id: id.parse().unwrap(), addr: format!("[::1]:{port}").parse().unwrap() }
}

async fn dial_to(client: &Dev, t: Target) -> Value {
    client.req("dial_local", json!({ "endpoint_id": t.id.to_string(), "addrs": [t.addr.to_string()] })).await
}

async fn dial_local(client: &Dev, host: &Dev) -> Value {
    dial_to(client, target(host).await).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn valid_certificates_open_a_local_session() {
    let (_ca, host, client) = account().await;
    let t = target(&host).await;
    // The local endpoint has a key of its own: the device key never shows.
    assert_ne!(t.id, id(&host));
    let r = dial_local(&client, &host).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["alpn"], "local");
    assert_eq!(r["endpoint_id"], t.id.to_string());
    assert_eq!(r["peer"]["role"], "host");
    assert_eq!(r["peer"]["sid"], "ses_host");
    assert_eq!(r["path"], "direct");
    let c = sid(&r);
    let opened = host.event(kind("stream_opened")).await;
    assert_eq!(opened.json["alpn"], "local");
    assert_ne!(opened.json["endpoint_id"], client.id, "the client dials from an ephemeral key");
    assert_eq!(opened.json["peer"]["role"], "client");
    assert_eq!(opened.json["peer"]["sid"], "ses_client");
    assert_eq!(opened.json["peer"]["acct"], "acct_a");
    let h = sid(&opened.json);
    // After the exchange the stream is the caller's: path.info both ways.
    let info = br#"{"t":"path.info","v":1,"name":"Pixel","platform":"android"}"#;
    let mut framed = (info.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(info);
    client.write(c, &framed).await;
    assert_eq!(host.read(h, framed.len()).await, framed);
    host.write(h, b"\x00\x00\x00\x02{}").await;
    assert_eq!(client.read(c, 6).await, b"\x00\x00\x00\x02{}");
    let st = client.ok("status", json!({})).await;
    assert_eq!(st["local"]["endpoints"].as_array().unwrap().len(), 1);
    assert_eq!(st["local"]["endpoints"][0]["accepting"], false, "a client's local endpoint accepts nothing");
}

/// A raw client: an ephemeral endpoint and a device key of its own, sending
/// whatever certificate it is given, bound to the connection.
struct Raw {
    endpoint: Endpoint,
    device: SecretKey,
}

impl Raw {
    async fn new() -> Self {
        Self { endpoint: raw_endpoint().await, device: SecretKey::generate() }
    }

    fn device_id(&self) -> EndpointId {
        self.device.public()
    }

    async fn connect(&self, t: Target) -> Option<Connection> {
        let addr = EndpointAddr::from_parts(t.id, [TransportAddr::Ip(t.addr)]);
        tokio::time::timeout(WAIT, self.endpoint.connect(addr, ALPN_LOCAL)).await.ok()?.ok()
    }

    /// Sends `message` on `conn`; `Ok(host's certificate)` or `Err(close code)`.
    async fn send(&self, conn: &Connection, message: &[u8]) -> Result<String, Option<u64>> {
        let code = |conn: &Connection| match conn.close_reason() {
            Some(ConnectionError::ApplicationClosed(c)) => Some(c.error_code.into_inner()),
            _ => None,
        };
        let Ok((mut send, mut recv)) = conn.open_bi().await else { return Err(code(conn)) };
        if write_message(&mut send, message).await.is_err() {
            let _ = tokio::time::timeout(WAIT, conn.closed()).await;
            return Err(code(conn));
        }
        match tokio::time::timeout(WAIT, read_message(&mut recv, 16 * 1024)).await {
            Ok(Ok(bytes)) => {
                let v: Value = serde_json::from_slice(&bytes).unwrap();
                Ok(v["cert"].as_str().unwrap().to_owned())
            }
            _ => {
                let _ = tokio::time::timeout(WAIT, conn.closed()).await;
                Err(code(conn))
            }
        }
    }

    /// Presents `cert` bound to a new connection with this device key.
    async fn present(&self, t: Target, cert: &str) -> Result<String, Option<u64>> {
        let Some(conn) = self.connect(t).await else { return Err(None) };
        let x = exporter(&conn).unwrap();
        self.send(&conn, &cert_message(cert, &self.device, Role::Client, &x)).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_refuses_every_bad_certificate() {
    let (ca, host, _client) = account().await;
    // Two sources (IPv4 and IPv6 loopback), so the cases stay under the
    // throttle of either.
    let (v4, v6) = (target(&host).await, target6(&host).await);
    let raw = Raw::new().await;
    let me = raw.device_id();
    let other = SecretKey::generate().public();
    let t = now();
    let forger = TestCa::new("ca1");
    let cases: Vec<(&str, u32, String)> = vec![
        ("wrong_account", close::CERTIFICATE, ca.issue("acct_b", "s1", Role::Client, &me, t, t + WEEK)),
        ("wrong_role", close::CERTIFICATE, ca.issue("acct_a", "s1", Role::Host, &me, t, t + WEEK)),
        // A certificate for another device key, bound with ours.
        ("bad_bind", close::CERTIFICATE, ca.issue("acct_a", "s1", Role::Client, &other, t, t + WEEK)),
        ("not_valid_now", close::EXPIRED, ca.issue("acct_a", "s1", Role::Client, &me, t - 2 * WEEK, t - WEEK)),
        ("bad_signature", close::CERTIFICATE, forger.issue("acct_a", "s1", Role::Client, &me, t, t + WEEK)),
        (
            "unknown_authority",
            close::CERTIFICATE,
            TestCa::new("ca9").issue("acct_a", "s1", Role::Client, &me, t, t + WEEK),
        ),
        ("malformed", close::CERTIFICATE, "not-a-certificate".to_owned()),
    ];
    for (i, (reason, code, cert)) in cases.into_iter().enumerate() {
        let t = if i % 2 == 0 { v4 } else { v6 };
        assert_eq!(raw.present(t, &cert).await, Err(Some(code as u64)), "{reason}");
        let ev = host.event(kind("rejected")).await;
        assert_eq!(ev.json["reason"], reason);
        assert_eq!(ev.json["alpn"], "local");
    }
    // Without a bind (a pre-bind client), and a valid message replayed on
    // another connection.
    let good = ca.issue("acct_a", "s_ok", Role::Client, &me, t, t + WEEK);
    let conn = raw.connect(v6).await.unwrap();
    let unbound = serde_json::to_vec(&json!({ "t": "path.cert", "v": 1, "cert": good })).unwrap();
    assert_eq!(raw.send(&conn, &unbound).await, Err(Some(close::CERTIFICATE as u64)));
    assert_eq!(host.event(kind("rejected")).await.json["reason"], "protocol");
    let first = raw.connect(v4).await.unwrap();
    let captured = cert_message(&good, &raw.device, Role::Client, &exporter(&first).unwrap());
    let second = raw.connect(v6).await.unwrap();
    assert_eq!(raw.send(&second, &captured).await, Err(Some(close::CERTIFICATE as u64)));
    assert_eq!(host.event(kind("rejected")).await.json["reason"], "bad_bind");
    // On its own connection it passes; the host's answer names its device key.
    let host_cert = raw.send(&first, &captured).await.expect("bound to this connection");
    let p: CertPayload = crate::cert::parse(&host_cert).unwrap().payload;
    assert_eq!(p.role, "host");
    assert_eq!(p.key, key_b64(&id(&host)));
    host.event(kind("stream_opened")).await;

    // Revoked session: refused after set_revoked (code 3), accepted before.
    assert_eq!(host.ok("set_revoked", json!({ "revoked": ["s_ok"] })).await["closed"], 1);
    assert_eq!(raw.present(v4, &good).await, Err(Some(close::REVOKED as u64)));
    assert_eq!(host.event(kind("rejected")).await.json["reason"], "revoked");
    host.no_event(Duration::from_millis(300), kind("stream_opened")).await;
}

/// DIRECT.md §5.4 step 2: the throttle counts per source, because client
/// endpoint keys are ephemeral and fresh ones cost nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_failures_in_a_minute_throttle_the_source() {
    let (ca, host, _client) = account().await;
    let (v4, v6) = (target(&host).await, target6(&host).await);
    for _ in 0..10 {
        // A fresh endpoint key and device key each time.
        let raw = Raw::new().await;
        let bad = ca.issue("acct_b", "s1", Role::Client, &raw.device_id(), now(), now() + WEEK);
        assert_eq!(raw.present(v4, &bad).await, Err(Some(close::CERTIFICATE as u64)));
    }
    // The 11th from that source is refused before the handshake, whatever
    // its keys and however good its certificate.
    let raw = Raw::new().await;
    let good = ca.issue("acct_a", "s1", Role::Client, &raw.device_id(), now(), now() + WEEK);
    assert_eq!(raw.present(v4, &good).await, Err(None));
    // Another source is not affected. (A fresh endpoint: the refused one
    // remembers the IPv4 address and may try it first.)
    let other = Raw::new().await;
    let good = ca.issue("acct_a", "s1", Role::Client, &other.device_id(), now(), now() + WEEK);
    assert!(other.present(v6, &good).await.is_ok());
}

/// Each source holds at most four connections waiting for their
/// certificate (the endpoint at most sixteen); the rest are refused before
/// the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_holds_at_most_four_waiting_connections() {
    let (ca, host, _client) = account().await;
    let (v4, v6) = (target(&host).await, target6(&host).await);
    let mut idle = Vec::new();
    for _ in 0..crate::admission::LOCAL.per_source {
        let raw = Raw::new().await;
        let conn = raw.connect(v4).await.expect("connect");
        // Open the stream and send nothing.
        let (send, _recv) = conn.open_bi().await.unwrap();
        idle.push((raw, conn, send));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let late = Raw::new().await;
    assert!(late.connect(v4).await.is_none(), "a fifth from one source");
    let ev = host.event(|e| e.kind() == "rejected" && e.json["reason"] == "busy").await;
    assert_eq!(ev.json["alpn"], "local");
    assert!(ev.json["endpoint_id"].is_null(), "refused before anyone was identified");
    // Another source still gets in (from a fresh endpoint: the refused one
    // remembers the IPv4 address and may try it first).
    let elsewhere = Raw::new().await;
    let cert = ca.issue("acct_a", "s2", Role::Client, &elsewhere.device_id(), now(), now() + WEEK);
    assert!(elsewhere.present(v6, &cert).await.is_ok());
    // The idle ones time out after 5 s and free their slots.
    for (_, conn, _) in &idle {
        let _ = tokio::time::timeout(WAIT, conn.closed()).await;
    }
    assert!(Raw::new().await.connect(v4).await.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_endpoint_speaks_only_its_protocol() {
    let (_ca, host, client) = account().await;
    let raw = raw_endpoint().await;
    // The local endpoint never speaks the path protocol...
    let t = target(&host).await;
    let e = raw.connect(EndpointAddr::from_parts(t.id, [TransportAddr::Ip(t.addr)]), ALPN_PATH).await.unwrap_err();
    assert_eq!(transport_code(&e), Some(NO_ALPN), "{e:?}");
    // ...and the path endpoint never the local one, offer open or not.
    host.ok("allow", json!({ "endpoint_id": raw.id().to_string(), "offer": "o1" })).await;
    let path = EndpointAddr::from_parts(id(&host), [TransportAddr::Ip(host.loopback().parse().unwrap())]);
    let e = raw.connect(path, ALPN_LOCAL).await.unwrap_err();
    assert_eq!(transport_code(&e), Some(NO_ALPN), "{e:?}");
    // A client dials local sessions on private addresses only.
    let r = client.req("dial_local", json!({ "endpoint_id": t.id.to_string(), "addrs": ["8.8.8.8:4433"] })).await;
    assert_eq!(r["code"], "INVALID_ARGS", "{r}");
    raw.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_checks_the_host_certificate() {
    let ca = TestCa::new("ca1");
    let host = Dev::start("host", Net::Loopback).await;
    let clock = Arc::new(ManualClock::new(now()));
    let client = Dev::start_with("client", Net::Loopback, json!({}), clock.clone()).await;
    configure(&host, &ca, "acct_a", "ses_host", Role::Host, now() + 3600).await;
    configure(&client, &ca, "acct_a", "ses_client", Role::Client, now() + WEEK).await;

    client.ok("set_revoked", json!({ "revoked": ["ses_host"] })).await;
    let r = dial_local(&client, &host).await;
    assert_eq!(r["code"], "CERT_INVALID", "{r}");
    assert_eq!(r["reason"], "revoked");

    client.ok("set_revoked", json!({ "revoked": [] })).await;
    clock.advance(Duration::from_secs(3700));
    let r = dial_local(&client, &host).await;
    assert_eq!(r["code"], "CERT_INVALID", "{r}");
    assert_eq!(r["reason"], "not_valid_now");

    // A host of another account refuses us first: we only see the connection end.
    clock.set_unix(now());
    let other = Dev::start("host", Net::Loopback).await;
    configure(&other, &ca, "acct_b", "ses_b", Role::Host, now() + WEEK).await;
    let r = dial_local(&client, &other).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(other.event(kind("rejected")).await.json["reason"], "wrong_account");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_renewal_and_expiry_end_live_sessions() {
    let ca = TestCa::new("ca1");
    // One instant for the clock and the certificate, so the expiry below is exact.
    let t = now();
    let clock = Arc::new(ManualClock::new(t));
    let host = Dev::start_with("host", Net::Loopback, json!({}), clock.clone()).await;
    let client = Dev::start("client", Net::Loopback).await;
    configure(&host, &ca, "acct_a", "ses_host", Role::Host, t + WEEK).await;
    let short_lived = ca.issue("acct_a", "ses_short", Role::Client, &id(&client), t - 10, t + 600);
    client.ok("local_config", json!({ "certificate": short_lived, "authorities": authorities(&ca) })).await;

    // Revocation closes at once.
    let c = sid(&dial_local(&client, &host).await);
    let h = sid(&host.event(kind("stream_opened")).await.json);
    let r = host.ok("set_revoked", json!({ "revoked": ["ses_short"] })).await;
    assert_eq!(r["closed"], 1);
    assert_eq!(host.event(stream_event("stream_closed", h)).await.json["reason"], "revoked");
    let closed = client.event(stream_event("stream_closed", c)).await;
    assert_eq!(closed.json["code"], close::REVOKED);

    // Renewal into another account ends sessions that no longer pass
    // against the new identity.
    host.ok("set_revoked", json!({ "revoked": [] })).await;
    let c = sid(&dial_local(&client, &host).await);
    let h = sid(&host.event(kind("stream_opened")).await.json);
    let renewed = configure(&host, &ca, "acct_z", "ses_host2", Role::Host, t + WEEK).await;
    assert_eq!(renewed["closed"], 1);
    assert_eq!(host.event(stream_event("stream_closed", h)).await.json["reason"], "certificate");
    assert_eq!(client.event(stream_event("stream_closed", c)).await.json["code"], close::CERTIFICATE);
    configure(&host, &ca, "acct_a", "ses_host", Role::Host, t + WEEK).await;

    // Expiry of the peer's certificate closes it on the next sweep.
    let c = sid(&dial_local(&client, &host).await);
    let h = sid(&host.event(kind("stream_opened")).await.json);
    clock.advance(Duration::from_secs(601));
    assert_eq!(host.event(stream_event("stream_closed", h)).await.json["reason"], "expired");
    assert_eq!(client.event(stream_event("stream_closed", c)).await.json["code"], close::EXPIRED);

    // Sign-out: local_clear closes local sessions and the local endpoints.
    clock.set_unix(t);
    let c = sid(&dial_local(&client, &host).await);
    let h = sid(&host.event(kind("stream_opened")).await.json);
    let old = target(&host).await;
    assert_eq!(host.ok("local_clear", json!({})).await["closed"], 1);
    assert_eq!(host.event(stream_event("stream_closed", h)).await.json["reason"], "cleared");
    assert_eq!(client.event(stream_event("stream_closed", c)).await.json["code"], close::REVOKED);
    assert_eq!(host.ok("status", json!({})).await["local"]["endpoints"], json!([]));
    assert_eq!(dial_to(&client, old).await["ok"], false);
}

/// DIRECT.md §5.1: a new local endpoint (new key, new port) every epoch;
/// the old one accepts for five more minutes, then nothing new, and closes
/// when its last session ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_local_endpoint_rotates_every_epoch() {
    let ca = TestCa::new("ca1");
    let t0 = (now() / 3600) * 3600 + 10;
    let clock = Arc::new(ManualClock::new(t0));
    let host = Dev::start_with("host", Net::Loopback, json!({}), clock.clone()).await;
    let client = Dev::start_with("client", Net::Loopback, json!({}), clock.clone()).await;
    let auth = authorities(&ca);
    let hc = ca.issue("acct_a", "h", Role::Host, &id(&host), t0 - 10, t0 + WEEK);
    let cc = ca.issue("acct_a", "c", Role::Client, &id(&client), t0 - 10, t0 + WEEK);
    host.ok("local_config", json!({ "certificate": hc, "authorities": auth })).await;
    client.ok("local_config", json!({ "certificate": cc, "authorities": auth })).await;
    let first = target(&host).await;
    let s1 = sid(&dial_to(&client, first).await);
    let h1 = sid(&host.event(kind("stream_opened")).await.json);

    clock.advance(Duration::from_secs(3600));
    let deadline = tokio::time::Instant::now() + WAIT;
    let second = loop {
        let t = target(&host).await;
        if t.id != first.id {
            break t;
        }
        assert!(tokio::time::Instant::now() < deadline, "no new local endpoint in the new epoch");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_ne!(second.addr.port(), first.addr.port());
    assert_eq!(dial_to(&client, second).await["ok"], true);
    host.event(kind("stream_opened")).await;
    // Within the grace the old endpoint still takes sessions.
    let s1b = sid(&dial_to(&client, first).await);
    host.event(kind("stream_opened")).await;

    clock.advance(Duration::from_secs(301));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let r = dial_to(&client, first).await;
    assert_eq!(r["ok"], false, "the old endpoint accepts nothing new: {r}");
    // Its sessions go on.
    client.write(s1, b"still here").await;
    assert_eq!(host.read(h1, 10).await, b"still here");
    let eps = host.ok("status", json!({})).await["local"]["endpoints"].clone();
    let old = eps.as_array().unwrap().iter().find(|e| e["endpoint_id"] == first.id.to_string()).cloned();
    assert_eq!(old.expect("draining endpoint listed")["accepting"], false);
    // Once they end, it closes.
    client.ok("close", json!({ "stream_id": s1 })).await;
    client.ok("close", json!({ "stream_id": s1b })).await;
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let eps = host.ok("status", json!({})).await["local"]["endpoints"].clone();
        if eps.as_array().unwrap().iter().all(|e| e["endpoint_id"] != first.id.to_string()) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the drained endpoint stayed: {eps}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_certificate_must_match_the_engine() {
    let ca = TestCa::new("ca1");
    let host = Dev::start("host", Net::Loopback).await;
    let other = SecretKey::generate().public();
    let wrong_key = ca.issue("acct_a", "s", Role::Host, &other, now(), now() + WEEK);
    let r = host.req("local_config", json!({ "certificate": wrong_key, "authorities": authorities(&ca) })).await;
    assert_eq!((r["code"].as_str(), r["reason"].as_str()), (Some("CERT_INVALID"), Some("wrong_key")));
    let wrong_role = ca.issue("acct_a", "s", Role::Client, &id(&host), now(), now() + WEEK);
    let r = host.req("local_config", json!({ "certificate": wrong_role, "authorities": authorities(&ca) })).await;
    assert_eq!(r["reason"], "wrong_role");
    let r = host.req("local_config", json!({ "certificate": "x.y", "authorities": [] })).await;
    assert_eq!(r["code"], "INVALID_ARGS");
    let st = host.ok("status", json!({})).await;
    assert_eq!(st["local"]["configured"], false);
    // Not configured: no local endpoint at all.
    assert_eq!(st["local"]["endpoints"], json!([]));
}
