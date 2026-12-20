//! `cavcode/local/1`: the certificate exchange, its failures, the throttle,
//! the pending limit, revocation and expiry of live sessions.

use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey, TransportAddr};
use serde_json::json;

use super::*;
use crate::cert::testing::TestCa;
use crate::cert::{CertPayload, Role, key_b64};
use crate::clock::ManualClock;
use crate::gate::{ALPN_LOCAL, close};
use crate::local::{read_message, write_message};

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

async fn dial_local(client: &Dev, host: &Dev) -> Value {
    client.req("dial_local", json!({ "endpoint_id": host.id, "addrs": [host.loopback()] })).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn valid_certificates_open_a_local_session() {
    let (_ca, host, client) = account().await;
    let r = dial_local(&client, &host).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["alpn"], "local");
    assert_eq!(r["peer"]["role"], "host");
    assert_eq!(r["peer"]["sid"], "ses_host");
    assert_eq!(r["path"], "direct");
    let c = sid(&r);
    let opened = host.event(kind("stream_opened")).await;
    assert_eq!(opened.json["alpn"], "local");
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
}

/// A raw client that sends whatever certificate it is given.
struct Raw {
    endpoint: Endpoint,
}

impl Raw {
    async fn new(key: SecretKey) -> Self {
        Self {
            endpoint: Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap(),
        }
    }

    fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    async fn connect(&self, host: &Dev) -> Option<Connection> {
        let addr = EndpointAddr::from_parts(id(host), [TransportAddr::Ip(host.loopback().parse().unwrap())]);
        self.endpoint.connect(addr, ALPN_LOCAL).await.ok()
    }

    /// Sends `cert`; `Ok(host's certificate)` or `Err(close code)`.
    async fn present(&self, host: &Dev, cert: &str) -> Result<String, Option<u64>> {
        let Some(conn) = self.connect(host).await else { return Err(None) };
        let code = |conn: &Connection| match conn.close_reason() {
            Some(ConnectionError::ApplicationClosed(c)) => Some(c.error_code.into_inner()),
            _ => None,
        };
        let Ok((mut send, mut recv)) = conn.open_bi().await else { return Err(code(&conn)) };
        let msg = serde_json::to_vec(&json!({ "t": "path.cert", "v": 1, "cert": cert })).unwrap();
        if write_message(&mut send, &msg).await.is_err() {
            let _ = tokio::time::timeout(WAIT, conn.closed()).await;
            return Err(code(&conn));
        }
        match tokio::time::timeout(WAIT, read_message(&mut recv, 16 * 1024)).await {
            Ok(Ok(bytes)) => {
                let v: Value = serde_json::from_slice(&bytes).unwrap();
                Ok(v["cert"].as_str().unwrap().to_owned())
            }
            _ => {
                let _ = tokio::time::timeout(WAIT, conn.closed()).await;
                Err(code(&conn))
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_refuses_every_bad_certificate() {
    let (ca, host, _client) = account().await;
    let raw = Raw::new(SecretKey::generate()).await;
    let me = raw.id();
    let other = SecretKey::generate().public();
    let t = now();
    let forger = TestCa::new("ca1");
    let revoked_for = |sid: &str| ca.issue("acct_a", sid, Role::Client, &me, t, t + WEEK);
    let cases: Vec<(&str, String)> = vec![
        ("wrong_account", ca.issue("acct_b", "s1", Role::Client, &me, t, t + WEEK)),
        ("wrong_role", ca.issue("acct_a", "s1", Role::Host, &me, t, t + WEEK)),
        ("wrong_key", ca.issue("acct_a", "s1", Role::Client, &other, t, t + WEEK)),
        ("not_valid_now", ca.issue("acct_a", "s1", Role::Client, &me, t - 2 * WEEK, t - WEEK)),
        ("bad_signature", forger.issue("acct_a", "s1", Role::Client, &me, t, t + WEEK)),
        ("unknown_authority", TestCa::new("ca9").issue("acct_a", "s1", Role::Client, &me, t, t + WEEK)),
        ("malformed", "not-a-certificate".to_owned()),
    ];
    for (reason, cert) in cases {
        assert_eq!(raw.present(&host, &cert).await, Err(Some(close::CERTIFICATE as u64)), "{reason}");
        let ev = host.event(kind("rejected")).await;
        assert_eq!(ev.json["reason"], reason);
        assert_eq!(ev.json["alpn"], "local");
    }
    // Revoked session: refused after set_revoked, accepted before.
    let cert = revoked_for("ses_old");
    let host_cert = raw.present(&host, &cert).await.expect("accepted before revocation");
    let p: CertPayload = crate::cert::parse(&host_cert).unwrap().payload;
    assert_eq!(p.role, "host");
    assert_eq!(p.key, key_b64(&id(&host)));
    host.event(kind("stream_opened")).await;
    host.ok("set_revoked", json!({ "revoked": ["ses_old"] })).await;
    assert_eq!(raw.present(&host, &cert).await, Err(Some(close::CERTIFICATE as u64)));
    assert_eq!(host.event(kind("rejected")).await.json["reason"], "revoked");
    host.no_event(Duration::from_millis(300), kind("stream_opened")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_failures_in_a_minute_throttle_the_endpoint() {
    let (ca, host, _client) = account().await;
    let raw = Raw::new(SecretKey::generate()).await;
    let bad = ca.issue("acct_b", "s1", Role::Client, &raw.id(), now(), now() + WEEK);
    for _ in 0..10 {
        assert_eq!(raw.present(&host, &bad).await, Err(Some(close::CERTIFICATE as u64)));
    }
    // The 11th is refused in the handshake, before any certificate.
    let good = ca.issue("acct_a", "s1", Role::Client, &raw.id(), now(), now() + WEEK);
    assert_eq!(raw.present(&host, &good).await, Err(Some(close::NOT_ALLOWED as u64)));
    // Another endpoint is not affected.
    let fresh = Raw::new(SecretKey::generate()).await;
    let cert = ca.issue("acct_a", "s2", Role::Client, &fresh.id(), now(), now() + WEEK);
    assert!(fresh.present(&host, &cert).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_most_sixteen_wait_for_their_certificate() {
    let (_ca, host, _client) = account().await;
    let mut idle = Vec::new();
    for _ in 0..crate::gate::LOCAL_PENDING {
        let raw = Raw::new(SecretKey::generate()).await;
        let conn = raw.connect(&host).await.expect("connect");
        // Open the stream and send nothing.
        let (send, _recv) = conn.open_bi().await.unwrap();
        idle.push((raw, conn, send));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let late = Raw::new(SecretKey::generate()).await;
    let conn = late.connect(&host).await;
    if let Some(conn) = conn {
        let err = tokio::time::timeout(WAIT, conn.closed()).await.unwrap();
        assert!(
            matches!(err, ConnectionError::ApplicationClosed(c) if c.error_code.into_inner() == close::NOT_ALLOWED as u64)
        );
    }
    assert_eq!(host.event(|e| e.kind() == "rejected" && e.json["reason"] == "busy").await.json["alpn"], "local");
    // The idle ones time out after 5 s and free their slots.
    for (_, conn, _) in &idle {
        let _ = tokio::time::timeout(WAIT, conn.closed()).await;
    }
    let raw = Raw::new(SecretKey::generate()).await;
    assert!(raw.connect(&host).await.is_some());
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
    let other = Dev::start("host", Net::Loopback).await;
    configure(&other, &ca, "acct_b", "ses_b", Role::Host, now() + WEEK).await;
    let r = dial_local(&client, &other).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(other.event(kind("rejected")).await.json["reason"], "wrong_account");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_and_expiry_end_live_sessions() {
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
    let c = sid(&client.ok("dial_local", json!({ "endpoint_id": host.id, "addrs": [host.loopback()] })).await);
    let h = sid(&host.event(kind("stream_opened")).await.json);
    let r = host.ok("set_revoked", json!({ "revoked": ["ses_short"] })).await;
    assert_eq!(r["closed"], 1);
    assert_eq!(host.event(stream_event("stream_closed", h)).await.json["reason"], "revoked");
    let closed = client.event(stream_event("stream_closed", c)).await;
    assert_eq!(closed.json["code"], close::REVOKED);

    // Expiry of the peer's certificate closes it on the next sweep.
    host.ok("set_revoked", json!({ "revoked": [] })).await;
    let c = sid(&client.ok("dial_local", json!({ "endpoint_id": host.id, "addrs": [host.loopback()] })).await);
    let h = sid(&host.event(kind("stream_opened")).await.json);
    clock.advance(Duration::from_secs(601));
    assert_eq!(host.event(stream_event("stream_closed", h)).await.json["reason"], "expired");
    assert_eq!(client.event(stream_event("stream_closed", c)).await.json["code"], close::EXPIRED);

    // Sign-out: local_clear closes local sessions and turns the protocol off.
    clock.set_unix(t);
    let c = sid(&client.ok("dial_local", json!({ "endpoint_id": host.id, "addrs": [host.loopback()] })).await);
    let h = sid(&host.event(kind("stream_opened")).await.json);
    assert_eq!(host.ok("local_clear", json!({})).await["closed"], 1);
    assert_eq!(host.event(stream_event("stream_closed", h)).await.json["reason"], "cleared");
    assert_eq!(client.event(stream_event("stream_closed", c)).await.json["code"], close::REVOKED);
    let r = client.req("dial_local", json!({ "endpoint_id": host.id, "addrs": [host.loopback()] })).await;
    assert_eq!(r["ok"], false);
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
    assert_eq!(host.ok("status", json!({})).await["local"]["configured"], false);
    // Not configured: the local protocol is refused in the handshake.
    let raw = Raw::new(SecretKey::generate()).await;
    let cert = ca.issue("acct_a", "s1", Role::Client, &raw.id(), now(), now() + WEEK);
    assert!(raw.present(&host, &cert).await.is_err());
}
