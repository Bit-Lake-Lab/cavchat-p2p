//! The sidecar end to end: two `cavchat-p2p` processes driven through
//! their stdio, as CavCode does.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(10);

struct Sidecar {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Value>,
    next_id: u64,
    /// Lines read while waiting for something else.
    backlog: Vec<Value>,
}

impl Sidecar {
    fn spawn() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cavchat-p2p"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn cavchat-p2p");
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let v: Value = serde_json::from_str(&line).expect("stdout carries JSON lines only");
                if tx.send(v).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        Self { child, stdin, lines, next_id: 1, backlog: Vec::new() }
    }

    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn submit(&mut self, method: &str, params: Value, data: Option<&str>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(d) = data {
            msg["data"] = json!(d);
        }
        self.send(&msg.to_string());
        id
    }

    fn wait(&mut self, pred: impl Fn(&Value) -> bool) -> Value {
        if let Some(i) = self.backlog.iter().position(&pred) {
            return self.backlog.remove(i);
        }
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(v) if pred(&v) => return v,
                Ok(v) => self.backlog.push(v),
                Err(RecvTimeoutError::Timeout) => panic!("the expected line did not arrive"),
                Err(RecvTimeoutError::Disconnected) => panic!("the sidecar closed stdout"),
            }
        }
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.submit(method, params, None);
        self.wait(|v| v["id"] == id)
    }

    fn ok(&mut self, method: &str, params: Value) -> Value {
        let v = self.call(method, params);
        assert_eq!(v["ok"], true, "{method}: {v}");
        v
    }

    fn event(&mut self, kind: &str) -> Value {
        self.wait(|v| v.get("id").is_none() && v["type"] == kind)
    }

    /// Closes stdin and waits for the exit status.
    fn close(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the sidecar did not exit after stdin closed");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn b64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn unb64(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

#[test]
fn two_sidecars_carry_a_stream() {
    let mut host = Sidecar::spawn();
    let mut client = Sidecar::spawn();
    let c = client.ok("start", json!({ "role": "client", "no_relays": true }));
    // Commands keep stdin order: start, allow and status without waiting.
    let start = host.submit("start", json!({ "role": "host", "no_relays": true }), None);
    let allow =
        host.submit("allow", json!({ "endpoint_id": c["endpoint_id"], "offer": "o1", "channel": "ch_1" }), None);
    let status = host.submit("status", json!({}), None);
    let h = host.wait(|v| v["id"] == start);
    assert_eq!(h["ok"], true, "{h}");
    assert_eq!(host.wait(|v| v["id"] == allow)["entries"], 1);
    assert_eq!(host.wait(|v| v["id"] == status)["allowlist"], 1);
    let port = h["port"].as_u64().unwrap();
    let r = client.ok(
        "dial_path",
        json!({ "endpoint_id": h["endpoint_id"], "direct_addrs": [format!("127.0.0.1:{port}")], "tag": "remote-1" }),
    );
    let cs = r["stream_id"].as_u64().unwrap();
    let opened = client.event("stream_opened");
    assert_eq!(opened["tag"], "remote-1");

    // Writes keep stdin order even when their replies come later.
    let chunks: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 100_000]).collect();
    let ids: Vec<u64> =
        chunks.iter().map(|ch| client.submit("write", json!({ "stream_id": cs }), Some(&b64(ch)))).collect();
    for id in ids {
        let v = client.wait(|v| v["id"] == id);
        assert_eq!(v["written"], 100_000, "{v}");
    }
    let hs = host.event("stream_opened")["stream_id"].as_u64().unwrap();
    let mut got = Vec::new();
    while got.len() < 2_000_000 {
        let e = host.event("stream_data");
        assert_eq!(e["stream_id"], hs);
        got.extend(unb64(e["data"].as_str().unwrap()));
    }
    assert_eq!(got, chunks.concat());

    host.ok("write", json!({ "stream_id": hs, "data": b64(b"pong") }));
    assert_eq!(unb64(client.event("stream_data")["data"].as_str().unwrap()), b"pong");

    // Bad lines get replies, never a crash.
    client.send("not json");
    assert_eq!(client.wait(|v| v["id"].is_null() && v["ok"] == false)["code"], "INVALID_ARGS");
    assert_eq!(client.call("nope", json!({}))["code"], "UNKNOWN_METHOD");
    let id = client.submit("write", json!({ "stream_id": cs }), Some("***"));
    assert_eq!(client.wait(|v| v["id"] == id)["code"], "INVALID_ARGS");
    client.send(&format!("{{\"id\":\"big\",\"method\":\"status\",\"pad\":\"{}\"}}", "x".repeat(5 * 1024 * 1024)));
    assert_eq!(client.wait(|v| v["id"].is_null() && v["code"] == "TOO_LARGE")["ok"], false);
    assert_eq!(client.ok("status", json!({}))["role"], "client");

    // The client process goes away: the host sees the stream close.
    assert!(client.close().success());
    let closed = host.event("stream_closed");
    assert_eq!(closed["stream_id"], hs);
    assert!(host.close().success());
}
