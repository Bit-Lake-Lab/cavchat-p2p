//! Smoke test through the C ABI only: two engines, an allowlisted dial,
//! bytes both ways through `ccp_write` and `ccp_next_event`.

use std::ffi::{CStr, CString, c_char};
use std::time::{Duration, Instant};

use ccp_ffi::*;
use serde_json::{Value, json};

struct Engine(*mut CcpEngine);

// The engine is thread-safe; the raw pointer just is not marked so.
unsafe impl Send for Engine {}
unsafe impl Sync for Engine {}

impl Engine {
    fn new() -> Self {
        let e = ccp_engine_new();
        assert!(!e.is_null());
        Self(e)
    }

    fn req(&self, method: &str, params: Value) -> Value {
        let m = CString::new(method).unwrap();
        let p = CString::new(params.to_string()).unwrap();
        unsafe {
            let out = ccp_request(self.0, m.as_ptr(), p.as_ptr(), std::ptr::null(), 0);
            let v = take_string(out);
            serde_json::from_str(&v).unwrap()
        }
    }

    fn ok(&self, method: &str, params: Value) -> Value {
        let v = self.req(method, params);
        assert_eq!(v["ok"], true, "{method}: {v}");
        v
    }

    fn event(&self, pred: impl Fn(&Value) -> bool) -> (Value, Vec<u8>) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let mut blob: *mut u8 = std::ptr::null_mut();
            let mut len = 0usize;
            let out = unsafe { ccp_next_event(self.0, 500, &mut blob, &mut len) };
            if out.is_null() {
                continue;
            }
            let json: Value = serde_json::from_str(&unsafe { take_string(out) }).unwrap();
            let bytes = if blob.is_null() {
                Vec::new()
            } else {
                let v = unsafe { std::slice::from_raw_parts(blob, len) }.to_vec();
                unsafe { ccp_free_bytes(blob, len) };
                v
            };
            if pred(&json) {
                return (json, bytes);
            }
        }
        panic!("the expected event did not arrive");
    }

    fn write(&self, stream: u64, data: &[u8]) -> i64 {
        unsafe { ccp_write(self.0, stream, data.as_ptr(), data.len()) }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { ccp_engine_free(self.0) };
    }
}

unsafe fn take_string(p: *mut c_char) -> String {
    assert!(!p.is_null());
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    unsafe { ccp_free_string(p) };
    s
}

#[test]
fn two_engines_through_the_c_abi() {
    let version = unsafe { CStr::from_ptr(ccp_version()) }.to_str().unwrap();
    assert_eq!(version, env!("CARGO_PKG_VERSION"));

    let host = Engine::new();
    let client = Engine::new();
    let h = host.ok("start", json!({ "role": "host", "no_relays": true }));
    let c = client.ok("start", json!({ "role": "client", "no_relays": true }));
    assert!(h["secret_key"].is_string(), "a generated key is returned once");
    let host_id = h["endpoint_id"].as_str().unwrap();
    let port = h["port"].as_u64().unwrap();

    host.ok("allow", json!({ "endpoint_id": c["endpoint_id"], "offer": "o1" }));
    let r = client.ok("dial_path", json!({ "endpoint_id": host_id, "direct_addrs": [format!("127.0.0.1:{port}")] }));
    let cs = r["stream_id"].as_u64().unwrap();
    assert_eq!(client.write(cs, b"hello"), 5);

    let (opened, _) = host.event(|e| e["type"] == "stream_opened");
    let hs = opened["stream_id"].as_u64().unwrap();
    let (data, bytes) = host.event(|e| e["type"] == "stream_data");
    assert_eq!(data["stream_id"], hs);
    assert_eq!(bytes, b"hello");

    assert_eq!(host.write(hs, b"world!"), 6);
    let (_, bytes) = client.event(|e| e["type"] == "stream_data");
    assert_eq!(bytes, b"world!");

    // Errors are codes, never panics.
    assert_eq!(client.write(999, b"x"), CCP_WRITE_NO_STREAM);
    assert_eq!(unsafe { ccp_write(client.0, cs, std::ptr::null(), 3) }, CCP_WRITE_INVALID);
    assert_eq!(client.write(cs, &vec![0u8; 3 * 1024 * 1024]), CCP_WRITE_TOO_LARGE);
    let v = unsafe {
        let m = CString::new("status").unwrap();
        take_string(ccp_request(std::ptr::null_mut(), m.as_ptr(), std::ptr::null(), std::ptr::null(), 0))
    };
    assert!(v.contains("INVALID_ARGS"));
    assert_eq!(client.req("bogus", json!({}))["code"], "UNKNOWN_METHOD");

    host.ok("close", json!({ "stream_id": hs }));
    client.event(|e| e["type"] == "stream_closed" && e["stream_id"] == cs);
    assert_eq!(client.write(cs, b"x"), CCP_WRITE_NO_STREAM);
}

/// Freeing an engine while other threads wait in `ccp_next_event` and call
/// `ccp_request` is safe: their calls end, nothing dangles, and the freed
/// handle answers with errors afterwards.
#[test]
fn free_while_other_threads_use_the_engine() {
    for _ in 0..3 {
        let e = Engine::new();
        e.ok("start", json!({ "role": "client", "no_relays": true }));
        let raw = e.0 as usize;
        let waiters: Vec<_> = (0..3)
            .map(|i| {
                std::thread::spawn(move || {
                    let p = raw as *mut CcpEngine;
                    let deadline = Instant::now() + Duration::from_millis(1500);
                    while Instant::now() < deadline {
                        if i == 0 {
                            let m = CString::new("status").unwrap();
                            let out = unsafe { ccp_request(p, m.as_ptr(), std::ptr::null(), std::ptr::null(), 0) };
                            let _ = unsafe { take_string(out) };
                        } else {
                            let out = unsafe { ccp_next_event(p, 200, std::ptr::null_mut(), std::ptr::null_mut()) };
                            if !out.is_null() {
                                unsafe { ccp_free_string(out) };
                            }
                        }
                    }
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        drop(e);
        for w in waiters {
            w.join().expect("a thread crashed after the engine was freed");
        }
        // The freed handle is an unknown engine now, and freeing it again
        // does nothing.
        let p = raw as *mut CcpEngine;
        let m = CString::new("status").unwrap();
        let v = unsafe { take_string(ccp_request(p, m.as_ptr(), std::ptr::null(), std::ptr::null(), 0)) };
        assert!(v.contains("INVALID_ARGS"), "{v}");
        assert!(unsafe { ccp_next_event(p, 0, std::ptr::null_mut(), std::ptr::null_mut()) }.is_null());
        assert_eq!(unsafe { ccp_write(p, 1, b"x".as_ptr(), 1) }, CCP_WRITE_INVALID);
        unsafe { ccp_engine_free(p) };
    }
}
