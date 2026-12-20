//! C ABI (`include/ccp.h`) and, with the `jni` feature, the JNI exports of
//! `com.bitlakelab.cavchat.p2p.CcpNative`, for the cavchat-p2p engine
//! (`ccp-core`).
//!
//! Every engine has its own tokio runtime (2 threads). Calls block: hosts
//! make them from background threads, never from the main thread. No panic
//! crosses the boundary.
//!
//! Strings and bytes returned are freed with [`ccp_free_string`] and
//! [`ccp_free_bytes`].
//!
//! Engine handles, in C and in JNI, are ids in one registry, never pointers
//! the library dereferences: freeing an engine while another thread waits
//! in `ccp_next_event` leaves nothing dangling (that call returns when its
//! wait ends, and the engine shuts down with the last reference).
//!
//! The handle and runtime design follows the Neo Mambí engine's FFI
//! (`neo_mambi_p2p/crates/nmp-ffi`); see `NOTICE`.

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use ccp_core::{Engine, EngineError, Event, code};

#[cfg(feature = "jni")]
mod jni_exports;

/// [`ccp_write`]: no such stream, or the engine is not started.
pub const CCP_WRITE_NO_STREAM: i64 = -1;
/// [`ccp_write`]: the stream closed before the bytes went out.
pub const CCP_WRITE_CLOSED: i64 = -2;
/// [`ccp_write`]: more than 2 MiB in one write.
pub const CCP_WRITE_TOO_LARGE: i64 = -3;
/// [`ccp_write`]: NULL engine or data.
pub const CCP_WRITE_INVALID: i64 = -4;
/// [`ccp_write`]: any other failure.
pub const CCP_WRITE_INTERNAL: i64 = -5;

const PANIC_REPLY: &str = r#"{"ok":false,"code":"INTERNAL","message":"engine panic"}"#;

/// An engine with its runtime. Shared by the C ABI and JNI.
pub struct Handle {
    rt: Option<tokio::runtime::Runtime>,
    engine: Engine,
}

impl Handle {
    pub fn new() -> Option<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("ccp-engine")
            .enable_all()
            .build()
            .ok()?;
        Some(Self { rt: Some(rt), engine: Engine::new() })
    }

    fn rt(&self) -> &tokio::runtime::Runtime {
        // None only inside Drop.
        self.rt.as_ref().expect("runtime alive until Drop")
    }

    /// Runs a command and returns the JSON reply.
    pub fn request(&self, method: &str, json: &str, blob: Option<Bytes>) -> String {
        catch_unwind(AssertUnwindSafe(|| self.rt().block_on(self.engine.request(method, json, blob))))
            .unwrap_or_else(|_| PANIC_REPLY.to_owned())
    }

    /// The next event, or `None` if none arrives within `timeout_ms`.
    pub fn next_event(&self, timeout_ms: u32) -> Option<Event> {
        catch_unwind(AssertUnwindSafe(|| {
            self.rt().block_on(self.engine.next_event(Duration::from_millis(timeout_ms as u64)))
        }))
        .ok()
        .flatten()
    }

    /// Writes stream bytes; returns once QUIC took them. Bytes written, or
    /// one of the `CCP_WRITE_*` codes.
    pub fn write(&self, stream_id: u64, data: Bytes) -> i64 {
        match catch_unwind(AssertUnwindSafe(|| self.rt().block_on(self.engine.write(stream_id, data)))) {
            Ok(Ok(n)) => n as i64,
            Ok(Err(e)) => write_code(&e),
            Err(_) => CCP_WRITE_INTERNAL,
        }
    }
}

fn write_code(e: &EngineError) -> i64 {
    match e.code {
        code::NO_STREAM | code::NOT_STARTED => CCP_WRITE_NO_STREAM,
        code::STREAM_CLOSED | code::SHUTDOWN => CCP_WRITE_CLOSED,
        code::TOO_LARGE => CCP_WRITE_TOO_LARGE,
        code::INVALID_ARGS => CCP_WRITE_INVALID,
        _ => CCP_WRITE_INTERNAL,
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            let engine = self.engine.clone();
            let _ = catch_unwind(AssertUnwindSafe(|| {
                rt.block_on(async {
                    let _ = tokio::time::timeout(Duration::from_secs(4), engine.request("shutdown", "", None)).await;
                })
            }));
            rt.shutdown_timeout(Duration::from_secs(1));
        }
    }
}

/// An event's JSON, serialized.
pub fn event_json(event: &Event) -> String {
    event.json.to_string()
}

/// The live engines by id, for C and JNI.
pub(crate) mod registry {
    use super::*;

    fn map() -> &'static Mutex<HashMap<u64, Arc<Handle>>> {
        static R: OnceLock<Mutex<HashMap<u64, Arc<Handle>>>> = OnceLock::new();
        R.get_or_init(Default::default)
    }

    // 0 is never an id (NULL in C).
    static NEXT: AtomicU64 = AtomicU64::new(1);

    pub fn insert(handle: Handle) -> u64 {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        map().lock().unwrap_or_else(|p| p.into_inner()).insert(id, Arc::new(handle));
        id
    }

    pub fn get(id: u64) -> Option<Arc<Handle>> {
        map().lock().unwrap_or_else(|p| p.into_inner()).get(&id).cloned()
    }

    pub fn remove(id: u64) -> Option<Arc<Handle>> {
        map().lock().unwrap_or_else(|p| p.into_inner()).remove(&id)
    }
}

// ---- C ABI ----

/// Opaque engine for C: a registry id carried as a pointer, never
/// dereferenced.
pub struct CcpEngine {
    _private: [u8; 0],
}

fn engine_id(engine: *mut CcpEngine) -> u64 {
    engine as usize as u64
}

fn engine(engine: *mut CcpEngine) -> Option<Arc<Handle>> {
    if engine.is_null() { None } else { registry::get(engine_id(engine)) }
}

/// Creates a stopped engine (send it `start`). NULL if the runtime could
/// not be created.
#[unsafe(no_mangle)]
pub extern "C" fn ccp_engine_new() -> *mut CcpEngine {
    match catch_unwind(Handle::new) {
        Ok(Some(h)) => registry::insert(h) as usize as *mut CcpEngine,
        _ => std::ptr::null_mut(),
    }
}

/// Shuts the engine down and frees it. Safe while other threads still call
/// it: their calls end with an error (or when their wait ends) and the
/// engine stops with the last of them. A freed or unknown handle is
/// ignored.
///
/// # Safety
/// `engine` comes from [`ccp_engine_new`] (or is NULL).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccp_engine_free(engine: *mut CcpEngine) {
    if engine.is_null() {
        return;
    }
    let handle = registry::remove(engine_id(engine));
    // The (blocking) shutdown happens outside the registry lock.
    let _ = catch_unwind(AssertUnwindSafe(move || drop(handle)));
}

/// Runs a command (blocking). Returns JSON `{"ok":true,…}` or
/// `{"ok":false,"code","message"}`; free it with [`ccp_free_string`].
///
/// # Safety
/// `method` and `json` are valid C strings (`json` may be NULL = `{}`);
/// `blob` points to `blob_len` bytes or is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccp_request(
    engine: *mut CcpEngine,
    method: *const c_char,
    json: *const c_char,
    blob: *const u8,
    blob_len: usize,
) -> *mut c_char {
    let Some(engine) = self::engine(engine) else {
        return to_c(r#"{"ok":false,"code":"INVALID_ARGS","message":"no such engine"}"#);
    };
    // SAFETY: the host passes valid C strings.
    let method = unsafe { c_str(method) };
    let json = unsafe { c_str(json) };
    let blob = if blob.is_null() || blob_len == 0 {
        None
    } else {
        // SAFETY: the host guarantees `blob_len` readable bytes.
        Some(Bytes::copy_from_slice(unsafe { std::slice::from_raw_parts(blob, blob_len) }))
    };
    let reply = engine.request(&method, &json, blob);
    if method == "start" {
        // The parameters may carry the secret key.
        wipe(json);
    }
    to_c(&reply)
}

/// Waits up to `timeout_ms` for the next event (blocking). NULL if none
/// arrived. The bytes of a `stream_data` event come out through
/// `blob`/`blob_len` (free them with [`ccp_free_bytes`]); otherwise NULL/0.
///
/// Taking the event frees its bytes from the engine's receive budget: a host
/// that stops polling stops the peer.
///
/// # Safety
/// `blob` and `blob_len` are NULL or valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccp_next_event(
    engine: *mut CcpEngine,
    timeout_ms: u32,
    blob: *mut *mut u8,
    blob_len: *mut usize,
) -> *mut c_char {
    // SAFETY: optional out pointers.
    unsafe {
        if !blob.is_null() {
            *blob = std::ptr::null_mut();
        }
        if !blob_len.is_null() {
            *blob_len = 0;
        }
    }
    let Some(engine) = self::engine(engine) else { return std::ptr::null_mut() };
    let Some(event) = engine.next_event(timeout_ms) else { return std::ptr::null_mut() };
    if let Some(bytes) = event.blob.as_ref().filter(|b| !b.is_empty())
        && !blob.is_null()
        && !blob_len.is_null()
    {
        let boxed: Box<[u8]> = bytes.to_vec().into_boxed_slice();
        let len = boxed.len();
        // SAFETY: out pointers checked above.
        unsafe {
            *blob = Box::into_raw(boxed) as *mut u8;
            *blob_len = len;
        }
    }
    to_c(&event_json(&event))
}

/// Writes `len` bytes to a stream (blocking until QUIC took them, so a slow
/// peer slows the caller). Returns the bytes written (`len`) or a negative
/// `CCP_WRITE_*` code. At most 2 MiB per call.
///
/// # Safety
/// `data` points to `len` readable bytes (or is NULL with `len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccp_write(engine: *mut CcpEngine, stream_id: u64, data: *const u8, len: usize) -> i64 {
    let Some(engine) = self::engine(engine) else { return CCP_WRITE_INVALID };
    let data = if len == 0 {
        Bytes::new()
    } else if data.is_null() {
        return CCP_WRITE_INVALID;
    } else {
        // SAFETY: the host guarantees `len` readable bytes.
        Bytes::copy_from_slice(unsafe { std::slice::from_raw_parts(data, len) })
    };
    engine.write(stream_id, data)
}

/// Frees a string returned by this library.
///
/// # Safety
/// `s` comes from this library and is not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccp_free_string(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: created with CString::into_raw.
        drop(unsafe { CString::from_raw(s) });
    }
}

/// Frees bytes returned by [`ccp_next_event`].
///
/// # Safety
/// `ptr`/`len` come from this library and are not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccp_free_bytes(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        // SAFETY: created with Box<[u8]>::into_raw of exactly `len` bytes.
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) });
    }
}

/// The engine's version (static string, do not free).
#[unsafe(no_mangle)]
pub extern "C" fn ccp_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

unsafe fn c_str(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: the caller guarantees a valid C string.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// Overwrites a copy that held secret material before it is freed.
pub(crate) fn wipe(mut s: String) {
    zeroize::Zeroize::zeroize(&mut s);
}

fn to_c(s: &str) -> *mut c_char {
    // The engine's JSON never contains NUL; just in case, cut there.
    let s = s.split('\0').next().unwrap_or("");
    CString::new(s).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}
