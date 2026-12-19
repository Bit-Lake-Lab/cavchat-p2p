//! JNI exports of `com.bitlakelab.cavchat.p2p.CcpNative`:
//!
//! ```kotlin
//! object CcpNative {
//!     @JvmStatic external fun create(): Long
//!     @JvmStatic external fun destroy(h: Long)
//!     @JvmStatic external fun request(h: Long, method: String, json: String, blob: ByteArray?): String
//!     // u32 big-endian JSON length + UTF-8 JSON + the event's bytes; null if no event arrived.
//!     @JvmStatic external fun nextEvent(h: Long, timeoutMs: Int): ByteArray?
//!     // Bytes written, or a negative CCP_WRITE_* code (see ccp.h).
//!     @JvmStatic external fun write(h: Long, streamId: Long, data: ByteArray): Long
//! }
//! ```
//!
//! Handles are ids in a registry, not pointers: a `destroy` while another
//! thread waits in `nextEvent` leaves nothing dangling; that thread returns
//! when its wait ends and the engine shuts down with the last reference.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use bytes::Bytes;
use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jbyteArray, jint, jlong, jstring};

use crate::{CCP_WRITE_INVALID, CCP_WRITE_NO_STREAM, Handle, event_json};

fn registry() -> &'static Mutex<HashMap<i64, Arc<Handle>>> {
    static R: OnceLock<Mutex<HashMap<i64, Arc<Handle>>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

static NEXT: AtomicI64 = AtomicI64::new(1);

fn get(h: jlong) -> Option<Arc<Handle>> {
    registry().lock().unwrap_or_else(|p| p.into_inner()).get(&h).cloned()
}

fn new_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    if s.is_null() {
        return String::new();
    }
    env.get_string(s).map(Into::into).unwrap_or_default()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bitlakelab_cavchat_p2p_CcpNative_create(_env: JNIEnv, _c: JClass) -> jlong {
    let Ok(Some(handle)) = std::panic::catch_unwind(Handle::new) else { return 0 };
    let h = NEXT.fetch_add(1, Ordering::Relaxed);
    registry().lock().unwrap_or_else(|p| p.into_inner()).insert(h, Arc::new(handle));
    h
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bitlakelab_cavchat_p2p_CcpNative_destroy(_env: JNIEnv, _c: JClass, h: jlong) {
    let handle = registry().lock().unwrap_or_else(|p| p.into_inner()).remove(&h);
    // The (blocking) shutdown happens outside the registry lock.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(handle)));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bitlakelab_cavchat_p2p_CcpNative_request(
    mut env: JNIEnv,
    _c: JClass,
    h: jlong,
    method: JString,
    json: JString,
    blob: JByteArray,
) -> jstring {
    let method = jstr(&mut env, &method);
    let json = jstr(&mut env, &json);
    let blob = if blob.is_null() {
        None
    } else {
        env.convert_byte_array(&blob).ok().filter(|b| !b.is_empty()).map(Bytes::from)
    };
    let out = match get(h) {
        Some(handle) => handle.request(&method, &json, blob),
        None => r#"{"ok":false,"code":"INVALID_ARGS","message":"unknown handle"}"#.to_owned(),
    };
    new_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bitlakelab_cavchat_p2p_CcpNative_nextEvent(
    env: JNIEnv,
    _c: JClass,
    h: jlong,
    timeout_ms: jint,
) -> jbyteArray {
    let Some(handle) = get(h) else { return std::ptr::null_mut() };
    let Some(event) = handle.next_event(timeout_ms.max(0) as u32) else { return std::ptr::null_mut() };
    drop(handle);
    let json = event_json(&event);
    let blob = event.blob.as_deref().unwrap_or_default();
    let mut out = Vec::with_capacity(4 + json.len() + blob.len());
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(json.as_bytes());
    out.extend_from_slice(blob);
    // The event (and its hold on the receive budget) ends here.
    drop(event);
    env.byte_array_from_slice(&out).map(|a| a.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bitlakelab_cavchat_p2p_CcpNative_write(
    env: JNIEnv,
    _c: JClass,
    h: jlong,
    stream_id: jlong,
    data: JByteArray,
) -> jlong {
    if data.is_null() || stream_id < 0 {
        return CCP_WRITE_INVALID;
    }
    let Ok(bytes) = env.convert_byte_array(&data) else { return CCP_WRITE_INVALID };
    match get(h) {
        Some(handle) => handle.write(stream_id as u64, Bytes::from(bytes)),
        None => CCP_WRITE_NO_STREAM,
    }
}
