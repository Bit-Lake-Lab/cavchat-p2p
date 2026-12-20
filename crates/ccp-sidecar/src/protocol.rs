//! The sidecar's line protocol: parsing commands, shaping replies and
//! events.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use ccp_core::{Engine, EngineError, Event, code, result_json};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use tokio::sync::mpsc;

use crate::writers::Writers;

/// Longest command line: a 2 MiB write in base64 and its envelope.
pub const MAX_LINE: usize = 4 * 1024 * 1024;

pub enum Line {
    Data,
    TooLong,
    Eof,
}

/// Reads one line into `buf` (without the newline). A line longer than
/// `max` is skipped whole and reported as [`Line::TooLong`].
pub async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R, buf: &mut Vec<u8>, max: usize) -> Line {
    buf.clear();
    let mut too_long = false;
    loop {
        let chunk = match r.fill_buf().await {
            Ok(c) => c,
            Err(_) => return Line::Eof,
        };
        if chunk.is_empty() {
            // EOF: a last line without newline still counts.
            return match (too_long, buf.is_empty()) {
                (true, _) => Line::TooLong,
                (false, true) => Line::Eof,
                (false, false) => Line::Data,
            };
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !too_long {
            let part = if done { &chunk[..take - 1] } else { &chunk[..take] };
            if buf.len() + part.len() > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(part);
            }
        }
        r.consume(take);
        if done {
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return if too_long { Line::TooLong } else { Line::Data };
        }
    }
}

pub fn too_long() -> String {
    reply(&Value::Null, Err(EngineError::new(code::TOO_LARGE, "the line is longer than 4 MiB")))
}

/// `{"id":…,"ok":true,…result}` or `{"id":…,"ok":false,"code","message"}`.
pub fn reply(id: &Value, result: ccp_core::Result<Value>) -> String {
    let mut out = Map::new();
    out.insert("id".into(), id.clone());
    if let Value::Object(fields) = result_json(result) {
        for (k, v) in fields {
            if k != "id" {
                out.insert(k, v);
            }
        }
    }
    Value::Object(out).to_string()
}

/// The engine's event with its bytes, if any, as base64 in `data`.
pub fn event_line(event: &Event) -> String {
    let mut v = event.json.clone();
    if let (Some(blob), Some(obj)) = (event.blob.as_ref(), v.as_object_mut()) {
        obj.insert("data".into(), Value::String(STANDARD.encode(blob)));
    }
    v.to_string()
}

fn decode_data(s: &str) -> Result<Bytes, EngineError> {
    ccp_core::util::b64_decode_lenient(s).map(Bytes::from).ok_or_else(|| EngineError::invalid("data is not base64"))
}

/// Whether a command's parameters carry secrets (the caller wipes the line).
pub fn carries_secrets(method: &str) -> bool {
    matches!(method, "start" | "local_config")
}

/// Runs one command line and returns its method. Commands run in stdin
/// order; those that wait on the network run concurrently
/// ([`runs_concurrently`]); `write` and `finish` go to their stream's queue
/// ([`Writers`]) before the next line is read, and reply once QUIC took the
/// bytes.
pub async fn handle(engine: &Engine, writers: &Writers, line: &[u8], out: &mpsc::Sender<String>) -> Option<String> {
    let mut msg: Value = match serde_json::from_slice(line) {
        Ok(v @ Value::Object(_)) => v,
        _ => {
            let _ = out.send(reply(&Value::Null, Err(EngineError::invalid("a line is one JSON object")))).await;
            return None;
        }
    };
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = msg.get("method").and_then(Value::as_str).map(str::to_owned) else {
        let _ = out.send(reply(&id, Err(EngineError::invalid("method is required")))).await;
        return None;
    };
    // Taken, not copied: the engine wipes the secrets in it after `start`
    // and `local_config`.
    let params = msg.get_mut("params").map(Value::take).unwrap_or_else(|| json!({}));
    if !params.is_object() {
        let _ = out.send(reply(&id, Err(EngineError::invalid("params must be an object")))).await;
        return Some(method);
    }
    let data = match msg.get("data") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match decode_data(s) {
            Ok(b) => Some(b),
            Err(e) => {
                let _ = out.send(reply(&id, Err(e))).await;
                return Some(method);
            }
        },
        Some(_) => {
            let _ = out.send(reply(&id, Err(EngineError::invalid("data must be base64 text")))).await;
            return Some(method);
        }
    };

    match method.as_str() {
        "write" => match write_args(&params, data) {
            Ok((stream_id, data)) => writers.write(id, stream_id, data).await,
            Err(e) => {
                let _ = out.send(reply(&id, Err(e))).await;
            }
        },
        "finish" => match ccp_core::config::stream_id(&params) {
            Ok(stream_id) => writers.finish(id, stream_id).await,
            Err(e) => {
                let _ = out.send(reply(&id, Err(e))).await;
            }
        },
        m if runs_concurrently(m) => {
            let engine = engine.clone();
            let out = out.clone();
            let method = method.clone();
            tokio::spawn(async move {
                let result = engine.request_value(&method, params, data).await;
                let _ = out.send(reply(&id, result)).await;
            });
        }
        _ => {
            let result = engine.request_value(&method, params, data).await;
            let _ = out.send(reply(&id, result)).await;
        }
    }
    Some(method)
}

/// Commands that wait on the network run beside the others; everything
/// else runs in stdin order, so `start` followed by `allow` just works.
fn runs_concurrently(method: &str) -> bool {
    matches!(method, "dial_path" | "dial_local" | "addr" | "network_changed")
}

fn write_args(params: &Value, data: Option<Bytes>) -> ccp_core::Result<(u64, Bytes)> {
    let stream_id = ccp_core::config::stream_id(params)?;
    let data = match (data, params.get("data").and_then(Value::as_str)) {
        (Some(d), _) => d,
        (None, Some(s)) => decode_data(s)?,
        (None, None) => return Err(EngineError::invalid("nothing to write: give data")),
    };
    if data.len() > ccp_core::stream::MAX_WRITE {
        return Err(EngineError::new(code::TOO_LARGE, "a write is at most 2 MiB"));
    }
    Ok((stream_id, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn lines(input: &[u8], max: usize) -> Vec<Result<String, ()>> {
        let mut r = tokio::io::BufReader::with_capacity(4, input);
        let mut buf = Vec::new();
        let mut out = Vec::new();
        loop {
            match read_line(&mut r, &mut buf, max).await {
                Line::Eof => return out,
                Line::TooLong => out.push(Err(())),
                Line::Data => out.push(Ok(String::from_utf8(buf.clone()).unwrap())),
            }
        }
    }

    #[tokio::test]
    async fn lines_are_split_capped_and_skipped_whole() {
        let got = lines(b"ab\r\n0123456789\ncd\nlast", 5).await;
        assert_eq!(got, vec![Ok("ab".into()), Err(()), Ok("cd".into()), Ok("last".into())]);
        assert_eq!(lines(b"", 5).await, vec![]);
        assert_eq!(lines(b"0123456789", 5).await, vec![Err(())]);
    }

    #[test]
    fn replies_and_events() {
        let ok = reply(&json!(7), Ok(json!({ "stream_id": 3 })));
        assert_eq!(serde_json::from_str::<Value>(&ok).unwrap(), json!({ "id": 7, "ok": true, "stream_id": 3 }));
        let err = reply(&json!("a"), Err(EngineError::new(code::NO_STREAM, "no such stream")));
        let v: Value = serde_json::from_str(&err).unwrap();
        assert_eq!(
            (v["id"].as_str(), v["ok"].as_bool(), v["code"].as_str()),
            (Some("a"), Some(false), Some("NO_STREAM"))
        );
        let mut e = Event::new(json!({ "type": "stream_end", "stream_id": 1 }));
        let v: Value = serde_json::from_str(&event_line(&e)).unwrap();
        assert_eq!(v, json!({ "type": "stream_end", "stream_id": 1 }));
        e.blob = Some(Bytes::from_static(b"hi"));
        let v: Value = serde_json::from_str(&event_line(&e)).unwrap();
        assert_eq!(v["data"], "aGk=");
    }
}
