//! Streams handed to the caller: one QUIC connection with one bidirectional
//! stream each, on `cavcode/path/1` or (after the certificate exchange)
//! `cavcode/local/1`.
//!
//! Per stream the engine runs a writer (ordered, bounded queue: a write
//! returns when QUIC took the bytes, which waits for flow control), a reader
//! (chunks of at most [`READ_CHUNK`] into the stream lane, which waits for the
//! caller) and a path watcher. The stream lane carries, in order:
//! `stream_opened`, then `stream_data` / `path_changed` / `stream_end`, and
//! last `stream_closed`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use iroh::EndpointId;
use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream, VarInt};
use n0_future::StreamExt;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::error::{EngineError, Result, code};
use crate::events::EventSink;
use crate::gate::Alpn;
use crate::local::Verified;
use crate::lock;
use crate::path::PathState;
use crate::util::short;

/// Streams open at most (8 clients, a few attempts each).
pub const MAX_STREAMS: usize = 64;
/// Streams per remote endpoint and protocol at most.
pub const MAX_PER_ENDPOINT: usize = 4;
/// Bytes per write at most (a frame is at most 1,048,596 bytes).
pub const MAX_WRITE: usize = 2 * 1024 * 1024;
/// Writes queued per stream at most.
pub const WRITE_QUEUE: usize = 2;
/// Bytes per `stream_data` event at most.
pub const READ_CHUNK: usize = 64 * 1024;

/// What a stream is, fixed at open.
#[derive(Debug, Clone)]
pub struct StreamMeta {
    pub alpn: Alpn,
    /// The remote endpoint of the connection (on a local session, the
    /// peer's ephemeral local endpoint).
    pub endpoint: EndpointId,
    pub dialed: bool,
    /// Caller's correlation tag of a dial, echoed in `stream_opened`.
    pub tag: Option<String>,
    /// Path, accepted: the allowlist offers of this endpoint at accept time.
    pub offers: Vec<String>,
    /// Path, accepted: the channels of those offers.
    pub channels: Vec<String>,
    /// Local: the peer's verified certificate.
    pub peer: Option<Verified>,
    /// Local: our local endpoint the connection runs on.
    pub local: Option<EndpointId>,
}

impl StreamMeta {
    pub fn path(endpoint: EndpointId, dialed: bool, tag: Option<String>) -> Self {
        Self { alpn: Alpn::Path, endpoint, dialed, tag, offers: vec![], channels: vec![], peer: None, local: None }
    }

    pub fn local(endpoint: EndpointId, dialed: bool, tag: Option<String>, peer: Verified, local: EndpointId) -> Self {
        Self {
            alpn: Alpn::Local,
            endpoint,
            dialed,
            tag,
            offers: vec![],
            channels: vec![],
            peer: Some(peer),
            local: Some(local),
        }
    }
}

/// Why a stream may not open after all: the QUIC close code and the error
/// the command returns.
pub type Refusal = (u32, EngineError);

enum WriteOp {
    Data(Bytes, oneshot::Sender<Result<usize>>),
    Finish(oneshot::Sender<Result<()>>),
}

#[derive(Debug)]
pub struct Stream {
    pub id: u64,
    pub meta: StreamMeta,
    pub conn: Connection,
    writes: mpsc::Sender<WriteOp>,
    path: Mutex<PathState>,
    /// Why the engine closed it (sent in `stream_closed`).
    close_reason: Mutex<Option<&'static str>>,
}

impl std::fmt::Debug for WriteOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteOp::Data(d, _) => write!(f, "Data({} bytes)", d.len()),
            WriteOp::Finish(_) => f.write_str("Finish"),
        }
    }
}

impl Stream {
    pub fn path(&self) -> PathState {
        *lock(&self.path)
    }

    /// Closes the connection. `reason` is what `stream_closed` reports.
    pub fn close(&self, code: u32, reason: &'static str) {
        lock(&self.close_reason).get_or_insert(reason);
        self.conn.close(VarInt::from_u32(code), reason.as_bytes());
    }

    /// Queues a write (waits for room in the queue). The receiver resolves
    /// when QUIC took the bytes.
    pub async fn submit_write(&self, data: Bytes) -> Result<oneshot::Receiver<Result<usize>>> {
        if data.len() > MAX_WRITE {
            return Err(EngineError::new(code::TOO_LARGE, "a write is at most 2 MiB"));
        }
        let (tx, rx) = oneshot::channel();
        self.writes
            .send(WriteOp::Data(data, tx))
            .await
            .map_err(|_| EngineError::new(code::STREAM_CLOSED, "the stream is closed"))?;
        Ok(rx)
    }

    /// Ends this side of the stream after the queued writes.
    pub async fn finish(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.writes
            .send(WriteOp::Finish(tx))
            .await
            .map_err(|_| EngineError::new(code::STREAM_CLOSED, "the stream is closed"))?;
        rx.await.unwrap_or_else(|_| Err(EngineError::new(code::STREAM_CLOSED, "the stream is closed")))
    }

    /// The fields of `stream_opened` and `stream_info`.
    pub fn describe(&self) -> Value {
        let mut v = json!({
            "stream_id": self.id,
            "alpn": self.meta.alpn.as_str(),
            "endpoint_id": self.meta.endpoint.to_string(),
            "dialed": self.meta.dialed,
        });
        let path = self.path().to_json();
        if let (Some(obj), Some(p)) = (v.as_object_mut(), path.as_object()) {
            obj.extend(p.clone());
        }
        if let Some(tag) = &self.meta.tag {
            v["tag"] = json!(tag);
        }
        if self.meta.alpn == Alpn::Path && !self.meta.dialed {
            v["offers"] = json!(self.meta.offers);
        }
        if let Some(Verified { payload: p, .. }) = &self.meta.peer {
            v["peer"] = json!({ "acct": p.acct, "dev": p.dev, "sid": p.sid, "role": p.role, "exp": p.exp });
        }
        v
    }
}

/// The live streams.
#[derive(Debug, Default)]
pub struct StreamTable {
    map: Mutex<HashMap<u64, Arc<Stream>>>,
    next: AtomicU64,
}

impl StreamTable {
    pub fn get(&self, id: u64) -> Option<Arc<Stream>> {
        lock(&self.map).get(&id).cloned()
    }

    pub fn require(&self, id: u64) -> Result<Arc<Stream>> {
        self.get(id).ok_or_else(|| EngineError::new(code::NO_STREAM, "no stream with that id"))
    }

    pub fn all(&self) -> Vec<Arc<Stream>> {
        lock(&self.map).values().cloned().collect()
    }

    pub fn len(&self) -> usize {
        lock(&self.map).len()
    }

    pub fn is_empty(&self) -> bool {
        lock(&self.map).is_empty()
    }

    /// Whether another stream for `endpoint` on `alpn` fits.
    pub fn has_room(&self, endpoint: &EndpointId, alpn: Alpn) -> bool {
        let map = lock(&self.map);
        map.len() < MAX_STREAMS
            && map.values().filter(|s| s.meta.endpoint == *endpoint && s.meta.alpn == alpn).count() < MAX_PER_ENDPOINT
    }

    fn remove(&self, id: u64) {
        lock(&self.map).remove(&id);
    }
}

/// Registers a stream, announces it with `stream_opened` and starts its
/// tasks. `admit` runs under the table's lock, so a check in it and a sweep
/// of the table that follows a change (revocation, sign-out, disallow) never
/// miss each other. On failure the connection is closed: `LIMIT` when the
/// table is full, `admit`'s code when it refuses.
#[allow(clippy::too_many_arguments)]
pub async fn open(
    table: &Arc<StreamTable>,
    events: &EventSink,
    cancel: &CancellationToken,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    meta: StreamMeta,
    admit: impl FnOnce() -> std::result::Result<(), Refusal>,
) -> Result<Arc<Stream>> {
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let refuse = |code: u32, e: EngineError| {
        conn.close(VarInt::from_u32(code), e.reason.unwrap_or(e.code).as_bytes());
        Err(e)
    };
    let stream = {
        let mut map = lock(&table.map);
        let same = map.values().filter(|s| s.meta.endpoint == meta.endpoint && s.meta.alpn == meta.alpn).count();
        if map.len() >= MAX_STREAMS || same >= MAX_PER_ENDPOINT {
            return refuse(crate::gate::close::LIMIT, EngineError::new(code::LIMIT, "too many streams"));
        }
        if let Err((code, e)) = admit() {
            return refuse(code, e);
        }
        let id = table.next.fetch_add(1, Ordering::Relaxed) + 1;
        let path = PathState::of(&conn);
        let stream =
            Arc::new(Stream { id, meta, conn, writes: tx, path: Mutex::new(path), close_reason: Mutex::new(None) });
        map.insert(id, stream.clone());
        stream
    };
    let mut opened = stream.describe();
    opened["type"] = json!("stream_opened");
    if !events.stream(opened).await {
        table.remove(stream.id);
        stream.conn.close(VarInt::from_u32(crate::gate::close::SHUTDOWN), b"shutdown");
        return Err(EngineError::new(code::SHUTDOWN, "the engine is stopping"));
    }
    tracing::debug!(stream = stream.id, peer = %short(&stream.meta.endpoint), alpn = stream.meta.alpn.as_str(), "stream open");
    tokio::spawn(writer(send, rx, stream.conn.clone()));
    tokio::spawn(supervise(stream.clone(), recv, table.clone(), events.clone(), cancel.clone()));
    Ok(stream)
}

async fn writer(mut send: SendStream, mut rx: mpsc::Receiver<WriteOp>, conn: Connection) {
    let closed = || EngineError::new(code::STREAM_CLOSED, "the stream is closed");
    let mut finished = false;
    loop {
        let op = tokio::select! {
            op = rx.recv() => op,
            _ = conn.closed() => None,
        };
        let Some(op) = op else { break };
        match op {
            WriteOp::Data(data, done) => {
                let n = data.len();
                let r = if finished {
                    Err(closed())
                } else {
                    send.write_chunk(data).await.map(|_| n).map_err(|_| closed())
                };
                let _ = done.send(r);
            }
            WriteOp::Finish(done) => {
                let r = if finished { Ok(()) } else { send.finish().map_err(|_| closed()) };
                finished = true;
                let _ = done.send(r);
            }
        }
    }
    // Anything still queued fails.
    rx.close();
    while let Ok(op) = rx.try_recv() {
        match op {
            WriteOp::Data(_, done) => drop(done.send(Err(closed()))),
            WriteOp::Finish(done) => drop(done.send(Err(closed()))),
        }
    }
}

async fn reader(stream: Arc<Stream>, mut recv: RecvStream, events: EventSink, cancel: CancellationToken) {
    loop {
        let chunk = tokio::select! {
            _ = cancel.cancelled() => return,
            c = recv.read_chunk(READ_CHUNK) => c,
        };
        match chunk {
            Ok(Some(data)) => {
                let ev = json!({ "type": "stream_data", "stream_id": stream.id });
                let sent = tokio::select! {
                    _ = cancel.cancelled() => return,
                    ok = events.stream_data(ev, data) => ok,
                };
                if !sent {
                    return;
                }
            }
            Ok(None) => {
                events.stream(json!({ "type": "stream_end", "stream_id": stream.id })).await;
                return;
            }
            Err(_) => return,
        }
    }
}

async fn watch_paths(stream: Arc<Stream>, events: EventSink, cancel: CancellationToken) {
    let conn = stream.conn.clone();
    let mut paths = conn.paths_stream();
    loop {
        let list = tokio::select! {
            _ = cancel.cancelled() => return,
            l = paths.next() => l,
        };
        let Some(list) = list else { return };
        let state = PathState::from_paths(list.iter().map(|p| (p.is_selected(), p.remote_addr().clone(), p.rtt())));
        let changed = {
            let mut cur = lock(&stream.path);
            let changed = !cur.same_route(&state) && state.kind != crate::path::PathKind::None;
            if changed || cur.rtt_ms.is_none() {
                *cur = state;
            }
            changed
        };
        if changed {
            tracing::debug!(stream = stream.id, path = state.kind.as_str(), "path changed");
            let mut ev = state.to_json();
            ev["type"] = json!("path_changed");
            ev["stream_id"] = json!(stream.id);
            if !events.stream(ev).await {
                return;
            }
        }
    }
}

async fn supervise(
    stream: Arc<Stream>,
    recv: RecvStream,
    table: Arc<StreamTable>,
    events: EventSink,
    cancel: CancellationToken,
) {
    let read = tokio::spawn(reader(stream.clone(), recv, events.clone(), cancel.clone()));
    let paths = tokio::spawn(watch_paths(stream.clone(), events.clone(), cancel.clone()));
    let err = tokio::select! {
        e = stream.conn.closed() => Some(e),
        _ = cancel.cancelled() => None,
    };
    if err.is_none() {
        stream.close(crate::gate::close::SHUTDOWN, "shutdown");
    }
    // Everything the reader had goes out before `stream_closed`.
    let _ = read.await;
    let _ = paths.await;
    table.remove(stream.id);
    let local = *lock(&stream.close_reason);
    let (reason, code) = match &err {
        None => ("shutdown", None),
        Some(e) => closed_reason(e, local),
    };
    tracing::debug!(stream = stream.id, reason, "stream closed");
    let mut ev = json!({ "type": "stream_closed", "stream_id": stream.id, "reason": reason });
    if let Some(c) = code {
        ev["code"] = json!(c);
    }
    if cancel.is_cancelled() {
        // Shutting down: the caller may have stopped reading.
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), events.stream(ev)).await;
    } else {
        events.stream(ev).await;
    }
}

/// `(reason, peer's close code)` for `stream_closed`.
fn closed_reason(err: &ConnectionError, local: Option<&'static str>) -> (&'static str, Option<u64>) {
    match err {
        ConnectionError::LocallyClosed => (local.unwrap_or("closed"), None),
        ConnectionError::ApplicationClosed(c) => ("peer_closed", Some(c.error_code.into_inner())),
        _ => (local.unwrap_or("lost"), None),
    }
}
