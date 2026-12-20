//! Per-stream write queues. A stream whose peer reads slowly holds back its
//! own writes and nothing else: stdin keeps being read, so commands and the
//! other streams' writes go on. Each stream may have [`STREAM_BUDGET`] bytes
//! waiting, the sidecar [`TOTAL_BUDGET`]; a write past either is answered
//! at once with `BUSY` (retry once an earlier write on that stream has
//! replied). `finish` goes through the same queue, after the writes before
//! it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use ccp_core::{Engine, EngineError, code};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::protocol::reply;

/// Bytes waiting per stream at most (four 2 MiB writes).
pub const STREAM_BUDGET: usize = 8 * 1024 * 1024;
/// Bytes waiting in the sidecar at most, all streams together.
pub const TOTAL_BUDGET: usize = 32 * 1024 * 1024;

enum Op {
    Write { id: Value, data: Bytes },
    Finish { id: Value },
}

struct Queue {
    tx: mpsc::UnboundedSender<Op>,
    bytes: Arc<AtomicUsize>,
    generation: u64,
}

/// The queues, by stream id.
#[derive(Clone)]
pub struct Writers {
    engine: Engine,
    out: mpsc::Sender<String>,
    queues: Arc<Mutex<HashMap<u64, Queue>>>,
    total: Arc<AtomicUsize>,
    generations: Arc<AtomicU64>,
}

/// Gives a write's bytes back to the budgets when it is done (or dropped).
struct Held {
    len: usize,
    stream: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.stream.fetch_sub(self.len, Ordering::AcqRel);
        self.total.fetch_sub(self.len, Ordering::AcqRel);
    }
}

fn closed() -> EngineError {
    EngineError::new(code::STREAM_CLOSED, "the stream is closed")
}

impl Writers {
    pub fn new(engine: Engine, out: mpsc::Sender<String>) -> Self {
        Self { engine, out, queues: Default::default(), total: Default::default(), generations: Default::default() }
    }

    fn queues(&self) -> MutexGuard<'_, HashMap<u64, Queue>> {
        self.queues.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Queues a write behind the stream's earlier writes and `finish`. The
    /// reply (`written`) comes once QUIC took the bytes.
    pub async fn write(&self, id: Value, stream_id: u64, data: Bytes) {
        let len = data.len();
        let refused = {
            let mut queues = self.queues();
            let q = queues.entry(stream_id).or_insert_with(|| self.spawn(stream_id));
            if q.bytes.load(Ordering::Acquire) + len > STREAM_BUDGET
                || self.total.load(Ordering::Acquire) + len > TOTAL_BUDGET
            {
                Some(EngineError::new(code::BUSY, "too many bytes waiting; retry after a write on this stream replies"))
            } else {
                q.bytes.fetch_add(len, Ordering::AcqRel);
                self.total.fetch_add(len, Ordering::AcqRel);
                q.tx.send(Op::Write { id: id.clone(), data }).err().map(|e| {
                    if let Op::Write { data, .. } = e.0 {
                        q.bytes.fetch_sub(data.len(), Ordering::AcqRel);
                        self.total.fetch_sub(data.len(), Ordering::AcqRel);
                    }
                    closed()
                })
            }
        };
        if let Some(e) = refused {
            let _ = self.out.send(reply(&id, Err(e))).await;
        }
    }

    /// Queues `finish` after the stream's queued writes.
    pub async fn finish(&self, id: Value, stream_id: u64) {
        let sent = {
            let mut queues = self.queues();
            let q = queues.entry(stream_id).or_insert_with(|| self.spawn(stream_id));
            q.tx.send(Op::Finish { id: id.clone() }).is_ok()
        };
        if !sent {
            let _ = self.out.send(reply(&id, Err(closed()))).await;
        }
    }

    /// The stream closed: its queue goes once what is in it has failed.
    pub fn closed(&self, stream_id: u64) {
        self.queues().remove(&stream_id);
    }

    /// Streams with a queue (tests).
    #[cfg(test)]
    fn len(&self) -> usize {
        self.queues().len()
    }

    fn spawn(&self, stream_id: u64) -> Queue {
        let (tx, mut rx) = mpsc::unbounded_channel::<Op>();
        let bytes = Arc::new(AtomicUsize::new(0));
        let generation = self.generations.fetch_add(1, Ordering::Relaxed);
        let this = self.clone();
        let mine = bytes.clone();
        tokio::spawn(async move {
            while let Some(op) = rx.recv().await {
                let gone = match op {
                    Op::Write { id, data } => {
                        let held = Held { len: data.len(), stream: mine.clone(), total: this.total.clone() };
                        match this.engine.write_submit(stream_id, data).await {
                            Ok(done) => {
                                let out = this.out.clone();
                                tokio::spawn(async move {
                                    let r = done.await.unwrap_or_else(|_| Err(closed()));
                                    drop(held);
                                    let _ = out.send(reply(&id, r.map(|n| json!({ "written": n })))).await;
                                });
                                false
                            }
                            Err(e) => {
                                drop(held);
                                let gone = matches!(e.code, code::NO_STREAM | code::STREAM_CLOSED | code::NOT_STARTED);
                                let _ = this.out.send(reply(&id, Err(e))).await;
                                gone
                            }
                        }
                    }
                    Op::Finish { id } => {
                        let r = this.engine.request_value("finish", json!({ "stream_id": stream_id }), None).await;
                        let gone = matches!(&r, Err(e) if matches!(e.code, code::NO_STREAM | code::NOT_STARTED));
                        let _ = this.out.send(reply(&id, r)).await;
                        gone
                    }
                };
                // No such stream (or it closed) and nothing else waiting:
                // drop the queue, so unknown ids leave nothing behind. What
                // was queued before the removal still gets its reply.
                if gone && rx.is_empty() {
                    let mut queues = this.queues();
                    if queues.get(&stream_id).is_some_and(|q| q.generation == generation) {
                        queues.remove(&stream_id);
                    }
                }
            }
        });
        Queue { tx, bytes, generation }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unknown_streams_get_replies_and_leave_no_queue() {
        let engine = Engine::new();
        let (out, mut lines) = mpsc::channel(16);
        let w = Writers::new(engine, out);
        w.write(json!(1), 7, Bytes::from_static(b"x")).await;
        w.finish(json!(2), 7).await;
        for _ in 0..2 {
            let v: Value = serde_json::from_str(&lines.recv().await.unwrap()).unwrap();
            assert_eq!(v["code"], "NOT_STARTED", "{v}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(w.len(), 0);
        assert_eq!(w.total.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn a_write_past_the_budget_is_busy() {
        let engine = Engine::new();
        let (out, mut lines) = mpsc::channel(16);
        let w = Writers::new(engine, out);
        // Hold the stream's budget as a slow peer would.
        let q = { w.queues().entry(9).or_insert_with(|| w.spawn(9)).bytes.clone() };
        q.fetch_add(STREAM_BUDGET, Ordering::AcqRel);
        w.write(json!("a"), 9, Bytes::from_static(b"x")).await;
        let v: Value = serde_json::from_str(&lines.recv().await.unwrap()).unwrap();
        assert_eq!((v["id"].as_str(), v["code"].as_str()), (Some("a"), Some("BUSY")));
        q.fetch_sub(STREAM_BUDGET, Ordering::AcqRel);
    }
}
