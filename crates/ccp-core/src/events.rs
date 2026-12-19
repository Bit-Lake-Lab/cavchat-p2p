//! Events towards the caller, in two bounded lanes.
//!
//! - **Stream lane**: everything about one stream (`stream_opened`,
//!   `stream_data`, `path_changed`, `stream_end`, `stream_closed`), in order
//!   and never dropped. Producers wait for room, and `stream_data` also waits
//!   for room in a byte budget that is released only when the caller has taken
//!   the event, so a caller that stops reading stops the QUIC reader, and QUIC
//!   flow control stops the peer (back-pressure end to end).
//! - **Control lane**: engine-wide notices (`addr_changed`, `rejected`,
//!   `peer_found`, `peer_lost`, `error`). Never waits: when full, the event is
//!   dropped and counted, and the next poll reports `events_dropped`.
//!
//! [`EventQueue::next`] serves the control lane first.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

/// Control events queued at most.
pub const CONTROL_QUEUE: usize = 256;
/// Stream events queued at most.
pub const STREAM_QUEUE: usize = 1024;
/// Bytes of `stream_data` the caller may have queued and not yet taken.
pub const DATA_BUDGET: usize = 4 * 1024 * 1024;

/// One event: JSON and optional bytes (the data of `stream_data`).
#[derive(Debug)]
pub struct Event {
    pub json: Value,
    pub blob: Option<Bytes>,
    /// Bytes held in [`DATA_BUDGET`] until the event is dropped.
    _permit: Option<OwnedSemaphorePermit>,
}

impl Event {
    pub fn new(json: Value) -> Self {
        Self { json, blob: None, _permit: None }
    }

    pub fn kind(&self) -> &str {
        self.json.get("type").and_then(Value::as_str).unwrap_or("")
    }
}

/// Where producers put events. Cheap to clone.
#[derive(Debug, Clone)]
pub struct EventSink {
    control: mpsc::Sender<Event>,
    stream: mpsc::Sender<Event>,
    budget: Arc<Semaphore>,
    dropped: Arc<AtomicU64>,
}

/// Where the caller takes events from.
#[derive(Debug)]
pub struct EventQueue {
    control: mpsc::Receiver<Event>,
    stream: mpsc::Receiver<Event>,
    dropped: Arc<AtomicU64>,
}

pub fn channel() -> (EventSink, EventQueue) {
    let (control_tx, control_rx) = mpsc::channel(CONTROL_QUEUE);
    let (stream_tx, stream_rx) = mpsc::channel(STREAM_QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    (
        EventSink {
            control: control_tx,
            stream: stream_tx,
            budget: Arc::new(Semaphore::new(DATA_BUDGET)),
            dropped: dropped.clone(),
        },
        EventQueue { control: control_rx, stream: stream_rx, dropped },
    )
}

impl EventSink {
    /// A control event. Dropped (and counted) when the lane is full.
    pub fn control(&self, json: Value) {
        if self.control.try_send(Event::new(json)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("control lane full: event dropped");
        }
    }

    pub fn error(&self, code: &str, message: &str) {
        self.control(json!({ "type": "error", "code": code, "message": message }));
    }

    /// A stream event without bytes. Waits for room; `false` if the queue is gone.
    pub async fn stream(&self, json: Value) -> bool {
        self.stream.send(Event::new(json)).await.is_ok()
    }

    /// A stream event with bytes. Waits for room in the byte budget and in the
    /// lane; `false` if the queue is gone.
    pub async fn stream_data(&self, json: Value, data: Bytes) -> bool {
        // A chunk is at most a few tens of KiB, far below u32::MAX.
        let n = data.len().clamp(1, DATA_BUDGET) as u32;
        let Ok(permit) = self.budget.clone().acquire_many_owned(n).await else { return false };
        let event = Event { json, blob: Some(data), _permit: Some(permit) };
        self.stream.send(event).await.is_ok()
    }
}

impl EventQueue {
    /// The next event, or `None` if none arrives within `wait`. Control events
    /// first.
    pub async fn next(&mut self, wait: Duration) -> Option<Event> {
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            return Some(Event::new(json!({ "type": "events_dropped", "count": dropped })));
        }
        if let Ok(e) = self.control.try_recv() {
            return Some(e);
        }
        if wait.is_zero() {
            return self.stream.try_recv().ok();
        }
        tokio::select! {
            biased;
            Some(e) = self.control.recv() => Some(e),
            Some(e) = self.stream.recv() => Some(e),
            _ = tokio::time::sleep(wait) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn control_comes_first_and_overflow_is_counted() {
        let (sink, mut q) = channel();
        assert!(sink.stream(json!({ "type": "stream_opened" })).await);
        for _ in 0..CONTROL_QUEUE + 3 {
            sink.control(json!({ "type": "peer_found" }));
        }
        let first = q.next(Duration::from_millis(10)).await.unwrap();
        assert_eq!(first.kind(), "events_dropped");
        assert_eq!(first.json["count"], 3);
        for _ in 0..CONTROL_QUEUE {
            assert_eq!(q.next(Duration::from_millis(10)).await.unwrap().kind(), "peer_found");
        }
        assert_eq!(q.next(Duration::from_millis(10)).await.unwrap().kind(), "stream_opened");
        assert!(q.next(Duration::from_millis(10)).await.is_none());
    }

    #[tokio::test]
    async fn data_waits_for_the_caller_to_take_events() {
        let (sink, mut q) = channel();
        let chunk = Bytes::from(vec![7u8; DATA_BUDGET / 2]);
        assert!(sink.stream_data(json!({ "type": "stream_data" }), chunk.clone()).await);
        assert!(sink.stream_data(json!({ "type": "stream_data" }), chunk.clone()).await);
        // The budget is spent: a third chunk waits.
        let third = {
            let sink = sink.clone();
            let chunk = chunk.clone();
            tokio::spawn(async move { sink.stream_data(json!({ "type": "stream_data" }), chunk).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!third.is_finished());
        // Taking (and dropping) one event frees its bytes.
        drop(q.next(Duration::from_millis(10)).await.unwrap());
        assert!(tokio::time::timeout(Duration::from_secs(2), third).await.unwrap().unwrap());
    }
}
