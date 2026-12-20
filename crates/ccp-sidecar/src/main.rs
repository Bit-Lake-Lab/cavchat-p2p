//! `cavchat-p2p`: the engine as a child process, for CavCode and the CavChat
//! desktop app. One JSON object per line on stdin (commands) and on stdout
//! (replies and events); logs on stderr. The process exits when stdin
//! closes. See `docs/ENGINE_API.md`, "Sidecar".
//!
//! ```text
//! → {"id":1,"method":"start","params":{"role":"host"}}
//! ← {"id":1,"ok":true,"endpoint_id":"…","role":"host","port":51820,"secret_key":"…"}
//! → {"id":2,"method":"write","params":{"stream_id":3},"data":"<base64>"}
//! ← {"type":"stream_data","stream_id":3,"data":"<base64>"}
//! ```

mod protocol;
mod writers;

use std::time::Duration;

use ccp_core::Engine;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use zeroize::Zeroize;

use protocol::{Line, MAX_LINE, read_line};
use writers::Writers;

/// Lines waiting for stdout at most: a caller that stops reading stdout
/// stops the engine's events (and with them the peers' streams).
const OUT_QUEUE: usize = 64;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("cavchat-p2p {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    init_log();
    let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cavchat-p2p: no runtime: {e}");
            std::process::exit(1);
        }
    };
    rt.block_on(run());
    rt.shutdown_timeout(Duration::from_secs(1));
}

/// Crates whose debug logs carry addresses: `warn` unless `CCP_LOG` names
/// them.
const QUIET: &[&str] = &[
    "iroh",
    "iroh_base",
    "iroh_relay",
    "noq",
    "noq_proto",
    "noq_udp",
    "netwatch",
    "portmapper",
    "mdns_sd",
    "hickory_proto",
    "hickory_resolver",
];

/// `CCP_LOG` takes a tracing filter (`debug`, `ccp_core=debug`). Nothing is
/// logged without it. The network crates stay at `warn` unless the filter
/// names them (`debug,iroh=debug`).
fn init_log() {
    let Ok(filter) = std::env::var("CCP_LOG") else { return };
    let filter = tracing_subscriber::EnvFilter::try_new(log_filter(&filter)).unwrap_or_else(|_| "warn".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).with_ansi(false).init();
}

fn log_filter(user: &str) -> String {
    let named = |target: &str| {
        user.split(',').any(|d| d.trim().split(['=', '[', ':']).next().is_some_and(|t| t.trim() == target))
    };
    let mut out = user.trim().to_owned();
    for t in QUIET.iter().filter(|t| !named(t)) {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(t);
        out.push_str("=warn");
    }
    out
}

async fn run() {
    let engine = Engine::new();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(OUT_QUEUE);
    let writers = Writers::new(engine.clone(), out_tx.clone());

    // stdout: one writer, so lines never interleave.
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = out_rx.recv().await {
            if stdout.write_all(line.as_bytes()).await.is_err() || stdout.write_all(b"\n").await.is_err() {
                break;
            }
            if out_rx.is_empty() && stdout.flush().await.is_err() {
                break;
            }
        }
        let _ = stdout.flush().await;
    });

    // Events: taken only as fast as stdout drains.
    let pump = {
        let engine = engine.clone();
        let out = out_tx.clone();
        let writers = writers.clone();
        tokio::spawn(async move {
            loop {
                let Some(event) = engine.next_event(Duration::from_secs(3600)).await else { continue };
                if event.kind() == "stream_closed"
                    && let Some(id) = event.json["stream_id"].as_u64()
                {
                    writers.closed(id);
                }
                if out.send(protocol::event_line(&event)).await.is_err() {
                    break;
                }
            }
        })
    };

    // Commands, in stdin order.
    let mut stdin = BufReader::with_capacity(64 * 1024, tokio::io::stdin());
    let mut buf = Vec::new();
    loop {
        match read_line(&mut stdin, &mut buf, MAX_LINE).await {
            Line::Eof => break,
            Line::TooLong => {
                let _ = out_tx.send(protocol::too_long()).await;
            }
            Line::Data => {
                if buf.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let method = protocol::handle(&engine, &writers, &buf, &out_tx).await;
                if method.as_deref().is_some_and(protocol::carries_secrets) {
                    buf.zeroize();
                }
            }
        }
    }

    // stdin closed: the caller is gone.
    let _ = tokio::time::timeout(Duration::from_secs(4), engine.request("shutdown", "", None)).await;
    pump.abort();
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_crates_stay_at_warn_unless_named() {
        let f = log_filter("debug");
        assert!(f.starts_with("debug,iroh=warn,"), "{f}");
        assert!(f.contains("noq_proto=warn") && f.contains("mdns_sd=warn"), "{f}");
        let f = log_filter("debug,iroh=trace");
        assert!(f.contains("iroh=trace") && !f.contains("iroh=warn"), "{f}");
        assert!(f.contains("iroh_relay=warn"), "{f}");
        assert!(tracing_subscriber::EnvFilter::try_new(log_filter("ccp_core=debug")).is_ok());
        assert_eq!(log_filter("").split(',').count(), QUIET.len());
    }
}
