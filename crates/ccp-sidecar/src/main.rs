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

use std::time::Duration;

use ccp_core::Engine;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use protocol::{Line, MAX_LINE, read_line};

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

/// `CCP_LOG` takes a tracing filter (`debug`, `ccp_core=debug,iroh=warn`).
/// Nothing is logged without it.
fn init_log() {
    let Ok(filter) = std::env::var("CCP_LOG") else { return };
    let filter = tracing_subscriber::EnvFilter::try_new(filter).unwrap_or_else(|_| "warn".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).with_ansi(false).init();
}

async fn run() {
    let engine = Engine::new();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(OUT_QUEUE);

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
        tokio::spawn(async move {
            loop {
                let Some(event) = engine.next_event(Duration::from_secs(3600)).await else { continue };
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
                protocol::handle(&engine, &buf, &out_tx).await;
            }
        }
    }

    // stdin closed: the caller is gone.
    let _ = tokio::time::timeout(Duration::from_secs(4), engine.request("shutdown", "", None)).await;
    pump.abort();
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer).await;
}
