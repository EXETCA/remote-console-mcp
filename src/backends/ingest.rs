use std::collections::VecDeque;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::Notify;

use crate::session::ConsoleSession;

const INGEST_RING_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Passive read-only console session fed by external processes/bridges (e.g. J-Link RTT, serial forwarders).
pub struct IngestSession {
    target: String,
    rx_buf: Arc<StdMutex<VecDeque<u8>>>,
    rx_notify: Arc<Notify>,
    closed: bool,
}

impl IngestSession {
    pub fn new(source_label: String) -> (Self, Arc<StdMutex<VecDeque<u8>>>, Arc<Notify>) {
        let rx_buf = Arc::new(StdMutex::new(VecDeque::with_capacity(8192)));
        let rx_notify = Arc::new(Notify::new());
        let sess = Self {
            target: source_label,
            rx_buf: rx_buf.clone(),
            rx_notify: rx_notify.clone(),
            closed: false,
        };
        (sess, rx_buf, rx_notify)
    }

    pub fn push_to_ring(rx_buf: &StdMutex<VecDeque<u8>>, rx_notify: &Notify, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Ok(mut q) = rx_buf.lock() {
            for &b in data {
                if q.len() >= INGEST_RING_MAX_BYTES {
                    q.pop_front();
                }
                q.push_back(b);
            }
        }
        rx_notify.notify_waiters();
    }
}

#[async_trait]
impl ConsoleSession for IngestSession {
    async fn send(&mut self, _data: &[u8]) -> Result<(), String> {
        Err(format!(
            "Session '{}' is a read-only ingest/bridge channel (push data via POST /api/sessions/<id>/ingest)",
            self.target
        ))
    }

    async fn read(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String> {
        if self.closed {
            return Err(format!("Ingest session '{}' is closed", self.target));
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        let mut out = Vec::new();

        loop {
            {
                let mut q = self
                    .rx_buf
                    .lock()
                    .map_err(|_| "Ingest rx_buf mutex poisoned".to_string())?;
                if !q.is_empty() {
                    out.extend(q.drain(..));
                }
            }

            let now = Instant::now();
            if now >= deadline || !out.is_empty() {
                break;
            }

            let rem = deadline.saturating_duration_since(now);
            let _ = tokio::time::timeout(rem, self.rx_notify.notified()).await;
        }

        Ok(out)
    }

    async fn close(&mut self) -> Result<(), String> {
        self.closed = true;
        Ok(())
    }

    async fn disconnect_reason(&mut self) -> Option<String> {
        if self.closed {
            return Some(format!("Ingest session '{}' closed", self.target));
        }
        None
    }

    fn session_type(&self) -> &'static str {
        "ingest"
    }

    fn target(&self) -> &str {
        &self.target
    }
}
