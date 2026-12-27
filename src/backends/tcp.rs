use std::collections::VecDeque;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;

use crate::session::ConsoleSession;

const TCP_RING_MAX_BYTES: usize = 2 * 1024 * 1024;

pub struct RawTcpSession {
    target: String,
    writer: Option<Arc<Mutex<WriteHalf<TcpStream>>>>,
    rx_buf: Arc<StdMutex<VecDeque<u8>>>,
    rx_notify: Arc<Notify>,
    reader_task: Option<JoinHandle<()>>,
}

impl RawTcpSession {
    pub async fn connect(host: String, port: u16) -> Result<Self, String> {
        let addr = format!("{}:{}", host, port);
        let stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("Raw TCP connect to {} failed: {}", addr, e))?;
        let _ = stream.set_nodelay(true);

        let (mut reader, writer) = tokio::io::split(stream);
        let rx_buf = Arc::new(StdMutex::new(VecDeque::with_capacity(8192)));
        let rx_notify = Arc::new(Notify::new());

        let buf_clone = rx_buf.clone();
        let notify_clone = rx_notify.clone();
        let reader_task = tokio::spawn(async move {
            let mut tmp = [0u8; 4096];
            loop {
                match reader.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut q) = buf_clone.lock() {
                            for &b in &tmp[..n] {
                                if q.len() >= TCP_RING_MAX_BYTES {
                                    q.pop_front();
                                }
                                q.push_back(b);
                            }
                        }
                        notify_clone.notify_waiters();
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            target: addr,
            writer: Some(Arc::new(Mutex::new(writer))),
            rx_buf,
            rx_notify,
            reader_task: Some(reader_task),
        })
    }
}

#[async_trait]
impl ConsoleSession for RawTcpSession {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        let writer = self
            .writer
            .clone()
            .ok_or_else(|| format!("Raw TCP session '{}' is closed", self.target))?;
        let mut guard = writer.lock().await;
        guard
            .write_all(data)
            .await
            .map_err(|e| format!("Raw TCP write error: {}", e))?;
        guard
            .flush()
            .await
            .map_err(|e| format!("Raw TCP flush error: {}", e))?;
        Ok(())
    }

    async fn read(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String> {
        if self.writer.is_none() {
            return Err(format!("Raw TCP session '{}' is closed", self.target));
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        let mut out = Vec::new();

        loop {
            {
                let mut q = self
                    .rx_buf
                    .lock()
                    .map_err(|_| "TCP rx_buf mutex poisoned".to_string())?;
                if !q.is_empty() {
                    out.extend(q.drain(..));
                }
            }

            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if !out.is_empty() {
                let settle = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(25));
                let _ = tokio::time::timeout(settle, self.rx_notify.notified()).await;
                let mut q = self
                    .rx_buf
                    .lock()
                    .map_err(|_| "TCP rx_buf mutex poisoned".to_string())?;
                if !q.is_empty() {
                    out.extend(q.drain(..));
                }
                break;
            }

            let rem = deadline.saturating_duration_since(now);
            let _ = tokio::time::timeout(rem, self.rx_notify.notified()).await;
        }

        Ok(out)
    }

    async fn close(&mut self) -> Result<(), String> {
        if let Some(task) = self.reader_task.take() {
            task.abort();
        }
        if let Some(writer) = self.writer.take() {
            let mut guard = writer.lock().await;
            let _ = guard.shutdown().await;
        }
        Ok(())
    }

    async fn disconnect_reason(&mut self) -> Option<String> {
        if self.writer.is_none() {
            return Some(format!("Raw TCP session '{}' closed", self.target));
        }
        if self.reader_task.as_ref().is_some_and(|t| t.is_finished()) {
            return Some(format!(
                "Raw TCP peer '{}' closed the connection",
                self.target
            ));
        }
        None
    }

    fn session_type(&self) -> &'static str {
        "tcp"
    }

    fn target(&self) -> &str {
        &self.target
    }
}
