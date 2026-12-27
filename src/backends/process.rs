use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;

use crate::session::ConsoleSession;

const PROC_RING_MAX_BYTES: usize = 2 * 1024 * 1024;

pub struct ProcessSession {
    target: String,
    child: Option<Child>,
    stdin: Option<Arc<Mutex<ChildStdin>>>,
    rx_buf: Arc<StdMutex<VecDeque<u8>>>,
    rx_notify: Arc<Notify>,
    stdout_task: Option<JoinHandle<()>>,
    stderr_task: Option<JoinHandle<()>>,
}

impl ProcessSession {
    pub fn connect(
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        if let Some(dir) = cwd.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.current_dir(dir);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn '{}': {}", program, e))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Failed to capture process stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Failed to capture process stdout".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "Failed to capture process stderr".to_string())?;

        let rx_buf = Arc::new(StdMutex::new(VecDeque::with_capacity(8192)));
        let rx_notify = Arc::new(Notify::new());

        let stdout_task = spawn_pipe_reader(stdout, rx_buf.clone(), rx_notify.clone());
        let stderr_task = spawn_pipe_reader(stderr, rx_buf.clone(), rx_notify.clone());

        let target = if args.is_empty() {
            program
        } else {
            format!("{} {}", program, args.join(" "))
        };

        Ok(Self {
            target,
            child: Some(child),
            stdin: Some(Arc::new(Mutex::new(stdin))),
            rx_buf,
            rx_notify,
            stdout_task: Some(stdout_task),
            stderr_task: Some(stderr_task),
        })
    }
}

fn spawn_pipe_reader<R>(
    mut reader: R,
    rx_buf: Arc<StdMutex<VecDeque<u8>>>,
    rx_notify: Arc<Notify>,
) -> JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut tmp = [0u8; 4096];
        loop {
            match reader.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut q) = rx_buf.lock() {
                        for &b in &tmp[..n] {
                            if q.len() >= PROC_RING_MAX_BYTES {
                                q.pop_front();
                            }
                            q.push_back(b);
                        }
                    }
                    rx_notify.notify_waiters();
                }
                Err(_) => break,
            }
        }
    })
}

#[async_trait]
impl ConsoleSession for ProcessSession {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        let stdin = self
            .stdin
            .clone()
            .ok_or_else(|| format!("Process session '{}' is closed", self.target))?;
        let mut guard = stdin.lock().await;
        guard
            .write_all(data)
            .await
            .map_err(|e| format!("Process stdin write error: {}", e))?;
        guard
            .flush()
            .await
            .map_err(|e| format!("Process stdin flush error: {}", e))?;
        Ok(())
    }

    async fn read(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String> {
        if self.stdin.is_none() {
            return Err(format!("Process session '{}' is closed", self.target));
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        let mut out = Vec::new();

        loop {
            {
                let mut q = self
                    .rx_buf
                    .lock()
                    .map_err(|_| "Process rx_buf mutex poisoned".to_string())?;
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
                    .map_err(|_| "Process rx_buf mutex poisoned".to_string())?;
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
        if let Some(t) = self.stdout_task.take() {
            t.abort();
        }
        if let Some(t) = self.stderr_task.take() {
            t.abort();
        }
        self.stdin.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
        }
        Ok(())
    }

    async fn disconnect_reason(&mut self) -> Option<String> {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Some(format!("Process '{}' exited: {}", self.target, status));
                }
                Ok(None) => return None,
                Err(e) => return Some(format!("Process '{}' wait error: {}", self.target, e)),
            }
        }
        Some(format!("Process session '{}' closed", self.target))
    }

    fn session_type(&self) -> &'static str {
        "process"
    }

    fn target(&self) -> &str {
        &self.target
    }
}
