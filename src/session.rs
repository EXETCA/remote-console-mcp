use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, RwLock, broadcast};
use uuid::Uuid;

use crate::backends::ingest::IngestSession;
use crate::backends::process::ProcessSession;
use crate::backends::serial::SerialSession;
use crate::backends::ssh::{SshConnectParams, SshSession};
use crate::backends::tcp::RawTcpSession;
use crate::backends::telnet::TelnetSession;

pub type SessionId = String;

const MAX_HISTORY_EVENTS: usize = 200_000;
const MAX_HISTORY_BYTES: usize = 200 * 1024 * 1024; // 200 MiB hot RAM cap per active session
const ARCHIVE_CHUNK_EVENTS: usize = 20_000;
const ARCHIVE_CHUNK_BYTES: usize = 20 * 1024 * 1024; // 20 MiB rolling chunk size for AI-friendly reading
const MAX_EVENT_CONTENT_BYTES: usize = 64 * 1024; // 64 KiB per single event
const MAX_CLOSED_SESSIONS: usize = 50;
const MAX_CLOSED_EVENTS: usize = 500;
const MAX_CLOSED_BYTES: usize = 1024 * 1024; // 1 MiB per archived session
const BROADCAST_CAPACITY: usize = 256;
const TAIL_WINDOW_BYTES: usize = 8192;
const MAX_WAITERS_PER_SESSION: usize = 16;
const MAX_GLOBAL_WAITERS: usize = 256;
const DEFAULT_WAIT_MAX_MS: u64 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputPumpMode {
    Off,
    Auto,
    On,
}

impl OutputPumpMode {
    pub fn from_env() -> Self {
        match std::env::var("MCP_OUTPUT_PUMP")
            .unwrap_or_else(|_| "auto".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "off" | "0" | "false" => Self::Off,
            "on" | "1" | "true" => Self::On,
            _ => Self::Auto,
        }
    }
}

pub fn wait_max_ms_from_env() -> u64 {
    std::env::var("MCP_WAIT_MAX_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_WAIT_MAX_MS)
        .clamp(1_000, 600_000)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteFsEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    #[serde(default)]
    pub perms: String,
    #[serde(default)]
    pub links: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteFsListResponse {
    pub os: String,
    pub path: String,
    pub parent: Option<String>,
    pub entries: Vec<RemoteFsEntry>,
}

#[async_trait]
pub trait ConsoleSession: Send + Sync {
    async fn send(&mut self, data: &[u8]) -> Result<(), String>;
    async fn read(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String>;
    async fn close(&mut self) -> Result<(), String>;
    fn session_type(&self) -> &'static str;
    fn target(&self) -> &str;

    /// Returns Some(reason) when the peer/process/port is no longer connected.
    /// Backends that keep buffered output should keep returning it from read();
    /// callers combine this with read() to append a disconnect marker to cached output
    /// or report a bare "disconnected" state when no output is left.
    async fn disconnect_reason(&mut self) -> Option<String> {
        None
    }

    async fn set_dtr_rts(&mut self, _dtr: Option<bool>, _rts: Option<bool>) -> Result<(), String> {
        Err("DTR/RTS control is only supported on serial sessions".to_string())
    }

    async fn send_break(&mut self, _duration_ms: u64) -> Result<(), String> {
        Err("Break signal is only supported on serial sessions".to_string())
    }

    async fn set_baud_rate(&mut self, _baud: u32) -> Result<(), String> {
        Err("Baud rate change is only supported on serial sessions".to_string())
    }

    async fn upload_file(&mut self, _remote_path: &str, _data: &[u8]) -> Result<usize, String> {
        Err("Direct file upload is only supported on SSH sessions (use serial_send_file for serial)".to_string())
    }

    async fn download_file(&mut self, _remote_path: &str) -> Result<Vec<u8>, String> {
        Err("Direct file download is only supported on SSH sessions".to_string())
    }

    async fn fs_list(&mut self, _path: &str) -> Result<RemoteFsListResponse, String> {
        Err("Remote filesystem browsing is only supported on SSH sessions".to_string())
    }

    async fn open_tmux_attach(
        &self,
        _tmux_target: &str,
    ) -> Result<Box<dyn ConsoleSession>, String> {
        Err("Direct channel tmux attach is not supported on this backend".to_string())
    }

    async fn open_tmux_pty_for_target(
        &self,
        _tmux_target: &str,
        _cols: u32,
        _rows: u32,
    ) -> Result<TmuxPtyStream, String> {
        Err("Direct PTY terminal stream is only supported on SSH backends".to_string())
    }

    async fn open_tmux_pty_stream(
        &self,
        _cols: u32,
        _rows: u32,
    ) -> Result<TmuxPtyStream, String> {
        Err("Direct PTY terminal stream is only supported for TMUX sessions".to_string())
    }

    async fn snapshot_screen(&mut self) -> Result<Option<String>, String> {
        Ok(None)
    }
}

pub struct TmuxPtyStream {
    pub input_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    pub resize_tx: tokio::sync::mpsc::Sender<(u32, u32)>,
    pub output_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    pub close_tx: tokio::sync::oneshot::Sender<()>,
}

fn compute_tmux_delta(last_lines: &[String], new_lines: &[String]) -> Vec<String> {
    if last_lines.is_empty() {
        return new_lines.to_vec();
    }
    if new_lines.is_empty() || last_lines == new_lines {
        return Vec::new();
    }

    // 1. Exact suffix-of-last == prefix-of-new overlap
    let max_k = last_lines.len().min(new_lines.len());
    for k in (1..=max_k).rev() {
        if last_lines[last_lines.len() - k..] == new_lines[..k] {
            return new_lines[k..].to_vec();
        }
    }

    // 2. Non-scrolled window with mutated prompt at the bottom: longest common prefix
    if last_lines[0] == new_lines[0] {
        let mut lcp = 0usize;
        while lcp < last_lines.len() && lcp < new_lines.len() && last_lines[lcp] == new_lines[lcp] {
            lcp += 1;
        }
        return new_lines[lcp..].to_vec();
    }

    // 3. Scrolled window where the bottom prompt line was mutated (e.g., `user:~$ ` -> `user:~$ ls`):
    //    Exclude the last line of last_lines and search backwards in new_lines for a stable anchor.
    if last_lines.len() >= 2 {
        let stable_last = &last_lines[..last_lines.len() - 1];
        for anchor_len in [6usize, 4, 2, 1] {
            if stable_last.len() < anchor_len {
                continue;
            }
            let anchor = &stable_last[stable_last.len() - anchor_len..];
            if anchor_len == 1 && anchor[0].trim().is_empty() {
                continue;
            }
            if let Some(pos) = new_lines
                .windows(anchor_len)
                .rposition(|win| win == anchor)
            {
                return new_lines[pos + anchor_len..].to_vec();
            }
        }
    }

    new_lines.to_vec()
}

pub struct VirtualTmuxSession {
    parent: Arc<Mutex<Box<dyn ConsoleSession>>>,
    tmux_target: String,
    display_target: String,
    last_lines: Vec<String>,
    initialized: bool,
    in_alt_screen: bool,
    closed: bool,
}

impl VirtualTmuxSession {
    pub fn new(
        parent: Arc<Mutex<Box<dyn ConsoleSession>>>,
        tmux_target: String,
        display_target: String,
    ) -> Self {
        Self {
            parent,
            tmux_target,
            display_target,
            last_lines: Vec::new(),
            initialized: false,
            in_alt_screen: false,
            closed: false,
        }
    }

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                match chars.peek().copied() {
                    Some('[') => {
                        chars.next();
                        for nc in chars.by_ref() {
                            if ('@'..='~').contains(&nc) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        chars.next();
                        for nc in chars.by_ref() {
                            if nc == '\x07' {
                                break;
                            }
                        }
                    }
                    Some('(' | ')' | '*' | '+') => {
                        chars.next();
                        let _ = chars.next();
                    }
                    Some(_) => {
                        let _ = chars.next();
                    }
                    None => {}
                }
            } else if c != '\r' {
                out.push(c);
            }
        }
        out
    }
}

#[async_trait]
impl ConsoleSession for VirtualTmuxSession {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        if self.closed {
            return Err("Virtual tmux session closed".to_string());
        }
        let text = String::from_utf8_lossy(data);
        let bytes = text.as_bytes();
        let mut cmds = Vec::new();
        let mut cur = String::new();
        let flush_lit = |cur: &mut String, cmds: &mut Vec<String>, tgt: &str| {
            if !cur.is_empty() {
                let esc = cur.replace('\'', "'\\''");
                cmds.push(format!("tmux send-keys -t {} -l '{}'", tgt, esc));
                cur.clear();
            }
        };

        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == 0x1b {
                flush_lit(&mut cur, &mut cmds, &self.tmux_target);
                let rest = &bytes[i..];
                if rest.starts_with(b"\x1b[A") {
                    cmds.push(format!("tmux send-keys -t {} Up", self.tmux_target));
                    i += 3;
                } else if rest.starts_with(b"\x1b[B") {
                    cmds.push(format!("tmux send-keys -t {} Down", self.tmux_target));
                    i += 3;
                } else if rest.starts_with(b"\x1b[C") {
                    cmds.push(format!("tmux send-keys -t {} Right", self.tmux_target));
                    i += 3;
                } else if rest.starts_with(b"\x1b[D") {
                    cmds.push(format!("tmux send-keys -t {} Left", self.tmux_target));
                    i += 3;
                } else if rest.starts_with(b"\x1b[H") {
                    cmds.push(format!("tmux send-keys -t {} Home", self.tmux_target));
                    i += 3;
                } else if rest.starts_with(b"\x1b[F") {
                    cmds.push(format!("tmux send-keys -t {} End", self.tmux_target));
                    i += 3;
                } else if rest.starts_with(b"\x1b[5~") {
                    cmds.push(format!("tmux send-keys -t {} PPage", self.tmux_target));
                    i += 4;
                } else if rest.starts_with(b"\x1b[6~") {
                    cmds.push(format!("tmux send-keys -t {} NPage", self.tmux_target));
                    i += 4;
                } else if rest.starts_with(b"\x1b[3~") {
                    cmds.push(format!("tmux send-keys -t {} DC", self.tmux_target));
                    i += 4;
                } else {
                    cmds.push(format!("tmux send-keys -t {} Escape", self.tmux_target));
                    i += 1;
                }
                continue;
            }
            let b = bytes[i];
            if b == b'\r' || b == b'\n' {
                flush_lit(&mut cur, &mut cmds, &self.tmux_target);
                cmds.push(format!("tmux send-keys -t {} C-m", self.tmux_target));
                i += 1;
            } else if b == b'\t' {
                flush_lit(&mut cur, &mut cmds, &self.tmux_target);
                cmds.push(format!("tmux send-keys -t {} Tab", self.tmux_target));
                i += 1;
            } else if b == 0x7f || b == 0x08 {
                flush_lit(&mut cur, &mut cmds, &self.tmux_target);
                cmds.push(format!("tmux send-keys -t {} BSpace", self.tmux_target));
                i += 1;
            } else if (1..=26).contains(&b) {
                flush_lit(&mut cur, &mut cmds, &self.tmux_target);
                let letter = (b'a' + (b - 1)) as char;
                cmds.push(format!("tmux send-keys -t {} C-{}", self.tmux_target, letter));
                i += 1;
            } else {
                let s = &text[i..];
                if let Some(ch) = s.chars().next() {
                    cur.push(ch);
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
        }
        flush_lit(&mut cur, &mut cmds, &self.tmux_target);
        if !cmds.is_empty() {
            let payload = format!("{}\n", cmds.join("; "));
            let mut guard = self.parent.lock().await;
            guard.send(payload.as_bytes()).await?;
        }
        Ok(())
    }

    async fn read(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String> {
        if self.closed {
            return Ok(Vec::new());
        }
        let wait = timeout_ms.clamp(80, 450);
        tokio::time::sleep(std::time::Duration::from_millis(wait)).await;

        let cmd = format!(
            "printf '__VCAP_B__|'; tmux display-message -p -t {t} '#{{alternate_on}}|#{{pane_current_command}}' 2>/dev/null || printf '0|\\n'; tmux capture-pane -t {t} -J -p -S -120 2>/dev/null || true; printf '__VCAP_E__\\n'\n",
            t = self.tmux_target
        );
        let raw = {
            let mut guard = self.parent.lock().await;
            guard.send(cmd.as_bytes()).await?;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1200);
            let mut acc = String::new();
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let step = rem.min(std::time::Duration::from_millis(150)).as_millis() as u64;
                if let Ok(bytes) = guard.read(step.max(40)).await {
                    if !bytes.is_empty() {
                        acc.push_str(&String::from_utf8_lossy(&bytes));
                        let clean = Self::strip_ansi(&acc);
                        if clean.lines().any(|l| {
                            let t = l.trim();
                            (t == "__VCAP_E__" || t.ends_with("__VCAP_E__")) && !t.contains("printf")
                        }) {
                            break;
                        }
                    }
                }
            }
            Self::strip_ansi(&acc)
        };

        let mut alt_on = false;
        let mut alt_cmd = String::new();
        let mut lines = Vec::new();
        let mut in_cap = false;
        for line in raw.lines() {
            let t = line.trim();
            if t.contains("capture-pane") || t.contains("display-message") || t.contains("printf") {
                continue;
            }
            if let Some(meta) = t.strip_prefix("__VCAP_B__|") {
                in_cap = true;
                let mut parts = meta.splitn(2, '|');
                alt_on = parts.next().unwrap_or("0").trim() == "1";
                alt_cmd = parts.next().unwrap_or("").trim().to_string();
                continue;
            }
            if t == "__VCAP_B__" || t.ends_with("__VCAP_B__") {
                in_cap = true;
                continue;
            }
            if t == "__VCAP_E__" || t.ends_with("__VCAP_E__") {
                break;
            }
            if in_cap {
                if t.starts_with("__TS__|")
                    || t.starts_with("__TP__|")
                    || t.starts_with("__TMUX_AVAIL__|")
                    || t == "__TMUX_DONE__"
                    || t.contains("tmux ls -F \"__TS__")
                    || t.contains("tmux list-panes -a -F \"__TP__")
                {
                    continue;
                }
                lines.push(line.to_string());
            }
        }
        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }

        if alt_on {
            if !self.in_alt_screen {
                self.in_alt_screen = true;
                self.last_lines.clear();
                let label = if alt_cmd.is_empty() { "TUI" } else { alt_cmd.as_str() };
                let msg = format!(
                    "[进入全屏 TUI ({}) — 已暂停行级增量刷屏；可发送 :q / q 退出或用 tmux_capture 查看当前画布]\n",
                    label
                );
                return Ok(msg.into_bytes());
            }
            return Ok(Vec::new());
        }

        let mut prefix_notice: Option<String> = None;
        if self.in_alt_screen {
            self.in_alt_screen = false;
            self.last_lines.clear();
            prefix_notice = Some("[已退出全屏 TUI，恢复命令行增量流]\n".to_string());
        }

        if lines.is_empty() || lines == self.last_lines {
            self.initialized = true;
            return Ok(prefix_notice.map(|s| s.into_bytes()).unwrap_or_default());
        }

        if !self.initialized {
            self.initialized = true;
            let tail_start = lines.len().saturating_sub(12);
            let tail = lines[tail_start..].to_vec();
            self.last_lines = lines;
            let mut out = prefix_notice.unwrap_or_default();
            out.push_str(&tail.join("\n"));
            out.push('\n');
            return Ok(out.into_bytes());
        }

        let delta = compute_tmux_delta(&self.last_lines, &lines);
        self.last_lines = lines;
        if delta.is_empty() {
            return Ok(prefix_notice.map(|s| s.into_bytes()).unwrap_or_default());
        }
        let mut out = prefix_notice.unwrap_or_default();
        out.push_str(&delta.join("\n"));
        out.push('\n');
        Ok(out.into_bytes())
    }

    async fn close(&mut self) -> Result<(), String> {
        self.closed = true;
        Ok(())
    }

    fn session_type(&self) -> &'static str {
        "tmux"
    }

    fn target(&self) -> &str {
        &self.display_target
    }

    async fn disconnect_reason(&mut self) -> Option<String> {
        if self.closed {
            Some("Detached virtual tmux session".to_string())
        } else {
            None
        }
    }

    async fn open_tmux_pty_stream(
        &self,
        cols: u32,
        rows: u32,
    ) -> Result<TmuxPtyStream, String> {
        let guard = self.parent.lock().await;
        guard
            .open_tmux_pty_for_target(&self.tmux_target, cols, rows)
            .await
    }

    async fn snapshot_screen(&mut self) -> Result<Option<String>, String> {
        if self.closed {
            return Ok(None);
        }
        let cmd = format!(
            "printf '__V2D_B__\\n'; tmux capture-pane -t {} -p -S -0 2>/dev/null || true; printf '__V2D_E__\\n'\n",
            self.tmux_target
        );
        let raw = {
            let mut guard = self.parent.lock().await;
            guard.send(cmd.as_bytes()).await?;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1000);
            let mut acc = String::new();
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let step = rem.min(std::time::Duration::from_millis(150)).as_millis() as u64;
                if let Ok(bytes) = guard.read(step.max(40)).await {
                    if !bytes.is_empty() {
                        acc.push_str(&String::from_utf8_lossy(&bytes));
                        let clean = Self::strip_ansi(&acc);
                        if clean.lines().any(|l| {
                            let t = l.trim();
                            (t == "__V2D_E__" || t.ends_with("__V2D_E__")) && !t.contains("printf")
                        }) {
                            break;
                        }
                    }
                }
            }
            Self::strip_ansi(&acc)
        };
        let mut out = Vec::new();
        let mut in_cap = false;
        for line in raw.lines() {
            let t = line.trim();
            if t.contains("capture-pane") || t.contains("printf") {
                continue;
            }
            if t == "__V2D_B__" || t.ends_with("__V2D_B__") {
                in_cap = true;
                continue;
            }
            if t == "__V2D_E__" || t.ends_with("__V2D_E__") {
                break;
            }
            if in_cap {
                out.push(line.to_string());
            }
        }
        Ok(Some(out.join("\n")))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionEvent {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    /// "ai", "human", or "system"
    pub actor: String,
    /// "in", "out", or "info"
    pub direction: String,
    /// "connect", "exec", "send", "read", "close", "error", etc.
    pub kind: String,
    pub content: String,
    pub byte_len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionLockInfo {
    pub holder: String,
    pub acquired_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionBusyInfo {
    pub agent_id: String,
    pub operation: String,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveMetadata {
    pub archive_id: String,
    pub session_id: String,
    pub session_type: String,
    pub target: String,
    pub start_id: u64,
    pub end_id: u64,
    pub event_count: usize,
    pub first_timestamp: DateTime<Utc>,
    pub last_timestamp: DateTime<Utc>,
    pub uncompressed_bytes: usize,
    pub compressed_bytes: usize,
    pub created_at: DateTime<Utc>,
    pub file_name: String,
    #[serde(default)]
    pub commands_summary: Vec<String>,
    #[serde(default)]
    pub error_count: usize,
    #[serde(default)]
    pub error_samples: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveSearchHit {
    pub archive_id: String,
    pub session_id: String,
    pub matched_event: SessionEvent,
    pub context_before: Vec<SessionEvent>,
    pub context_after: Vec<SessionEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatcherRule {
    pub id: String,
    pub pattern: String,
    pub is_regex: bool,
    pub auto_flush: bool,
    #[serde(default)]
    pub session_id: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(skip)]
    pub compiled_regex: Option<regex::Regex>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WatcherAlert {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub session_id: String,
    pub event_id: u64,
    pub rule_id: String,
    pub pattern: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReconnectSpec {
    Ssh {
        host: String,
        port: u16,
        user: String,
        password: Option<String>,
        private_key_path: Option<String>,
        private_key_pem: Option<String>,
        key_passphrase: Option<String>,
    },
    Telnet {
        host: String,
        port: u16,
    },
    Serial {
        path: String,
        baud: u32,
        data_bits: u8,
        parity: String,
        stop_bits: u8,
        flow_control: String,
    },
    Tcp {
        host: String,
        port: u16,
    },
    Process {
        command: String,
        args: Vec<String>,
        cwd: Option<String>,
    },
    Ingest {
        label: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HotReloadSessionSnapshot {
    pub session_id: String,
    pub session_type: String,
    pub target: String,
    pub created_at: DateTime<Utc>,
    pub next_event_id: u64,
    pub next_archive_seq: u64,
    pub last_read_event_id: u64,
    pub events: Vec<SessionEvent>,
    pub owned_tmux_sessions: Vec<String>,
    pub reconnect_spec: Option<ReconnectSpec>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HotReloadSnapshot {
    pub created_at: DateTime<Utc>,
    pub sessions: Vec<HotReloadSessionSnapshot>,
    pub watchers: Vec<WatcherRule>,
}

pub struct SessionEntry {
    pub session: Arc<Mutex<Box<dyn ConsoleSession>>>,
    pub session_type: &'static str,
    pub target: String,
    pub created_at: DateTime<Utc>,
    pub history: Mutex<HistoryBuffer>,
    pub next_event_id: AtomicU64,
    pub next_archive_seq: AtomicU64,
    pub tx: broadcast::Sender<SessionEvent>,
    pub spectator_tx: broadcast::Sender<String>,
    pub spectator_buf: Mutex<String>,
    pub lock_state: Mutex<Option<SessionLockInfo>>,
    pub busy_state: Mutex<Option<SessionBusyInfo>>,
    pub ingest_sink: Option<(Arc<StdMutex<VecDeque<u8>>>, Arc<Notify>)>,
    /// Ensures a peer-disconnect event is logged only once per session.
    pub disconnect_logged: AtomicBool,
    pub pump_active: AtomicBool,
    pub pump_shutdown: Arc<Notify>,
    pub pump_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub last_read_event_id: AtomicU64,
    pub out_tail: Mutex<String>,
    pub active_waiters: AtomicUsize,
    pub owned_tmux_sessions: Mutex<std::collections::HashSet<String>>,
    pub reconnect_spec: Mutex<Option<ReconnectSpec>>,
}

pub struct HistoryBuffer {
    pub events: VecDeque<SessionEvent>,
    pub total_bytes: usize,
}

impl HistoryBuffer {
    fn new() -> Self {
        Self {
            events: VecDeque::new(),
            total_bytes: 0,
        }
    }

    fn event_mem_bytes(ev: &SessionEvent) -> usize {
        ev.content.len() + ev.raw_hex.as_ref().map_or(0, |h| h.len()) + 128
    }

    fn push_bounded(&mut self, ev: SessionEvent, max_events: usize, max_bytes: usize) {
        let sz = Self::event_mem_bytes(&ev);
        self.total_bytes += sz;
        self.events.push_back(ev);

        while self.events.len() > max_events || (self.events.len() > 1 && self.total_bytes > max_bytes) {
            if let Some(old) = self.events.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(Self::event_mem_bytes(&old));
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub session_type: &'static str,
    pub target: String,
    pub created_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    pub status: &'static str,
    pub event_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub busy_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub busy_operation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_event_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchivedSession {
    pub session_id: String,
    pub session_type: &'static str,
    pub target: String,
    pub created_at: DateTime<Utc>,
    pub closed_at: DateTime<Utc>,
    pub events: Vec<SessionEvent>,
}

#[derive(Debug, Serialize)]
pub struct SessionHistoryResponse {
    pub session_id: String,
    pub session_type: &'static str,
    pub target: String,
    pub status: &'static str,
    pub created_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    pub events: Vec<SessionEvent>,
}

pub struct SessionManager {
    sessions: RwLock<HashMap<SessionId, Arc<SessionEntry>>>,
    closed_sessions: RwLock<VecDeque<ArchivedSession>>,
    archive_dir: PathBuf,
    /// In-memory cache of decompressed archives (never written to disk)
    decompressed_cache: RwLock<HashMap<String, Vec<SessionEvent>>>,
    watchers: RwLock<Vec<WatcherRule>>,
    alerts: RwLock<VecDeque<WatcherAlert>>,
    next_alert_id: AtomicU64,
    output_pump_mode: OutputPumpMode,
    global_waiters: AtomicUsize,
}

impl SessionManager {
    pub fn new() -> Arc<Self> {
        let archive_dir = std::env::var("MCP_ARCHIVE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("console_archives"));
        let _ = std::fs::create_dir_all(&archive_dir);
        Arc::new(Self {
            sessions: RwLock::new(HashMap::new()),
            closed_sessions: RwLock::new(VecDeque::new()),
            archive_dir,
            decompressed_cache: RwLock::new(HashMap::new()),
            watchers: RwLock::new(Vec::new()),
            alerts: RwLock::new(VecDeque::new()),
            next_alert_id: AtomicU64::new(1),
            output_pump_mode: OutputPumpMode::from_env(),
            global_waiters: AtomicUsize::new(0),
        })
    }

    pub async fn allocate_id(&self, preferred: Option<String>) -> Result<SessionId, String> {
        let id = match preferred {
            Some(name) if !name.trim().is_empty() => name.trim().to_string(),
            _ => format!("sess-{}", &Uuid::new_v4().to_string()[..8]),
        };

        let guard = self.sessions.read().await;
        if guard.contains_key(&id) {
            return Err(format!("Session ID '{}' already exists", id));
        }
        Ok(id)
    }

    pub async fn insert(self: &Arc<Self>, id: SessionId, session: Box<dyn ConsoleSession>) {
        let session_type = session.session_type();
        let target = session.target().to_string();
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let (spectator_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let entry = Arc::new(SessionEntry {
            session: Arc::new(Mutex::new(session)),
            session_type,
            target,
            created_at: Utc::now(),
            history: Mutex::new(HistoryBuffer::new()),
            next_event_id: AtomicU64::new(1),
            next_archive_seq: AtomicU64::new(1),
            tx,
            spectator_tx,
            spectator_buf: Mutex::new(String::new()),
            lock_state: Mutex::new(None),
            busy_state: Mutex::new(None),
            ingest_sink: None,
            disconnect_logged: AtomicBool::new(false),
            pump_active: AtomicBool::new(false),
            pump_shutdown: Arc::new(Notify::new()),
            pump_handle: Mutex::new(None),
            last_read_event_id: AtomicU64::new(0),
            out_tail: Mutex::new(String::new()),
            active_waiters: AtomicUsize::new(0),
            owned_tmux_sessions: Mutex::new(std::collections::HashSet::new()),
            reconnect_spec: Mutex::new(None),
        });
        self.sessions.write().await.insert(id.clone(), entry);
        if self.output_pump_mode == OutputPumpMode::On {
            self.ensure_output_pump(&id).await;
        }
    }

    pub async fn set_reconnect_spec(&self, session_id: &str, spec: ReconnectSpec) {
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        if let Some(entry) = entry {
            *entry.reconnect_spec.lock().await = Some(spec);
        }
    }

    pub async fn create_ingest_session(&self, id: SessionId, source_label: String) {
        let (sess, rx_buf, rx_notify) = IngestSession::new(source_label.clone());
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let (spectator_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let entry = Arc::new(SessionEntry {
            session: Arc::new(Mutex::new(Box::new(sess))),
            session_type: "ingest",
            target: source_label.clone(),
            created_at: Utc::now(),
            history: Mutex::new(HistoryBuffer::new()),
            next_event_id: AtomicU64::new(1),
            next_archive_seq: AtomicU64::new(1),
            tx,
            spectator_tx,
            spectator_buf: Mutex::new(String::new()),
            lock_state: Mutex::new(None),
            busy_state: Mutex::new(None),
            ingest_sink: Some((rx_buf, rx_notify)),
            disconnect_logged: AtomicBool::new(false),
            pump_active: AtomicBool::new(false),
            pump_shutdown: Arc::new(Notify::new()),
            pump_handle: Mutex::new(None),
            last_read_event_id: AtomicU64::new(0),
            out_tail: Mutex::new(String::new()),
            active_waiters: AtomicUsize::new(0),
            owned_tmux_sessions: Mutex::new(std::collections::HashSet::new()),
            reconnect_spec: Mutex::new(Some(ReconnectSpec::Ingest {
                label: source_label.clone(),
            })),
        });
        self.sessions.write().await.insert(id.clone(), entry);
        self.record_event(
            &id,
            "system",
            "info",
            "connect",
            format!("Created read-only ingest channel from {}", source_label),
            0,
        )
        .await;
    }

    pub async fn push_ingest_data(
        &self,
        session_id: &str,
        bytes: &[u8],
        source_label: Option<&str>,
        auto_create: bool,
    ) -> Result<usize, String> {
        let existing = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };

        let entry = match existing {
            Some(e) => e,
            None if auto_create => {
                let label = source_label
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("external-bridge")
                    .to_string();
                self.create_ingest_session(session_id.to_string(), label)
                    .await;
                let guard = self.sessions.read().await;
                guard
                    .get(session_id)
                    .cloned()
                    .ok_or_else(|| "Failed to initialize ingest session".to_string())?
            }
            None => return Err(format!("Unknown session_id: '{}'", session_id)),
        };

        let Some((rx_buf, rx_notify)) = &entry.ingest_sink else {
            return Err(format!(
                "Session '{}' is not an ingest channel (type={})",
                session_id, entry.session_type
            ));
        };

        IngestSession::push_to_ring(rx_buf, rx_notify, bytes);
        let text = String::from_utf8_lossy(bytes).into_owned();
        let kind = match source_label.map(str::trim).filter(|s| !s.is_empty()) {
            Some(src) => format!("ingest:{}", src),
            None => "ingest".to_string(),
        };
        if !text.is_empty() {
            self.record_event_raw(
                session_id,
                "system",
                "out",
                &kind,
                text,
                bytes.len(),
                Some(bytes),
            )
            .await;
        }
        Ok(bytes.len())
    }

    pub async fn acquire_lock(
        &self,
        session_id: &str,
        agent_id: &str,
        ttl_ms: u64,
    ) -> Result<SessionLockInfo, String> {
        let entry = {
            let guard = self.sessions.read().await;
            guard
                .get(session_id)
                .cloned()
                .ok_or_else(|| format!("Unknown session_id: '{}'", session_id))?
        };

        let now = Utc::now();
        let ttl = chrono::Duration::milliseconds(ttl_ms.clamp(1000, 600_000) as i64);
        let mut lock_guard = entry.lock_state.lock().await;
        if let Some(existing) = lock_guard.as_ref() {
            if existing.expires_at > now && existing.holder != agent_id {
                return Err(format!(
                    "Session '{}' is currently locked by '{}' until {}",
                    session_id, existing.holder, existing.expires_at
                ));
            }
        }
        let info = SessionLockInfo {
            holder: agent_id.to_string(),
            acquired_at: now,
            expires_at: now + ttl,
        };
        *lock_guard = Some(info.clone());
        drop(lock_guard);

        self.record_event(
            session_id,
            agent_id,
            "info",
            "lock",
            format!("Acquired session lock for {}ms", ttl_ms),
            0,
        )
        .await;
        Ok(info)
    }

    pub async fn release_lock(&self, session_id: &str, agent_id: &str) -> Result<(), String> {
        let entry = {
            let guard = self.sessions.read().await;
            guard
                .get(session_id)
                .cloned()
                .ok_or_else(|| format!("Unknown session_id: '{}'", session_id))?
        };

        let mut lock_guard = entry.lock_state.lock().await;
        if let Some(existing) = lock_guard.as_ref() {
            if existing.expires_at > Utc::now() && existing.holder != agent_id {
                return Err(format!(
                    "Cannot release lock on '{}': held by '{}'",
                    session_id, existing.holder
                ));
            }
        }
        *lock_guard = None;
        drop(lock_guard);

        self.record_event(session_id, agent_id, "info", "unlock", "Released session lock", 0)
            .await;
        Ok(())
    }

    pub async fn check_lock_for_agent(
        &self,
        session_id: &str,
        agent_id: Option<&str>,
    ) -> Result<(), String> {
        let entry = {
            let guard = self.sessions.read().await;
            guard
                .get(session_id)
                .cloned()
                .ok_or_else(|| format!("Unknown session_id: '{}'", session_id))?
        };
        let mut lock_guard = entry.lock_state.lock().await;
        if let Some(existing) = lock_guard.as_ref() {
            if existing.expires_at <= Utc::now() {
                *lock_guard = None;
                return Ok(());
            }
            if agent_id != Some(existing.holder.as_str()) {
                return Err(format!(
                    "Session '{}' is locked by '{}' (expires at {}). Use session_history to inspect progress or acquire after release.",
                    session_id, existing.holder, existing.expires_at
                ));
            }
        }
        Ok(())
    }

    pub async fn set_busy(
        &self,
        session_id: &str,
        agent_id: Option<&str>,
        operation: Option<&str>,
    ) {
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        let Some(entry) = entry else {
            return;
        };
        let mut busy = entry.busy_state.lock().await;
        *busy = match (agent_id, operation) {
            (Some(a), Some(op)) => Some(SessionBusyInfo {
                agent_id: a.to_string(),
                operation: op.to_string(),
                started_at: Utc::now(),
            }),
            _ => None,
        };
    }

    pub async fn get(&self, session_id: &str) -> Result<Arc<Mutex<Box<dyn ConsoleSession>>>, String> {
        self.sessions
            .read()
            .await
            .get(session_id)
            .map(|e| e.session.clone())
            .ok_or_else(|| format!("Unknown session_id: '{}'", session_id))
    }

    /// Logs a single "disconnect" system event the first time a peer disconnect is observed.
    pub async fn report_disconnect_once(&self, session_id: &str, reason: &str) {
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        let Some(entry) = entry else {
            return;
        };
        if entry.disconnect_logged.swap(true, Ordering::Relaxed) {
            return;
        }
        self.record_event(
            session_id,
            "system",
            "info",
            "disconnect",
            format!("Peer disconnected: {}", reason),
            0,
        )
        .await;
    }

    pub async fn record_event(
        &self,
        session_id: &str,
        actor: &str,
        direction: &str,
        kind: &str,
        content: impl Into<String>,
        byte_len: usize,
    ) {
        self.record_event_raw(session_id, actor, direction, kind, content, byte_len, None)
            .await;
    }

    pub async fn record_event_raw(
        &self,
        session_id: &str,
        actor: &str,
        direction: &str,
        kind: &str,
        content: impl Into<String>,
        byte_len: usize,
        raw_bytes: Option<&[u8]>,
    ) {
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        let Some(entry) = entry else {
            return;
        };

        let raw_input = content.into();
        if direction == "out" && kind != "pump" && !raw_input.is_empty() {
            self.push_spectator_chunk(session_id, &raw_input).await;
        }

        // Compact/deduplicate noisy terminal output (progress bars, \r overwrites, duplicate lines)
        // before storing in memory and disk archives.
        let mut content_str: String = if direction == "out" {
            compact_console_output(&raw_input)
        } else {
            raw_input
        };
        if content_str.len() > MAX_EVENT_CONTENT_BYTES {
            let mut end = MAX_EVENT_CONTENT_BYTES;
            while !content_str.is_char_boundary(end) && end > 0 {
                end -= 1;
            }
            content_str.truncate(end);
            content_str.push_str("\n...[truncated]");
        }

        // Drop/trim PTY echo of the last command sent to this session so the GUI/Web UI
        // do not show the same command twice (as "sent" and again as "terminal output").
        if direction == "out" {
            if let Some(cmd) = Self::latest_in_command(&entry).await {
                if !cmd.starts_with("[HEX]") {
                    let stripped = strip_echoed_command(&content_str, &cmd);
                    if stripped.trim().is_empty() && !content_str.trim().is_empty() {
                        return;
                    }
                    if stripped.len() != content_str.len() {
                        content_str = stripped.to_string();
                    }
                }
            }
        }

        // Only store raw_hex when bytes are non-UTF-8 (e.g. GBK/Big5/binary),
        // avoiding 2x hex memory overhead for normal UTF-8/ASCII output.
        let raw_hex = raw_bytes
            .filter(|b| !b.is_empty() && std::str::from_utf8(b).is_err())
            .map(|b| {
                let slice = if b.len() > MAX_EVENT_CONTENT_BYTES {
                    &b[..MAX_EVENT_CONTENT_BYTES]
                } else {
                    b
                };
                bytes_to_hex(slice)
            });

        let event = SessionEvent {
            id: entry.next_event_id.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now(),
            actor: actor.to_string(),
            direction: direction.to_string(),
            kind: kind.to_string(),
            content: content_str,
            byte_len,
            raw_hex,
        };

        let to_archive: Option<(Vec<SessionEvent>, u64)> = {
            let mut hist = entry.history.lock().await;
            let merged_into_prev = if actor == "system"
                && direction == "out"
                && kind == "pump"
                && event.raw_hex.is_none()
            {
                if let Some(prev) = hist.events.back_mut() {
                    if prev.actor == "system"
                        && prev.direction == "out"
                        && prev.kind == "pump"
                        && prev.raw_hex.is_none()
                        && (event.timestamp - prev.timestamp).num_milliseconds() < 2000
                        && prev.content.len() + event.content.len() <= MAX_EVENT_CONTENT_BYTES
                    {
                        let old_sz = HistoryBuffer::event_mem_bytes(prev);
                        let prev_tail = prev.content.lines().last().unwrap_or("");
                        let next_head = event.content.lines().next().unwrap_or("");
                        let combined = if parse_spinner_summary(prev_tail).is_some()
                            || is_spinner_token(prev_tail)
                            || parse_spinner_summary(next_head).is_some()
                            || is_spinner_token(next_head)
                        {
                            format!("{}\n{}", prev.content, event.content)
                        } else {
                            format!("{}{}", prev.content, event.content)
                        };
                        prev.content = compact_console_output(&combined);
                        prev.id = event.id;
                        prev.timestamp = event.timestamp;
                        prev.byte_len += event.byte_len;
                        let new_sz = HistoryBuffer::event_mem_bytes(prev);
                        hist.total_bytes = hist.total_bytes.saturating_sub(old_sz) + new_sz;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };
            if !merged_into_prev {
                let sz = HistoryBuffer::event_mem_bytes(&event);
                hist.total_bytes += sz;
                hist.events.push_back(event.clone());
            }

            if hist.events.len() > MAX_HISTORY_EVENTS || hist.total_bytes > MAX_HISTORY_BYTES {
                // Keep at least the newest 10 events in memory; roll out up to ~20 MiB / 20k oldest events
                let max_drain = hist.events.len().saturating_sub(10);
                let mut drain_count = 0usize;
                let mut chunk_bytes = 0usize;
                while drain_count < max_drain
                    && drain_count < ARCHIVE_CHUNK_EVENTS
                    && chunk_bytes < ARCHIVE_CHUNK_BYTES
                {
                    if let Some(ev) = hist.events.get(drain_count) {
                        chunk_bytes += HistoryBuffer::event_mem_bytes(ev);
                        drain_count += 1;
                    } else {
                        break;
                    }
                }
                if drain_count > 0 {
                    let drained: Vec<SessionEvent> = hist.events.drain(..drain_count).collect();
                    hist.total_bytes = hist.total_bytes.saturating_sub(chunk_bytes);
                    let seq = entry.next_archive_seq.fetch_add(1, Ordering::Relaxed);
                    Some((drained, seq))
                } else {
                    None
                }
            } else {
                None
            }
        };

        let event_id = event.id;
        let event_content = event.content.clone();
        let is_out = direction == "out";

        let _ = entry.tx.send(event);

        if is_out {
            self.check_watchers(session_id, event_id, &event_content)
                .await;
        }

        if let Some((drained, seq)) = to_archive {
            let _ = self
                .persist_archive_chunk(
                    session_id,
                    entry.session_type,
                    &entry.target,
                    seq,
                    drained,
                )
                .await;
        }
    }

    async fn latest_in_command(entry: &SessionEntry) -> Option<String> {
        let hist = entry.history.lock().await;
        hist.events
            .iter()
            .rev()
            .find(|e| e.direction == "in")
            .map(|e| e.content.clone())
    }

    /// Removes the trailing command echo (if any) from `output` using the session's
    /// most recent inbound command. Safe for non-echo backends (returns unchanged).
    pub async fn strip_echo_for_session(&self, session_id: &str, output: &str) -> String {
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        let Some(entry) = entry else {
            return output.to_string();
        };
        let Some(cmd) = Self::latest_in_command(&entry).await else {
            return output.to_string();
        };
        if cmd.starts_with("[HEX]") {
            return output.to_string();
        }
        strip_echoed_command(output, &cmd).to_string()
    }

    pub async fn push_spectator_chunk(&self, session_id: &str, raw_text: &str) {
        if raw_text.is_empty() {
            return;
        }
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        let Some(entry) = entry else {
            return;
        };
        {
            const SPECTATOR_BUF_MAX: usize = 32 * 1024;
            let mut buf = entry.spectator_buf.lock().await;
            buf.push_str(raw_text);
            if buf.len() > SPECTATOR_BUF_MAX {
                let mut start = buf.len() - SPECTATOR_BUF_MAX;
                while start < buf.len() && !buf.is_char_boundary(start) {
                    start += 1;
                }
                buf.drain(..start);
            }
        }
        let _ = entry.spectator_tx.send(raw_text.to_string());
    }

    pub async fn subscribe_spectator(
        self: &Arc<Self>,
        session_id: &str,
    ) -> Result<(String, broadcast::Receiver<String>), String> {
        if self.output_pump_mode != OutputPumpMode::Off {
            self.ensure_output_pump(session_id).await;
        }
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        let Some(entry) = entry else {
            return Err(format!("Unknown session_id: '{}'", session_id));
        };
        let rx = entry.spectator_tx.subscribe();
        let snapshot = entry.spectator_buf.lock().await.clone();
        Ok((snapshot, rx))
    }

    pub async fn open_tmux_pty_stream(
        &self,
        session_id: &str,
        cols: u32,
        rows: u32,
    ) -> Result<TmuxPtyStream, String> {
        let sess = self.get(session_id).await?;
        let guard = sess.lock().await;
        guard.open_tmux_pty_stream(cols, rows).await
    }

    pub async fn subscribe(
        self: &Arc<Self>,
        session_id: &str,
    ) -> Result<broadcast::Receiver<SessionEvent>, String> {
        let rx = {
            let guard = self.sessions.read().await;
            guard
                .get(session_id)
                .map(|e| e.tx.subscribe())
                .ok_or_else(|| format!("Unknown or closed session_id: '{}'", session_id))?
        };
        if self.output_pump_mode != OutputPumpMode::Off {
            self.ensure_output_pump(session_id).await;
        }
        Ok(rx)
    }

    pub async fn is_pump_active(&self, session_id: &str) -> bool {
        let guard = self.sessions.read().await;
        guard
            .get(session_id)
            .map(|e| e.pump_active.load(Ordering::Acquire))
            .unwrap_or(false)
    }

    pub async fn current_event_cursor(&self, session_id: &str) -> u64 {
        let guard = self.sessions.read().await;
        guard
            .get(session_id)
            .map(|e| e.next_event_id.load(Ordering::Relaxed).saturating_sub(1))
            .unwrap_or(0)
    }

    pub async fn advance_read_cursor(&self, session_id: &str, event_id: u64) {
        let guard = self.sessions.read().await;
        if let Some(entry) = guard.get(session_id) {
            entry.last_read_event_id.fetch_max(event_id, Ordering::Relaxed);
        }
    }

    pub async fn last_read_cursor(&self, session_id: &str) -> u64 {
        let guard = self.sessions.read().await;
        guard
            .get(session_id)
            .map(|e| e.last_read_event_id.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub async fn collect_out_events_since(
        &self,
        session_id: &str,
        after_id: u64,
    ) -> Result<(Vec<SessionEvent>, u64, Option<String>), String> {
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        if let Some(entry) = entry {
            let hist = entry.history.lock().await;
            let mut max_id = after_id;
            let mut out = Vec::new();
            let mut disconnect_reason = None;
            for ev in hist.events.iter() {
                if ev.id > after_id {
                    if ev.id > max_id {
                        max_id = ev.id;
                    }
                    if ev.direction == "out" {
                        out.push(ev.clone());
                    } else if ev.kind == "disconnect" || ev.kind == "close" {
                        disconnect_reason = Some(ev.content.clone());
                    }
                }
            }
            return Ok((out, max_id, disconnect_reason));
        }

        let closed = self.closed_sessions.read().await;
        if let Some(archived) = closed.iter().rev().find(|s| s.session_id == session_id) {
            let mut max_id = after_id;
            let mut out = Vec::new();
            for ev in archived.events.iter() {
                if ev.id > after_id {
                    if ev.id > max_id {
                        max_id = ev.id;
                    }
                    if ev.direction == "out" {
                        out.push(ev.clone());
                    }
                }
            }
            return Ok((out, max_id, Some("Session closed".to_string())));
        }

        Err(format!("Unknown session_id: '{}'", session_id))
    }

    pub async fn ensure_output_pump(self: &Arc<Self>, session_id: &str) {
        if self.output_pump_mode == OutputPumpMode::Off {
            return;
        }
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        let Some(entry) = entry else {
            return;
        };
        // Ingest sessions already push events directly via push_ingest_data.
        if entry.ingest_sink.is_some() {
            return;
        }
        if entry
            .pump_active
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        let mgr = Arc::clone(self);
        let sid = session_id.to_string();
        let entry_clone = Arc::clone(&entry);
        let handle = tokio::spawn(async move {
            mgr.output_pump_loop(sid, entry_clone).await;
        });
        *entry.pump_handle.lock().await = Some(handle);
    }

    async fn output_pump_loop(self: Arc<Self>, session_id: String, entry: Arc<SessionEntry>) {
        let mut coalesced: Vec<u8> = Vec::new();
        let mut last_flush = tokio::time::Instant::now();

        loop {
            if !entry.pump_active.load(Ordering::Acquire) {
                break;
            }

            let (read_res, disconnect) = {
                let mut guard = entry.session.lock().await;
                let res = guard.read(150).await;
                let disc = if matches!(&res, Ok(b) if b.is_empty()) || res.is_err() {
                    guard.disconnect_reason().await
                } else {
                    None
                };
                (res, disc)
            };

            match read_res {
                Ok(bytes) if !bytes.is_empty() => {
                    coalesced.extend_from_slice(&bytes);
                    let has_nl = coalesced.contains(&b'\n');
                    let elapsed = last_flush.elapsed().as_millis();
                    // Flush immediately on newline, or when coalesced buffer reaches 4 KiB / 120ms.
                    // Avoid flushing on bare \r or tiny chunks so spinners/progress bars coalesce.
                    if has_nl || coalesced.len() >= 4096 || elapsed >= 120
                    {
                        let chunk = std::mem::take(&mut coalesced);
                        let text = String::from_utf8_lossy(&chunk).into_owned();
                        self.push_spectator_chunk(&session_id, &text).await;
                        self.record_event_raw(
                            &session_id,
                            "system",
                            "out",
                            "pump",
                            text,
                            chunk.len(),
                            Some(&chunk),
                        )
                        .await;
                        last_flush = tokio::time::Instant::now();
                    }
                }
                Ok(_) => {
                    if !coalesced.is_empty() {
                        let chunk = std::mem::take(&mut coalesced);
                        let text = String::from_utf8_lossy(&chunk).into_owned();
                        self.push_spectator_chunk(&session_id, &text).await;
                        self.record_event_raw(
                            &session_id,
                            "system",
                            "out",
                            "pump",
                            text,
                            chunk.len(),
                            Some(&chunk),
                        )
                        .await;
                        last_flush = tokio::time::Instant::now();
                    }
                }
                Err(e) => {
                    if !coalesced.is_empty() {
                        let chunk = std::mem::take(&mut coalesced);
                        let text = String::from_utf8_lossy(&chunk).into_owned();
                        self.push_spectator_chunk(&session_id, &text).await;
                        self.record_event_raw(
                            &session_id,
                            "system",
                            "out",
                            "pump",
                            text,
                            chunk.len(),
                            Some(&chunk),
                        )
                        .await;
                    }
                    if disconnect.is_none() {
                        self.record_event(&session_id, "system", "info", "error", &e, 0)
                            .await;
                    }
                }
            }

            if let Some(reason) = disconnect {
                if !coalesced.is_empty() {
                    let chunk = std::mem::take(&mut coalesced);
                    let text = String::from_utf8_lossy(&chunk).into_owned();
                    self.record_event_raw(
                        &session_id,
                        "system",
                        "out",
                        "pump",
                        text,
                        chunk.len(),
                        Some(&chunk),
                    )
                    .await;
                }
                self.report_disconnect_once(&session_id, &reason).await;
                break;
            }

            tokio::select! {
                _ = entry.pump_shutdown.notified() => break,
                _ = tokio::time::sleep(std::time::Duration::from_millis(10)) => {}
            }
        }

        entry.pump_active.store(false, Ordering::SeqCst);
    }

    pub async fn get_history(&self, session_id: &str) -> Result<SessionHistoryResponse, String> {
        self.get_history_since(session_id, None, None).await
    }

    pub async fn get_history_since(
        &self,
        session_id: &str,
        after_id: Option<u64>,
        limit: Option<usize>,
    ) -> Result<SessionHistoryResponse, String> {
        let active_entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };

        if let Some(entry) = active_entry {
            let hist = entry.history.lock().await;
            let events = slice_events(hist.events.iter(), after_id, limit);
            return Ok(SessionHistoryResponse {
                session_id: session_id.to_string(),
                session_type: entry.session_type,
                target: entry.target.clone(),
                status: "active",
                created_at: entry.created_at,
                closed_at: None,
                events,
            });
        }

        let closed = self.closed_sessions.read().await;
        if let Some(archived) = closed.iter().rev().find(|s| s.session_id == session_id) {
            let events = slice_events(archived.events.iter(), after_id, limit);
            return Ok(SessionHistoryResponse {
                session_id: archived.session_id.clone(),
                session_type: archived.session_type,
                target: archived.target.clone(),
                status: "closed",
                created_at: archived.created_at,
                closed_at: Some(archived.closed_at),
                events,
            });
        }

        Err(format!("Unknown session_id: '{}'", session_id))
    }

    pub async fn attach_tmux_session(
        self: &Arc<Self>,
        parent_session_id: &str,
        tmux_target: &str,
        custom_id: Option<String>,
    ) -> Result<(SessionId, &'static str, String), String> {
        let parent_arc = self.get(parent_session_id).await?;
        let (plan_a_res, parent_target, parent_type) = {
            let guard = parent_arc.lock().await;
            let pt = guard.target().to_string();
            let ptype = guard.session_type();
            if ptype == "tmux" {
                return Err("Cannot attach TMUX from an already-attached TMUX session".to_string());
            }
            let res = guard.open_tmux_attach(tmux_target).await;
            (res, pt, ptype)
        };
        let _ = parent_type;

        let expected_display = format!("{} · {}", parent_target, tmux_target);
        {
            let guard = self.sessions.read().await;
            for (eid, entry) in guard.iter() {
                if entry.session_type == "tmux" && entry.target == expected_display {
                    return Ok((eid.clone(), "existing", entry.target.clone()));
                }
            }
        }

        let (backend, mode): (Box<dyn ConsoleSession>, &'static str) = match plan_a_res {
            Ok(sess) => (sess, "ssh-channel"),
            Err(_) => {
                let display = format!("{} · {}", parent_target, tmux_target);
                (
                    Box::new(VirtualTmuxSession::new(
                        Arc::clone(&parent_arc),
                        tmux_target.to_string(),
                        display,
                    )),
                    "virtual-capture",
                )
            }
        };

        let display_target = backend.target().to_string();
        let new_id = match custom_id {
            Some(c) if !c.trim().is_empty() => c.trim().to_string(),
            _ => format!("tmux-{}", &uuid::Uuid::new_v4().to_string()[..8]),
        };
        self.insert(new_id.clone(), backend).await;
        Ok((new_id, mode, display_target))
    }

    pub async fn track_tmux_session(&self, session_id: &str, tmux_sess: &str) {
        if let Some(entry) = self.sessions.read().await.get(session_id).cloned() {
            entry
                .owned_tmux_sessions
                .lock()
                .await
                .insert(tmux_sess.to_string());
        }
    }

    pub async fn untrack_tmux_session(&self, session_id: &str, tmux_sess: &str) {
        if let Some(entry) = self.sessions.read().await.get(session_id).cloned() {
            entry.owned_tmux_sessions.lock().await.remove(tmux_sess);
        }
    }

    pub async fn list_owned_tmux_sessions(&self, session_id: &str) -> Vec<String> {
        if let Some(entry) = self.sessions.read().await.get(session_id).cloned() {
            entry
                .owned_tmux_sessions
                .lock()
                .await
                .iter()
                .cloned()
                .collect()
        } else {
            Vec::new()
        }
    }

    pub async fn remove_and_close(&self, session_id: &str) -> Result<(), String> {
        self.remove_and_close_with_actor(session_id, "ai").await
    }

    pub async fn remove_and_close_with_actor(
        &self,
        session_id: &str,
        actor: &str,
    ) -> Result<(), String> {
        self.remove_and_close_with_tmux(session_id, actor, &[], false)
            .await
            .map(|_| ())
    }

    pub async fn remove_and_close_with_tmux(
        &self,
        session_id: &str,
        actor: &str,
        kill_tmux_sessions: &[String],
        cleanup_owned_tmux: bool,
    ) -> Result<Vec<String>, String> {
        let entry = self
            .sessions
            .write()
            .await
            .remove(session_id)
            .ok_or_else(|| format!("Unknown session_id: '{}'", session_id))?;

        entry.pump_active.store(false, Ordering::SeqCst);
        entry.pump_shutdown.notify_waiters();
        if let Some(handle) = entry.pump_handle.lock().await.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(400), handle).await;
        }

        let mut to_kill: Vec<String> = kill_tmux_sessions.to_vec();
        if cleanup_owned_tmux {
            let guard = entry.owned_tmux_sessions.lock().await;
            for s in guard.iter() {
                if !to_kill.contains(s) {
                    to_kill.push(s.clone());
                }
            }
        }

        let close_res = {
            let mut sess = entry.session.lock().await;
            if !to_kill.is_empty() {
                let kill_cmds: Vec<String> = to_kill
                    .iter()
                    .map(|s| format!("tmux kill-session -t {} 2>/dev/null || true", s))
                    .collect();
                let payload = format!("{}\n", kill_cmds.join("; "));
                let _ = sess.send(payload.as_bytes()).await;
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            }
            sess.close().await
        };

        if !to_kill.is_empty() {
            let mut hist = entry.history.lock().await;
            hist.push_bounded(
                SessionEvent {
                    id: entry.next_event_id.fetch_add(1, Ordering::Relaxed),
                    timestamp: Utc::now(),
                    actor: actor.to_string(),
                    direction: "info".to_string(),
                    kind: "tmux_cleanup".to_string(),
                    content: format!("Killed selected tmux session(s): {}", to_kill.join(", ")),
                    byte_len: 0,
                    raw_hex: None,
                },
                MAX_HISTORY_EVENTS,
                MAX_HISTORY_BYTES,
            );
        }

        let close_event = SessionEvent {
            id: entry.next_event_id.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now(),
            actor: actor.to_string(),
            direction: "info".to_string(),
            kind: if close_res.is_ok() { "close" } else { "error" }.to_string(),
            content: match &close_res {
                Ok(()) => "Session closed".to_string(),
                Err(e) => format!("Session close error: {}", e),
            },
            byte_len: 0,
            raw_hex: None,
        };

        let events = {
            let mut hist = entry.history.lock().await;
            hist.push_bounded(close_event.clone(), MAX_HISTORY_EVENTS, MAX_HISTORY_BYTES);
            // Keep archived closed sessions compact in RAM
            let mut archived_buf = HistoryBuffer::new();
            for ev in hist.events.iter().cloned() {
                archived_buf.push_bounded(ev, MAX_CLOSED_EVENTS, MAX_CLOSED_BYTES);
            }
            archived_buf.events.into_iter().collect::<Vec<_>>()
        };

        let _ = entry.tx.send(close_event);

        // Persist remaining in-memory events to disk archive on session close
        let full_events: Vec<SessionEvent> = {
            let mut hist = entry.history.lock().await;
            hist.events.drain(..).collect()
        };
        if !full_events.is_empty() {
            let seq = entry.next_archive_seq.fetch_add(1, Ordering::Relaxed);
            let _ = self
                .persist_archive_chunk(
                    session_id,
                    entry.session_type,
                    &entry.target,
                    seq,
                    full_events,
                )
                .await;
        }

        let archived = ArchivedSession {
            session_id: session_id.to_string(),
            session_type: entry.session_type,
            target: entry.target.clone(),
            created_at: entry.created_at,
            closed_at: Utc::now(),
            events,
        };

        let mut closed = self.closed_sessions.write().await;
        if closed.len() >= MAX_CLOSED_SESSIONS {
            closed.pop_front();
        }
        closed.push_back(archived);

        close_res.map(|()| to_kill)
    }

    pub async fn list(&self) -> Vec<SessionSummary> {
        let entries: Vec<(String, Arc<SessionEntry>)> = self
            .sessions
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let mut out = Vec::with_capacity(entries.len());
        let now = Utc::now();
        for (id, entry) in entries {
            let (event_count, last_event_summary) = {
                let hist = entry.history.lock().await;
                let summary = hist.events.back().map(|ev| {
                    let preview: String = ev.content.chars().take(80).collect();
                    format!("[{}:{}] {}", ev.actor, ev.kind, preview.replace('\n', " "))
                });
                (hist.events.len(), summary)
            };
            let locked_by = {
                let mut lk = entry.lock_state.lock().await;
                match lk.as_ref() {
                    Some(info) if info.expires_at > now => Some(info.holder.clone()),
                    Some(_) => {
                        *lk = None;
                        None
                    }
                    None => None,
                }
            };
            let (busy_by, busy_operation) = {
                let busy = entry.busy_state.lock().await;
                match busy.as_ref() {
                    Some(b) => (Some(b.agent_id.clone()), Some(b.operation.clone())),
                    None => (None, None),
                }
            };
            out.push(SessionSummary {
                session_id: id,
                session_type: entry.session_type,
                target: entry.target.clone(),
                created_at: entry.created_at,
                closed_at: None,
                status: "active",
                event_count,
                locked_by,
                busy_by,
                busy_operation,
                last_event_summary,
            });
        }
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        out
    }

    pub async fn list_closed(&self) -> Vec<SessionSummary> {
        let closed = self.closed_sessions.read().await;
        closed
            .iter()
            .rev()
            .map(|s| SessionSummary {
                session_id: s.session_id.clone(),
                session_type: s.session_type,
                target: s.target.clone(),
                created_at: s.created_at,
                closed_at: Some(s.closed_at),
                status: "closed",
                event_count: s.events.len(),
                locked_by: None,
                busy_by: None,
                busy_operation: None,
                last_event_summary: s.events.last().map(|ev| {
                    let preview: String = ev.content.chars().take(80).collect();
                    format!("[{}:{}] {}", ev.actor, ev.kind, preview.replace('\n', " "))
                }),
            })
            .collect()
    }

    async fn persist_archive_chunk(
        &self,
        session_id: &str,
        session_type: &str,
        target: &str,
        seq: u64,
        events: Vec<SessionEvent>,
    ) -> Result<ArchiveMetadata, String> {
        if events.is_empty() {
            return Err("No events to archive".to_string());
        }

        let safe_sess: String = session_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let archive_id = format!("{}_chunk_{:04}_{}", safe_sess, seq, Utc::now().format("%Y%m%d%H%M%S"));
        let gz_name = format!("{}.jsonl.gz", archive_id);
        let meta_name = format!("{}.meta.json", archive_id);

        let dir = self.archive_dir.clone();
        let session_id_owned = session_id.to_string();
        let session_type_owned = session_type.to_string();
        let target_owned = target.to_string();

        tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&dir).map_err(|e| format!("Failed to create archive dir: {}", e))?;
            let gz_path = dir.join(&gz_name);
            let meta_path = dir.join(&meta_name);

            let start_id = events.first().map(|e| e.id).unwrap_or(0);
            let end_id = events.last().map(|e| e.id).unwrap_or(0);
            let first_ts = events.first().map(|e| e.timestamp).unwrap_or_else(Utc::now);
            let last_ts = events.last().map(|e| e.timestamp).unwrap_or_else(Utc::now);
            let event_count = events.len();

            let mut uncompressed_bytes = 0usize;
            {
                let file = std::fs::File::create(&gz_path)
                    .map_err(|e| format!("Failed to create archive file: {}", e))?;
                let mut encoder = GzEncoder::new(file, Compression::default());
                for ev in &events {
                    let line = serde_json::to_string(ev)
                        .map_err(|e| format!("Serialize event failed: {}", e))?;
                    uncompressed_bytes += line.len() + 1;
                    encoder
                        .write_all(line.as_bytes())
                        .and_then(|_| encoder.write_all(b"\n"))
                        .map_err(|e| format!("Write gzip failed: {}", e))?;
                }
                encoder
                    .finish()
                    .map_err(|e| format!("Finish gzip failed: {}", e))?;
            }

            let compressed_bytes = std::fs::metadata(&gz_path)
                .map(|m| m.len() as usize)
                .unwrap_or(0);

            let mut commands_summary = Vec::new();
            let mut error_count = 0usize;
            let mut error_samples = Vec::new();
            for ev in &events {
                if ev.direction == "in" && commands_summary.len() < 50 {
                    let cmd_preview: String = ev.content.trim().chars().take(120).collect();
                    if !cmd_preview.is_empty() && commands_summary.last() != Some(&cmd_preview) {
                        commands_summary.push(cmd_preview);
                    }
                } else if ev.kind == "error" {
                    error_count += 1;
                    if error_samples.len() < 10 {
                        let err_preview: String = ev.content.trim().chars().take(160).collect();
                        error_samples.push(err_preview);
                    }
                }
            }

            let meta = ArchiveMetadata {
                archive_id: archive_id.clone(),
                session_id: session_id_owned,
                session_type: session_type_owned,
                target: target_owned,
                start_id,
                end_id,
                event_count,
                first_timestamp: first_ts,
                last_timestamp: last_ts,
                uncompressed_bytes,
                compressed_bytes,
                created_at: Utc::now(),
                file_name: gz_name,
                commands_summary,
                error_count,
                error_samples,
            };

            let meta_json = serde_json::to_string_pretty(&meta)
                .map_err(|e| format!("Serialize metadata failed: {}", e))?;
            std::fs::write(&meta_path, meta_json)
                .map_err(|e| format!("Write metadata failed: {}", e))?;

            Ok(meta)
        })
        .await
        .map_err(|e| format!("Archive task join error: {}", e))?
    }

    pub async fn flush_session_archive(&self, session_id: &str) -> Result<ArchiveMetadata, String> {
        let entry = {
            let guard = self.sessions.read().await;
            guard
                .get(session_id)
                .cloned()
                .ok_or_else(|| format!("Unknown or closed session_id: '{}'", session_id))?
        };

        let (drained, seq) = {
            let mut hist = entry.history.lock().await;
            if hist.events.is_empty() {
                return Err("Session history buffer is empty".to_string());
            }
            let drained: Vec<SessionEvent> = hist.events.drain(..).collect();
            hist.total_bytes = 0;
            let seq = entry.next_archive_seq.fetch_add(1, Ordering::Relaxed);
            (drained, seq)
        };

        self.persist_archive_chunk(
            session_id,
            entry.session_type,
            &entry.target,
            seq,
            drained,
        )
        .await
    }

    /// Flush and compress all active sessions' remaining in-memory history (e.g. on server shutdown).
    pub async fn flush_all_active_archives(&self) -> usize {
        let entries: Vec<(String, Arc<SessionEntry>)> = self
            .sessions
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let mut archived_count = 0usize;
        for (id, entry) in entries {
            let (drained, seq) = {
                let mut hist = entry.history.lock().await;
                if hist.events.is_empty() {
                    continue;
                }
                let drained: Vec<SessionEvent> = hist.events.drain(..).collect();
                hist.total_bytes = 0;
                let seq = entry.next_archive_seq.fetch_add(1, Ordering::Relaxed);
                (drained, seq)
            };
            if self
                .persist_archive_chunk(&id, entry.session_type, &entry.target, seq, drained)
                .await
                .is_ok()
            {
                archived_count += 1;
            }
        }
        archived_count
    }

    /// Exports active sessions (history, metadata, reconnect parameters) and watchers to a JSON
    /// snapshot file, then closes underlying transports so the new hot-reloaded worker can
    /// seamlessly re-open ports/connections with the same session IDs.
    pub async fn export_hot_reload_snapshot_and_close(
        &self,
        snapshot_path: &std::path::Path,
    ) -> Result<usize, String> {
        let entries: Vec<(String, Arc<SessionEntry>)> = {
            let mut guard = self.sessions.write().await;
            guard.drain().collect()
        };

        let mut session_snapshots = Vec::with_capacity(entries.len());
        for (id, entry) in entries {
            entry.pump_active.store(false, Ordering::SeqCst);
            entry.pump_shutdown.notify_waiters();
            if let Some(handle) = entry.pump_handle.lock().await.take() {
                let _ = tokio::time::timeout(std::time::Duration::from_millis(300), handle).await;
            }

            let events: Vec<SessionEvent> = {
                let hist = entry.history.lock().await;
                hist.events.iter().cloned().collect()
            };
            let owned_tmux: Vec<String> = {
                let guard = entry.owned_tmux_sessions.lock().await;
                guard.iter().cloned().collect()
            };
            let reconnect_spec = entry.reconnect_spec.lock().await.clone();

            {
                let mut sess = entry.session.lock().await;
                let _ = tokio::time::timeout(std::time::Duration::from_millis(500), sess.close())
                    .await;
            }

            session_snapshots.push(HotReloadSessionSnapshot {
                session_id: id,
                session_type: entry.session_type.to_string(),
                target: entry.target.clone(),
                created_at: entry.created_at,
                next_event_id: entry.next_event_id.load(Ordering::Relaxed),
                next_archive_seq: entry.next_archive_seq.load(Ordering::Relaxed),
                last_read_event_id: entry.last_read_event_id.load(Ordering::Relaxed),
                events,
                owned_tmux_sessions: owned_tmux,
                reconnect_spec,
            });
        }

        let watchers = self.watchers.read().await.clone();
        let count = session_snapshots.len();
        let snapshot = HotReloadSnapshot {
            created_at: Utc::now(),
            sessions: session_snapshots,
            watchers,
        };

        if let Some(parent) = snapshot_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp_path = snapshot_path.with_extension("json.tmp");
        let bytes = serde_json::to_vec(&snapshot)
            .map_err(|e| format!("Failed to serialize hot-reload snapshot: {}", e))?;
        std::fs::write(&tmp_path, bytes)
            .map_err(|e| format!("Failed to write hot-reload snapshot: {}", e))?;
        std::fs::rename(&tmp_path, snapshot_path)
            .map_err(|e| format!("Failed to finalize hot-reload snapshot: {}", e))?;

        Ok(count)
    }

    /// Restores active sessions and watchers from a hot-reload snapshot file (immediately deleting
    /// the file afterwards) and reconnects each session concurrently under its original session_id.
    pub async fn restore_from_hot_reload_snapshot(
        self: &Arc<Self>,
        snapshot_path: &std::path::Path,
    ) -> Result<usize, String> {
        if !snapshot_path.exists() {
            return Ok(0);
        }
        let raw = std::fs::read(snapshot_path)
            .map_err(|e| format!("Failed to read hot-reload snapshot: {}", e))?;
        let _ = std::fs::remove_file(snapshot_path);

        let snapshot: HotReloadSnapshot = serde_json::from_slice(&raw)
            .map_err(|e| format!("Failed to parse hot-reload snapshot: {}", e))?;

        {
            let mut watchers = self.watchers.write().await;
            for mut w in snapshot.watchers {
                if w.is_regex {
                    w.compiled_regex = regex::Regex::new(&w.pattern).ok();
                }
                watchers.push(w);
            }
        }

        let mut handles = Vec::with_capacity(snapshot.sessions.len());
        for snap in snapshot.sessions {
            let mgr = Arc::clone(self);
            handles.push(tokio::spawn(async move {
                mgr.restore_single_session(snap).await
            }));
        }

        let mut restored = 0usize;
        for h in handles {
            if let Ok(true) = h.await {
                restored += 1;
            }
        }
        Ok(restored)
    }

    async fn restore_single_session(
        self: &Arc<Self>,
        snap: HotReloadSessionSnapshot,
    ) -> bool {
        let connect_fut = async {
            match &snap.reconnect_spec {
                Some(ReconnectSpec::Ingest { label }) => {
                    let (sess, rx_buf, rx_notify) = IngestSession::new(label.clone());
                    Ok((Box::new(sess) as Box<dyn ConsoleSession>, Some((rx_buf, rx_notify))))
                }
                Some(ReconnectSpec::Ssh {
                    host,
                    port,
                    user,
                    password,
                    private_key_path,
                    private_key_pem,
                    key_passphrase,
                }) => {
                    let sess = SshSession::connect(SshConnectParams {
                        host: host.clone(),
                        port: *port,
                        user: user.clone(),
                        password: password.clone(),
                        private_key_path: private_key_path.clone(),
                        private_key_pem: private_key_pem.clone(),
                        key_passphrase: key_passphrase.clone(),
                    })
                    .await?;
                    Ok((Box::new(sess) as Box<dyn ConsoleSession>, None))
                }
                Some(ReconnectSpec::Telnet { host, port }) => {
                    let sess = TelnetSession::connect(host.clone(), *port).await?;
                    Ok((Box::new(sess) as Box<dyn ConsoleSession>, None))
                }
                Some(ReconnectSpec::Serial {
                    path,
                    baud,
                    data_bits,
                    parity,
                    stop_bits,
                    flow_control,
                }) => {
                    let sess = SerialSession::connect(
                        path.clone(),
                        *baud,
                        *data_bits,
                        parity,
                        *stop_bits,
                        flow_control,
                    )?;
                    Ok((Box::new(sess) as Box<dyn ConsoleSession>, None))
                }
                Some(ReconnectSpec::Tcp { host, port }) => {
                    let sess = RawTcpSession::connect(host.clone(), *port).await?;
                    Ok((Box::new(sess) as Box<dyn ConsoleSession>, None))
                }
                Some(ReconnectSpec::Process { command, args, cwd }) => {
                    let sess =
                        ProcessSession::connect(command.clone(), args.clone(), cwd.clone())?;
                    Ok((Box::new(sess) as Box<dyn ConsoleSession>, None))
                }
                None => Err("No reconnect spec recorded".to_string()),
            }
        };

        let res: Result<(Box<dyn ConsoleSession>, Option<(Arc<StdMutex<VecDeque<u8>>>, Arc<Notify>)>), String> =
            match tokio::time::timeout(std::time::Duration::from_secs(4), connect_fut).await {
                Ok(r) => r,
                Err(_) => Err("Reconnect timed out after 4s".to_string()),
            };

        match res {
            Ok((session, ingest_sink)) => {
                let session_type = session.session_type();
                let target = session.target().to_string();
                let mut hist = HistoryBuffer::new();
                for ev in snap.events {
                    hist.total_bytes += HistoryBuffer::event_mem_bytes(&ev);
                    hist.events.push_back(ev);
                }
                let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
                let (spectator_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
                let is_ingest = ingest_sink.is_some();
                let entry = Arc::new(SessionEntry {
                    session: Arc::new(Mutex::new(session)),
                    session_type,
                    target,
                    created_at: snap.created_at,
                    history: Mutex::new(hist),
                    next_event_id: AtomicU64::new(snap.next_event_id.max(1)),
                    next_archive_seq: AtomicU64::new(snap.next_archive_seq.max(1)),
                    tx,
                    spectator_tx,
                    spectator_buf: Mutex::new(String::new()),
                    lock_state: Mutex::new(None),
                    busy_state: Mutex::new(None),
                    ingest_sink,
                    disconnect_logged: AtomicBool::new(false),
                    pump_active: AtomicBool::new(false),
                    pump_shutdown: Arc::new(Notify::new()),
                    pump_handle: Mutex::new(None),
                    last_read_event_id: AtomicU64::new(snap.last_read_event_id),
                    out_tail: Mutex::new(String::new()),
                    active_waiters: AtomicUsize::new(0),
                    owned_tmux_sessions: Mutex::new(
                        snap.owned_tmux_sessions.into_iter().collect(),
                    ),
                    reconnect_spec: Mutex::new(snap.reconnect_spec),
                });
                self.sessions
                    .write()
                    .await
                    .insert(snap.session_id.clone(), entry);
                if !is_ingest && self.output_pump_mode != OutputPumpMode::Off {
                    self.ensure_output_pump(&snap.session_id).await;
                }
                self.record_event(
                    &snap.session_id,
                    "system",
                    "info",
                    "hot_reload",
                    "热升级完成，已继承历史记录并自动重连",
                    0,
                )
                .await;
                true
            }
            Err(e) => {
                // Keep history accessible in closed_sessions even if reconnect failed.
                let mut closed = self.closed_sessions.write().await;
                let mut events = snap.events;
                if events.len() > MAX_CLOSED_EVENTS {
                    events = events.split_off(events.len() - MAX_CLOSED_EVENTS);
                }
                let stype: &'static str = match snap.session_type.as_str() {
                    "ssh" => "ssh",
                    "telnet" => "telnet",
                    "serial" => "serial",
                    "tcp" => "tcp",
                    "process" => "process",
                    "ingest" => "ingest",
                    _ => "unknown",
                };
                closed.push_back(ArchivedSession {
                    session_id: snap.session_id,
                    session_type: stype,
                    target: snap.target,
                    created_at: snap.created_at,
                    closed_at: Utc::now(),
                    events,
                });
                while closed.len() > MAX_CLOSED_SESSIONS {
                    closed.pop_front();
                }
                let _ = e;
                false
            }
        }
    }

    pub async fn list_archives(&self, session_id_filter: Option<&str>) -> Vec<ArchiveMetadata> {
        let dir = self.archive_dir.clone();
        let filter = session_id_filter.map(|s| s.to_string());
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let Ok(entries) = std::fs::read_dir(&dir) else {
                return out;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".meta.json"))
                {
                    if let Ok(content) = std::fs::read_to_string(&path) {
                        if let Ok(meta) = serde_json::from_str::<ArchiveMetadata>(&content) {
                            if filter
                                .as_deref()
                                .is_none_or(|f| meta.session_id == f)
                            {
                                out.push(meta);
                            }
                        }
                    }
                }
            }
            out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
            out
        })
        .await
        .unwrap_or_default()
    }

    async fn load_archive_events_in_memory(
        &self,
        archive_id: &str,
    ) -> Result<(ArchiveMetadata, Vec<SessionEvent>), String> {
        if !archive_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err("Invalid archive_id".to_string());
        }

        let meta_path = self.archive_dir.join(format!("{}.meta.json", archive_id));
        let meta_str = tokio::fs::read_to_string(&meta_path)
            .await
            .map_err(|_| format!("Archive '{}' not found", archive_id))?;
        let meta: ArchiveMetadata = serde_json::from_str(&meta_str)
            .map_err(|e| format!("Corrupt archive metadata: {}", e))?;

        let cached_events = {
            let cache = self.decompressed_cache.read().await;
            cache.get(archive_id).cloned()
        };

        let all_events = match cached_events {
            Some(ev) => ev,
            None => {
                let gz_path = self.archive_dir.join(&meta.file_name);
                let parsed =
                    tokio::task::spawn_blocking(move || -> Result<Vec<SessionEvent>, String> {
                        let file = std::fs::File::open(&gz_path).map_err(|e| {
                            format!("Failed to open archive '{}': {}", gz_path.display(), e)
                        })?;
                        let decoder = GzDecoder::new(file);
                        let reader = BufReader::new(decoder);
                        let mut events = Vec::new();
                        for line in reader.lines() {
                            let line = line.map_err(|e| format!("Decompress error: {}", e))?;
                            if line.trim().is_empty() {
                                continue;
                            }
                            if let Ok(ev) = serde_json::from_str::<SessionEvent>(&line) {
                                events.push(ev);
                            }
                        }
                        Ok(events)
                    })
                    .await
                    .map_err(|e| format!("Decompress task error: {}", e))??;

                let mut cache = self.decompressed_cache.write().await;
                if cache.len() >= 4 {
                    if let Some(first_key) = cache.keys().next().cloned() {
                        cache.remove(&first_key);
                    }
                }
                cache.insert(archive_id.to_string(), parsed.clone());
                parsed
            }
        };

        Ok((meta, all_events))
    }

    /// Decompresses an archive chunk purely in memory (never writes decompressed files to disk).
    pub async fn read_archive_in_memory(
        &self,
        archive_id: &str,
        offset: usize,
        limit: usize,
        actor_filter: Option<&str>,
    ) -> Result<(ArchiveMetadata, Vec<SessionEvent>, usize), String> {
        let (meta, all_events) = self.load_archive_events_in_memory(archive_id).await?;

        let filtered: Vec<SessionEvent> = all_events
            .into_iter()
            .filter(|ev| actor_filter.is_none_or(|a| ev.actor == a))
            .collect();
        let total_matching = filtered.len();
        let page: Vec<SessionEvent> = filtered
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 500))
            .collect();

        Ok((meta, page, total_matching))
    }

    /// Searches compressed archives purely in memory and returns matched events with context windows.
    pub async fn search_archives_in_memory(
        &self,
        query: &str,
        archive_id: Option<&str>,
        session_id: Option<&str>,
        context_events: usize,
        max_hits: usize,
        use_regex: bool,
    ) -> Result<Vec<ArchiveSearchHit>, String> {
        let compiled_re = if use_regex {
            Some(regex::Regex::new(query).map_err(|e| format!("Invalid regex: {}", e))?)
        } else {
            None
        };
        let query_lower = query.to_lowercase();

        let target_archives: Vec<ArchiveMetadata> = if let Some(aid) = archive_id {
            let (meta, _) = self.load_archive_events_in_memory(aid).await?;
            vec![meta]
        } else {
            self.list_archives(session_id).await
        };

        let ctx_radius = context_events.min(10);
        let limit = max_hits.clamp(1, 100);
        let mut hits = Vec::new();

        for meta in target_archives.into_iter().rev() {
            if hits.len() >= limit {
                break;
            }
            let Ok((_, events)) = self.load_archive_events_in_memory(&meta.archive_id).await else {
                continue;
            };
            for (idx, ev) in events.iter().enumerate() {
                let matched = match &compiled_re {
                    Some(re) => re.is_match(&ev.content) || re.is_match(&ev.kind),
                    None => {
                        ev.content.to_lowercase().contains(&query_lower)
                            || ev.kind.to_lowercase().contains(&query_lower)
                    }
                };
                if matched {
                    let before_start = idx.saturating_sub(ctx_radius);
                    let after_end = (idx + 1 + ctx_radius).min(events.len());
                    hits.push(ArchiveSearchHit {
                        archive_id: meta.archive_id.clone(),
                        session_id: meta.session_id.clone(),
                        matched_event: ev.clone(),
                        context_before: events[before_start..idx].to_vec(),
                        context_after: events[idx + 1..after_end].to_vec(),
                    });
                    if hits.len() >= limit {
                        break;
                    }
                }
            }
        }

        Ok(hits)
    }

    pub async fn add_watcher(
        self: &Arc<Self>,
        pattern: String,
        is_regex: bool,
        auto_flush: bool,
        session_id: Option<String>,
    ) -> Result<WatcherRule, String> {
        if pattern.trim().is_empty() {
            return Err("Watcher pattern cannot be empty".to_string());
        }
        let compiled_regex = if is_regex {
            Some(regex::Regex::new(&pattern).map_err(|e| format!("Invalid regex: {}", e))?)
        } else {
            None
        };
        let sid = session_id.filter(|s| !s.trim().is_empty());
        if let Some(ref target_sid) = sid {
            if self.output_pump_mode != OutputPumpMode::Off {
                self.ensure_output_pump(target_sid).await;
            }
        }
        let rule = WatcherRule {
            id: format!("watch-{}", &Uuid::new_v4().to_string()[..8]),
            pattern,
            is_regex,
            auto_flush,
            session_id: sid,
            created_at: Utc::now(),
            compiled_regex,
        };
        self.watchers.write().await.push(rule.clone());
        Ok(rule)
    }

    pub async fn list_watchers(&self) -> Vec<WatcherRule> {
        self.watchers.read().await.clone()
    }

    pub async fn remove_watcher(&self, id: &str) -> Result<(), String> {
        let mut guard = self.watchers.write().await;
        let before = guard.len();
        guard.retain(|w| w.id != id);
        if guard.len() == before {
            return Err(format!("Unknown watcher id: '{}'", id));
        }
        Ok(())
    }

    pub async fn list_alerts(&self, limit: usize) -> Vec<WatcherAlert> {
        let guard = self.alerts.read().await;
        guard.iter().rev().take(limit.clamp(1, 200)).cloned().collect()
    }

    async fn check_watchers(&self, session_id: &str, event_id: u64, content: &str) {
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(session_id).cloned()
        };
        let window = if let Some(entry) = entry {
            let mut tail = entry.out_tail.lock().await;
            append_sliding_tail(&mut tail, content, TAIL_WINDOW_BYTES);
            tail.clone()
        } else {
            content.to_string()
        };

        let rules = self.watchers.read().await.clone();
        if rules.is_empty() {
            return;
        }
        let window_lower = window.to_lowercase();
        let mut should_flush = false;

        for rule in rules {
            if rule
                .session_id
                .as_deref()
                .is_some_and(|sid| sid != session_id)
            {
                continue;
            }
            let matched = if rule.is_regex {
                rule.compiled_regex
                    .as_ref()
                    .map(|re| re.is_match(&window))
                    .unwrap_or(false)
            } else {
                window_lower.contains(&rule.pattern.to_lowercase())
            };
            if matched {
                let snippet: String = content.trim().chars().take(240).collect();
                let alert = WatcherAlert {
                    id: self.next_alert_id.fetch_add(1, Ordering::Relaxed),
                    timestamp: Utc::now(),
                    session_id: session_id.to_string(),
                    event_id,
                    rule_id: rule.id.clone(),
                    pattern: rule.pattern.clone(),
                    snippet,
                };
                let mut alerts = self.alerts.write().await;
                if alerts.len() >= 200 {
                    alerts.pop_front();
                }
                alerts.push_back(alert);
                if rule.auto_flush {
                    should_flush = true;
                }
            }
        }

        if should_flush {
            let _ = self.flush_session_archive(session_id).await;
        }
    }

    pub async fn wait_for_session(
        self: &Arc<Self>,
        req: WaitRequest,
    ) -> Result<WaitOutcome, String> {
        let entry = {
            let guard = self.sessions.read().await;
            guard.get(&req.session_id).cloned()
        };
        let Some(entry) = entry else {
            // Check if already closed
            let closed = self.closed_sessions.read().await;
            if closed.iter().any(|s| s.session_id == req.session_id) {
                return Ok(WaitOutcome {
                    status: "closed".to_string(),
                    session_id: req.session_id,
                    matched_pattern: None,
                    matched_event_id: None,
                    elapsed_ms: 0,
                    new_events: 0,
                    output: String::new(),
                    events: Vec::new(),
                    next_cursor: 0,
                    still_running: false,
                    reason: Some("Session is already closed".to_string()),
                    hint: "会话已关闭，可通过 session_history 查看完整历史".to_string(),
                });
            }
            return Err(format!("Unknown session_id: '{}'", req.session_id));
        };

        let matcher = WaitMatcher::from_request(&req)?;
        let wait_max_ms = wait_max_ms_from_env();
        let timeout_ms = req.timeout_ms.clamp(1_000, wait_max_ms);
        let quiet_dur = req.quiet_ms.map(|q| std::time::Duration::from_millis(q.max(50)));

        // Enforce per-session and global waiter caps with RAII cleanup on drop/cancel.
        let _wait_guard = WaitGuard::acquire(&entry.active_waiters, &self.global_waiters)?;

        // Ensure OutputPump is running when mode != Off.
        if self.output_pump_mode != OutputPumpMode::Off && entry.ingest_sink.is_none() {
            self.ensure_output_pump(&req.session_id).await;
        }

        // Subscribe BEFORE reading history so no event is missed between snapshot and subscribe.
        let mut rx = entry.tx.subscribe();
        let start_cursor = req
            .since_event_id
            .unwrap_or_else(|| entry.next_event_id.load(Ordering::Relaxed).saturating_sub(1));

        let start = std::time::Instant::now();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);

        let mut last_seen_id = start_cursor;
        let mut collected_out: Vec<SessionEvent> = Vec::new();
        let mut tail = String::new();
        let mut saw_new_out = false;
        let mut quiet_deadline: Option<tokio::time::Instant> = if quiet_dur.is_some()
            && matcher.is_empty()
        {
            quiet_dur.map(|d| tokio::time::Instant::now() + d)
        } else {
            None
        };

        // 1. Check any events already in HistoryBuffer after `start_cursor`.
        let (initial_out, max_id, initial_disc) =
            self.collect_out_events_since(&req.session_id, start_cursor).await?;
        if max_id > last_seen_id {
            last_seen_id = max_id;
        }
        for ev in initial_out {
            saw_new_out = true;
            if let Some(d) = quiet_dur {
                quiet_deadline = Some(tokio::time::Instant::now() + d);
            }
            append_sliding_tail(&mut tail, &ev.content, TAIL_WINDOW_BYTES);
            let hit = matcher.matches(&tail);
            collected_out.push(ev);
            if let Some(pat) = hit {
                let matched_id = collected_out.last().map(|e| e.id);
                let next_cursor = matched_id.unwrap_or(last_seen_id);
                entry.last_read_event_id.fetch_max(next_cursor, Ordering::Relaxed);
                let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                return Ok(WaitOutcome {
                    status: "matched".to_string(),
                    session_id: req.session_id,
                    matched_pattern: Some(pat),
                    matched_event_id: matched_id,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    new_events: collected_out.len(),
                    output,
                    events: ctx,
                    next_cursor,
                    still_running: initial_disc.is_none(),
                    reason: initial_disc,
                    hint: format!(
                        "命中关键字；可继续 session_wait(since_event_id={}) 等待后续输出",
                        next_cursor
                    ),
                });
            }
        }
        if let Some(reason) = initial_disc {
            let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
            let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
            entry.last_read_event_id.fetch_max(last_seen_id, Ordering::Relaxed);
            return Ok(WaitOutcome {
                status: "closed".to_string(),
                session_id: req.session_id,
                matched_pattern: None,
                matched_event_id: None,
                elapsed_ms: start.elapsed().as_millis() as u64,
                new_events: collected_out.len(),
                output,
                events: ctx,
                next_cursor: last_seen_id,
                still_running: false,
                reason: Some(reason),
                hint: "会话已断开或关闭".to_string(),
            });
        }

        let pump_off_fallback =
            self.output_pump_mode == OutputPumpMode::Off && entry.ingest_sink.is_none();

        // 2. Event loop: wait for broadcast events (or poll short 150ms slices if pump=off).
        loop {
            if pump_off_fallback {
                let slice_ms = tokio::time::Instant::now()
                    .saturating_duration_since(deadline)
                    .as_millis();
                let _ = slice_ms;
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let read_ms = remaining.as_millis().min(150) as u64;
                let (read_res, disc) = {
                    let mut guard = entry.session.lock().await;
                    let res = guard.read(read_ms.max(10)).await;
                    let d = if matches!(&res, Ok(b) if b.is_empty()) || res.is_err() {
                        guard.disconnect_reason().await
                    } else {
                        None
                    };
                    (res, d)
                };
                if let Ok(bytes) = read_res {
                    if !bytes.is_empty() {
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        self.record_event_raw(
                            &req.session_id,
                            "system",
                            "out",
                            "wait_poll",
                            text,
                            bytes.len(),
                            Some(&bytes),
                        )
                        .await;
                    }
                }
                if let Some(reason) = disc {
                    self.report_disconnect_once(&req.session_id, &reason).await;
                }
            } else {
                let next_wake = match quiet_deadline {
                    Some(q) if q < deadline => q,
                    _ => deadline,
                };
                tokio::select! {
                    recv_res = rx.recv() => {
                        match recv_res {
                            Ok(ev) => {
                                if ev.id <= last_seen_id {
                                    continue;
                                }
                                last_seen_id = ev.id;
                                if ev.direction == "out" {
                                    saw_new_out = true;
                                    if let Some(d) = quiet_dur {
                                        quiet_deadline = Some(tokio::time::Instant::now() + d);
                                    }
                                    append_sliding_tail(&mut tail, &ev.content, TAIL_WINDOW_BYTES);
                                    let hit = matcher.matches(&tail);
                                    collected_out.push(ev);
                                    if let Some(pat) = hit {
                                        let matched_id = collected_out.last().map(|e| e.id);
                                        let next_cursor = matched_id.unwrap_or(last_seen_id);
                                        entry.last_read_event_id.fetch_max(next_cursor, Ordering::Relaxed);
                                        let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                                        let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                                        return Ok(WaitOutcome {
                                            status: "matched".to_string(),
                                            session_id: req.session_id,
                                            matched_pattern: Some(pat),
                                            matched_event_id: matched_id,
                                            elapsed_ms: start.elapsed().as_millis() as u64,
                                            new_events: collected_out.len(),
                                            output,
                                            events: ctx,
                                            next_cursor,
                                            still_running: true,
                                            reason: None,
                                            hint: format!(
                                                "命中关键字；可继续 session_wait(since_event_id={}) 等待后续输出",
                                                next_cursor
                                            ),
                                        });
                                    }
                                } else if ev.kind == "close" || ev.kind == "disconnect" {
                                    let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                                    let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                                    entry.last_read_event_id.fetch_max(last_seen_id, Ordering::Relaxed);
                                    return Ok(WaitOutcome {
                                        status: "closed".to_string(),
                                        session_id: req.session_id,
                                        matched_pattern: None,
                                        matched_event_id: None,
                                        elapsed_ms: start.elapsed().as_millis() as u64,
                                        new_events: collected_out.len(),
                                        output,
                                        events: ctx,
                                        next_cursor: last_seen_id,
                                        still_running: false,
                                        reason: Some(ev.content),
                                        hint: "会话已关闭或断开".to_string(),
                                    });
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                // Backfill missed events from HistoryBuffer
                                let (missed, max_id, disc) =
                                    self.collect_out_events_since(&req.session_id, last_seen_id).await?;
                                if max_id > last_seen_id {
                                    last_seen_id = max_id;
                                }
                                for ev in missed {
                                    saw_new_out = true;
                                    if let Some(d) = quiet_dur {
                                        quiet_deadline = Some(tokio::time::Instant::now() + d);
                                    }
                                    append_sliding_tail(&mut tail, &ev.content, TAIL_WINDOW_BYTES);
                                    let hit = matcher.matches(&tail);
                                    collected_out.push(ev);
                                    if let Some(pat) = hit {
                                        let matched_id = collected_out.last().map(|e| e.id);
                                        let next_cursor = matched_id.unwrap_or(last_seen_id);
                                        entry.last_read_event_id.fetch_max(next_cursor, Ordering::Relaxed);
                                        let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                                        let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                                        return Ok(WaitOutcome {
                                            status: "matched".to_string(),
                                            session_id: req.session_id,
                                            matched_pattern: Some(pat),
                                            matched_event_id: matched_id,
                                            elapsed_ms: start.elapsed().as_millis() as u64,
                                            new_events: collected_out.len(),
                                            output,
                                            events: ctx,
                                            next_cursor,
                                            still_running: disc.is_none(),
                                            reason: disc,
                                            hint: format!(
                                                "命中关键字；可继续 session_wait(since_event_id={}) 等待后续输出",
                                                next_cursor
                                            ),
                                        });
                                    }
                                }
                                if let Some(reason) = disc {
                                    let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                                    let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                                    entry.last_read_event_id.fetch_max(last_seen_id, Ordering::Relaxed);
                                    return Ok(WaitOutcome {
                                        status: "closed".to_string(),
                                        session_id: req.session_id,
                                        matched_pattern: None,
                                        matched_event_id: None,
                                        elapsed_ms: start.elapsed().as_millis() as u64,
                                        new_events: collected_out.len(),
                                        output,
                                        events: ctx,
                                        next_cursor: last_seen_id,
                                        still_running: false,
                                        reason: Some(reason),
                                        hint: "会话已关闭或断开".to_string(),
                                    });
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                                let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                                entry.last_read_event_id.fetch_max(last_seen_id, Ordering::Relaxed);
                                return Ok(WaitOutcome {
                                    status: "closed".to_string(),
                                    session_id: req.session_id,
                                    matched_pattern: None,
                                    matched_event_id: None,
                                    elapsed_ms: start.elapsed().as_millis() as u64,
                                    new_events: collected_out.len(),
                                    output,
                                    events: ctx,
                                    next_cursor: last_seen_id,
                                    still_running: false,
                                    reason: Some("Session event channel closed".to_string()),
                                    hint: "会话已关闭".to_string(),
                                });
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(next_wake) => {
                        if let Some(q) = quiet_deadline {
                            if tokio::time::Instant::now() >= q && (saw_new_out || matcher.is_empty()) {
                                let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                                let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                                entry.last_read_event_id.fetch_max(last_seen_id, Ordering::Relaxed);
                                return Ok(WaitOutcome {
                                    status: "matched".to_string(),
                                    session_id: req.session_id,
                                    matched_pattern: Some("quiet_ms".to_string()),
                                    matched_event_id: collected_out.last().map(|e| e.id),
                                    elapsed_ms: start.elapsed().as_millis() as u64,
                                    new_events: collected_out.len(),
                                    output,
                                    events: ctx,
                                    next_cursor: last_seen_id,
                                    still_running: true,
                                    reason: None,
                                    hint: format!(
                                        "输出已静默 {}ms；可继续 session_wait(since_event_id={}) 或检查结果",
                                        req.quiet_ms.unwrap_or(0),
                                        last_seen_id
                                    ),
                                });
                            }
                        }
                        if tokio::time::Instant::now() >= deadline {
                            break;
                        }
                    }
                }
                continue;
            }

            // Pump-off fallback drains newly recorded events from HistoryBuffer
            let (missed, max_id, disc) =
                self.collect_out_events_since(&req.session_id, last_seen_id).await?;
            if max_id > last_seen_id {
                last_seen_id = max_id;
            }
            for ev in missed {
                saw_new_out = true;
                if let Some(d) = quiet_dur {
                    quiet_deadline = Some(tokio::time::Instant::now() + d);
                }
                append_sliding_tail(&mut tail, &ev.content, TAIL_WINDOW_BYTES);
                let hit = matcher.matches(&tail);
                collected_out.push(ev);
                if let Some(pat) = hit {
                    let matched_id = collected_out.last().map(|e| e.id);
                    let next_cursor = matched_id.unwrap_or(last_seen_id);
                    entry.last_read_event_id.fetch_max(next_cursor, Ordering::Relaxed);
                    let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                    let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                    return Ok(WaitOutcome {
                        status: "matched".to_string(),
                        session_id: req.session_id,
                        matched_pattern: Some(pat),
                        matched_event_id: matched_id,
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        new_events: collected_out.len(),
                        output,
                        events: ctx,
                        next_cursor,
                        still_running: disc.is_none(),
                        reason: disc,
                        hint: format!(
                            "命中关键字；可继续 session_wait(since_event_id={}) 等待后续输出",
                            next_cursor
                        ),
                    });
                }
            }
            if let Some(reason) = disc {
                let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                entry.last_read_event_id.fetch_max(last_seen_id, Ordering::Relaxed);
                return Ok(WaitOutcome {
                    status: "closed".to_string(),
                    session_id: req.session_id,
                    matched_pattern: None,
                    matched_event_id: None,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    new_events: collected_out.len(),
                    output,
                    events: ctx,
                    next_cursor: last_seen_id,
                    still_running: false,
                    reason: Some(reason),
                    hint: "会话已关闭或断开".to_string(),
                });
            }
            if let Some(q) = quiet_deadline {
                if tokio::time::Instant::now() >= q && (saw_new_out || matcher.is_empty()) {
                    let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
                    let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
                    entry.last_read_event_id.fetch_max(last_seen_id, Ordering::Relaxed);
                    return Ok(WaitOutcome {
                        status: "matched".to_string(),
                        session_id: req.session_id,
                        matched_pattern: Some("quiet_ms".to_string()),
                        matched_event_id: collected_out.last().map(|e| e.id),
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        new_events: collected_out.len(),
                        output,
                        events: ctx,
                        next_cursor: last_seen_id,
                        still_running: true,
                        reason: None,
                        hint: format!(
                            "输出已静默 {}ms；可继续 session_wait(since_event_id={}) 或检查结果",
                            req.quiet_ms.unwrap_or(0),
                            last_seen_id
                        ),
                    });
                }
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }

        let output = format_wait_output(&collected_out, req.read_as_hex, req.max_chars);
        let ctx = tail_events(&collected_out, req.context_after.saturating_add(1));
        entry.last_read_event_id.fetch_max(last_seen_id, Ordering::Relaxed);
        Ok(WaitOutcome {
            status: "timeout".to_string(),
            session_id: req.session_id,
            matched_pattern: None,
            matched_event_id: None,
            elapsed_ms: start.elapsed().as_millis() as u64,
            new_events: collected_out.len(),
            output,
            events: ctx,
            next_cursor: last_seen_id,
            still_running: true,
            reason: None,
            hint: format!(
                "未命中关键字；任务可能仍在运行，可用 since_event_id={} 继续 session_wait，或用 session_history 查看",
                last_seen_id
            ),
        })
    }

    pub async fn export_session_log(&self, session_id: &str) -> Result<String, String> {
        let hist = self.get_history(session_id).await?;
        Ok(format_events_as_log(
            &hist.session_id,
            hist.session_type,
            &hist.target,
            &hist.events,
        ))
    }

    pub async fn export_archive_log(&self, archive_id: &str) -> Result<String, String> {
        let (meta, events) = self.load_archive_events_in_memory(archive_id).await?;
        Ok(format_events_as_log(
            &meta.session_id,
            &meta.session_type,
            &meta.target,
            &events,
        ))
    }
}

fn format_events_as_log(
    session_id: &str,
    session_type: &str,
    target: &str,
    events: &[SessionEvent],
) -> String {
    let mut out = format!(
        "=== Remote Console Log | session={} ({}) | target={} ===\n\n",
        session_id, session_type, target
    );
    for ev in events {
        let dir = match ev.direction.as_str() {
            "in" => "->",
            "out" => "<-",
            _ => "--",
        };
        out.push_str(&format!(
            "[{}] #{} [{}] {} ({})\n{}\n\n",
            ev.timestamp.to_rfc3339(),
            ev.id,
            ev.actor,
            dir,
            ev.kind,
            ev.content
        ));
    }
    out
}

fn slice_events<'a>(
    iter: impl Iterator<Item = &'a SessionEvent>,
    after_id: Option<u64>,
    limit: Option<usize>,
) -> Vec<SessionEvent> {
    let mut out: Vec<SessionEvent> = match after_id {
        Some(aid) => iter.filter(|ev| ev.id > aid).cloned().collect(),
        None => iter.cloned().collect(),
    };
    if let Some(lim) = limit {
        if out.len() > lim {
            let start = out.len() - lim;
            out = out.split_off(start);
        }
    }
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn looks_like_progress_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.contains('%')
        || trimmed.contains("KB/s")
        || trimmed.contains("MB/s")
        || trimmed.contains("KiB/s")
        || trimmed.contains("MiB/s")
        || trimmed.contains("B/s")
        || trimmed.contains("ETA")
        || trimmed.contains("[===")
        || trimmed.contains("###")
        || trimmed.contains("━━━")
}

fn progress_skeleton(line: &str) -> String {
    let mut skel = String::with_capacity(line.len());
    let mut prev_digit = false;
    for ch in line.trim().chars() {
        if ch.is_ascii_digit() {
            if !prev_digit {
                skel.push('#');
                prev_digit = true;
            }
        } else {
            prev_digit = false;
            if matches!(ch, '=' | '>' | '#' | '-' | '\\' | '/' | '|' | '━' | '█' | '░') {
                if !skel.ends_with('*') {
                    skel.push('*');
                }
            } else {
                skel.push(ch);
            }
        }
    }
    skel
}

fn is_spinner_token(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > 3 {
        return false;
    }
    t.chars().all(|c| {
        matches!(
            c,
            '/' | '-' | '\\' | '|' | '◐' | '◓' | '◑' | '◒' | '◴' | '◷' | '◶' | '◵'
        ) || ('\u{2800}'..='\u{28FF}').contains(&c)
    })
}

fn parse_spinner_summary(s: &str) -> Option<usize> {
    let t = s.trim();
    t.strip_prefix("[spinner ×")
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|num| num.parse::<usize>().ok())
}

/// Collapses `\r`-overwritten progress bars, spinner frames, consecutive progress-indicator lines,
/// consecutive identical lines `(×N)`, and excessive blank lines to save RAM and AI tokens.
pub fn compact_console_output(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let normalized = input.replace("\r\n", "\n");
    let mut lines: Vec<String> = Vec::new();

    for raw_line in normalized.split('\n') {
        if raw_line.contains('\r') || raw_line.contains('\x08') {
            let parts: Vec<&str> = raw_line
                .split(|c| c == '\r' || c == '\x08')
                .map(|s| s.trim_end())
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                lines.push(String::new());
            } else if parts.len() >= 2 && parts.iter().all(|p| is_spinner_token(p)) {
                lines.push(format!("[spinner ×{}]", parts.len()));
            } else if parts.len() >= 2 && parts.iter().any(|p| looks_like_progress_line(p)) {
                let last = parts.last().unwrap();
                if parts.len() > 2 {
                    lines.push(format!("{}  [已折叠 {} 次 \\r 刷新]", last, parts.len() - 1));
                } else {
                    lines.push((*last).to_string());
                }
            } else {
                for p in parts {
                    lines.push(p.to_string());
                }
            }
        } else {
            lines.push(raw_line.to_string());
        }
    }

    // Pass 2: collapse consecutive spinner frames, progress lines with same skeleton & identical lines
    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    let mut blank_run = 0usize;

    while i < lines.len() {
        let cur = &lines[i];
        if cur.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 {
                out_lines.push(String::new());
            }
            i += 1;
            continue;
        }
        blank_run = 0;

        if is_spinner_token(cur) || parse_spinner_summary(cur).is_some() {
            let mut total_frames = parse_spinner_summary(cur).unwrap_or(1);
            let mut j = i + 1;
            while j < lines.len() {
                if let Some(n) = parse_spinner_summary(&lines[j]) {
                    total_frames += n;
                    j += 1;
                } else if is_spinner_token(&lines[j]) {
                    total_frames += 1;
                    j += 1;
                } else {
                    break;
                }
            }
            let prev_frames = out_lines
                .last()
                .and_then(|s| parse_spinner_summary(s))
                .unwrap_or(0);
            if prev_frames > 0 {
                out_lines.pop();
                out_lines.push(format!("[spinner ×{}]", prev_frames + total_frames));
                i = j;
                continue;
            }
            if j - i >= 2 || parse_spinner_summary(cur).is_some() {
                out_lines.push(format!("[spinner ×{}]", total_frames));
                i = j;
                continue;
            }
        }

        // Check consecutive identical lines
        let mut dup_end = i + 1;
        while dup_end < lines.len() && lines[dup_end] == *cur {
            dup_end += 1;
        }
        if dup_end - i >= 2 {
            out_lines.push(format!("{}  (×{})", cur, dup_end - i));
            i = dup_end;
            continue;
        }

        // Check consecutive progress lines sharing the same skeleton
        if looks_like_progress_line(cur) {
            let skel = progress_skeleton(cur);
            let mut prog_end = i + 1;
            while prog_end < lines.len()
                && looks_like_progress_line(&lines[prog_end])
                && progress_skeleton(&lines[prog_end]) == skel
            {
                prog_end += 1;
            }
            let count = prog_end - i;
            if count >= 3 {
                out_lines.push(cur.clone());
                out_lines.push(format!("... [已折叠 {} 条进度更新] ...", count - 2));
                out_lines.push(lines[prog_end - 1].clone());
                i = prog_end;
                continue;
            }
        }

        out_lines.push(cur.clone());
        i += 1;
    }

    out_lines.join("\n")
}

/// Strips ANSI CSI, OSC, and 2-byte ESC sequences for clean AI token consumption.
pub fn strip_ansi_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek() {
                Some('[') => {
                    chars.next();
                    while let Some(&nc) = chars.peek() {
                        chars.next();
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(&nc) = chars.peek() {
                        chars.next();
                        if nc == '\x07' {
                            break;
                        }
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Skips a single ANSI escape sequence starting at `start` (which must point at ESC)
/// and returns the byte index just past it.
fn skip_ansi_escape(s: &str, start: usize) -> usize {
    let b = s.as_bytes();
    let mut i = start + 1;
    if i >= b.len() {
        return i;
    }
    match b[i] {
        b'[' => {
            i += 1;
            while i < b.len() {
                let c = b[i];
                i += 1;
                if (0x40..=0x7e).contains(&c) {
                    break;
                }
            }
        }
        b']' => {
            i += 1;
            while i < b.len() {
                if b[i] == 0x07 {
                    i += 1;
                    break;
                }
                if b[i] == 0x1b && i + 1 < b.len() && b[i + 1] == b'\\' {
                    i += 2;
                    break;
                }
                i += 1;
            }
        }
        _ => {}
    }
    i
}

/// Strips the leading PTY echo of `command` from terminal `output`.
///
/// SSH/Telnet sessions open a PTY with echo enabled, so the first line(s) of the
/// read-back output are the command itself (possibly wrapped across lines, with
/// CR/LF or ANSI sequences). Returns the output with that echo removed; if the
/// output does not start with the echoed command it is returned unchanged.
pub fn strip_echoed_command<'a>(output: &'a str, command: &str) -> &'a str {
    let cmd_chars: Vec<char> = command
        .chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .collect();
    if cmd_chars.is_empty() || output.is_empty() {
        return output;
    }

    let mut idx = 0usize;
    let mut cmd_i = 0usize;
    while idx < output.len() && cmd_i < cmd_chars.len() {
        if output.as_bytes()[idx] == 0x1b {
            idx = skip_ansi_escape(output, idx);
            continue;
        }
        let Some(ch) = output[idx..].chars().next() else {
            break;
        };
        if ch == '\r' || ch == '\n' {
            idx += ch.len_utf8();
            continue;
        }
        if ch != cmd_chars[cmd_i] {
            return output;
        }
        idx += ch.len_utf8();
        cmd_i += 1;
    }
    if cmd_i < cmd_chars.len() {
        return output;
    }

    // After the command, the echo line must end with a newline (or end of chunk).
    // Otherwise the command only matched a prefix of some real output -> keep as-is.
    let mut pos = idx;
    let mut saw_newline = false;
    loop {
        if pos >= output.len() {
            return "";
        }
        if output.as_bytes()[pos] == 0x1b {
            pos = skip_ansi_escape(output, pos);
            continue;
        }
        let ch = output[pos..].chars().next().unwrap();
        match ch {
            '\r' => pos += 1,
            '\n' => {
                pos += 1;
                saw_newline = true;
            }
            ' ' | '\t' if !saw_newline => pos += 1,
            _ => {
                if saw_newline {
                    return &output[pos..];
                }
                return output;
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct WaitRequest {
    pub session_id: String,
    pub keywords: Vec<String>,
    pub regex: Option<String>,
    pub case_sensitive: bool,
    pub preset: Option<String>,
    pub quiet_ms: Option<u64>,
    pub timeout_ms: u64,
    pub since_event_id: Option<u64>,
    pub context_after: usize,
    pub max_chars: Option<usize>,
    pub read_as_hex: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WaitOutcome {
    pub status: String,
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_event_id: Option<u64>,
    pub elapsed_ms: u64,
    pub new_events: usize,
    pub output: String,
    pub events: Vec<SessionEvent>,
    pub next_cursor: u64,
    pub still_running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub hint: String,
}

struct WaitGuard<'a> {
    session_counter: &'a AtomicUsize,
    global_counter: &'a AtomicUsize,
}

impl<'a> WaitGuard<'a> {
    fn acquire(
        session_counter: &'a AtomicUsize,
        global_counter: &'a AtomicUsize,
    ) -> Result<Self, String> {
        let prev_sess = session_counter.fetch_add(1, Ordering::AcqRel);
        if prev_sess >= MAX_WAITERS_PER_SESSION {
            session_counter.fetch_sub(1, Ordering::AcqRel);
            return Err(format!(
                "Too many concurrent waiters on this session (limit: {})",
                MAX_WAITERS_PER_SESSION
            ));
        }
        let prev_global = global_counter.fetch_add(1, Ordering::AcqRel);
        if prev_global >= MAX_GLOBAL_WAITERS {
            global_counter.fetch_sub(1, Ordering::AcqRel);
            session_counter.fetch_sub(1, Ordering::AcqRel);
            return Err(format!(
                "Too many global concurrent waiters (limit: {})",
                MAX_GLOBAL_WAITERS
            ));
        }
        Ok(Self {
            session_counter,
            global_counter,
        })
    }
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        self.global_counter.fetch_sub(1, Ordering::AcqRel);
        self.session_counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct WaitMatcher {
    keywords: Vec<String>,
    keywords_lower: Vec<String>,
    case_sensitive: bool,
    regex: Option<regex::Regex>,
}

impl WaitMatcher {
    fn from_request(req: &WaitRequest) -> Result<Self, String> {
        let mut keywords: Vec<String> = req
            .keywords
            .iter()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        let mut regex_pat = req.regex.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        let mut case_sensitive = req.case_sensitive;

        if let Some(ref preset_name) = req.preset {
            let (p_kws, p_re, p_cs) = expand_wait_preset(preset_name)?;
            keywords.extend(p_kws);
            if regex_pat.is_none() {
                regex_pat = p_re;
            }
            if p_cs {
                case_sensitive = true;
            }
        }

        if keywords.is_empty() && regex_pat.is_none() && req.quiet_ms.is_none() {
            return Err(
                "session_wait requires at least one of: keywords, regex, preset, or quiet_ms"
                    .to_string(),
            );
        }

        let regex = match regex_pat {
            Some(pat) => {
                let re = if case_sensitive {
                    regex::Regex::new(&pat)
                } else {
                    regex::RegexBuilder::new(&pat).case_insensitive(true).build()
                };
                Some(re.map_err(|e| format!("Invalid wait regex '{}': {}", pat, e))?)
            }
            None => None,
        };

        let keywords_lower = keywords.iter().map(|k| k.to_lowercase()).collect();
        Ok(Self {
            keywords,
            keywords_lower,
            case_sensitive,
            regex,
        })
    }

    fn is_empty(&self) -> bool {
        self.keywords.is_empty() && self.regex.is_none()
    }

    fn matches(&self, text: &str) -> Option<String> {
        if !self.keywords.is_empty() {
            if self.case_sensitive {
                for kw in &self.keywords {
                    if text.contains(kw) {
                        return Some(kw.clone());
                    }
                }
            } else {
                let lower = text.to_lowercase();
                for (kw, kw_l) in self.keywords.iter().zip(self.keywords_lower.iter()) {
                    if lower.contains(kw_l) {
                        return Some(kw.clone());
                    }
                }
            }
        }
        if let Some(ref re) = self.regex {
            if re.is_match(text) {
                return Some(re.as_str().to_string());
            }
        }
        None
    }
}

pub fn expand_wait_preset(preset: &str) -> Result<(Vec<String>, Option<String>, bool), String> {
    match preset.trim().to_ascii_lowercase().as_str() {
        "bitbake" => Ok((
            vec![
                "all succeeded".into(),
                "ERROR:".into(),
                "Summary:".into(),
                "do_image_complete".into(),
            ],
            None,
            false,
        )),
        "shell_prompt" => Ok((vec![], Some(r"(?m)(^|\n)[^\n]*[$#>] $".into()), true)),
        "u_boot" | "uboot" => Ok((
            vec![
                "=>".into(),
                "U-Boot SPL".into(),
                "Hit any key to stop autoboot".into(),
            ],
            None,
            false,
        )),
        "reboot" => Ok((
            vec![
                "reboot: Restarting system".into(),
                "System halted".into(),
                "login:".into(),
            ],
            None,
            false,
        )),
        "login" => Ok((
            vec![
                "login:".into(),
                "Password:".into(),
                "~ #".into(),
                "~ $".into(),
            ],
            None,
            false,
        )),
        "linux_boot" => Ok((
            vec![
                "login:".into(),
                "Kernel panic".into(),
                "reboot: Restarting system".into(),
                "Freeing unused kernel memory".into(),
            ],
            None,
            false,
        )),
        "build_fail_fast" => Ok((
            vec![
                "error:".into(),
                "fatal error:".into(),
                "undefined reference".into(),
                "Killed".into(),
                "No space left on device".into(),
            ],
            None,
            false,
        )),
        "idle_quiet" => Ok((vec![], None, false)),
        other => Err(format!(
            "Unknown preset '{}'. Valid presets: bitbake, shell_prompt, u_boot, reboot, login, linux_boot, build_fail_fast, idle_quiet",
            other
        )),
    }
}

fn append_sliding_tail(tail: &mut String, chunk: &str, max_bytes: usize) {
    tail.push_str(chunk);
    if tail.len() > max_bytes {
        let mut start = tail.len() - max_bytes;
        while !tail.is_char_boundary(start) && start < tail.len() {
            start += 1;
        }
        tail.drain(..start);
    }
}

fn format_wait_output(events: &[SessionEvent], read_as_hex: bool, max_chars: Option<usize>) -> String {
    if events.is_empty() {
        return String::new();
    }
    let mut joined = String::new();
    for ev in events {
        if read_as_hex {
            if let Some(ref hx) = ev.raw_hex {
                joined.push_str(hx);
                joined.push('\n');
                continue;
            }
        }
        joined.push_str(&ev.content);
    }
    format_for_ai(&joined, max_chars)
}

fn tail_events(events: &[SessionEvent], max_len: usize) -> Vec<SessionEvent> {
    if events.len() <= max_len {
        return events.to_vec();
    }
    events[events.len() - max_len..].to_vec()
}

/// Cleans ANSI escape codes, compacts progress bars/duplicates, and enforces a head+tail char budget for AI responses.
pub fn format_for_ai(input: &str, max_chars: Option<usize>) -> String {
    let stripped = strip_ansi_sequences(input);
    let compacted = compact_console_output(&stripped);
    let budget = max_chars.unwrap_or(16_000).clamp(500, 120_000);
    let total_chars = compacted.chars().count();
    if total_chars <= budget {
        return compacted;
    }

    let head_len = (budget * 40) / 100;
    let tail_len = budget.saturating_sub(head_len);
    let omitted = total_chars - head_len - tail_len;

    let head: String = compacted.chars().take(head_len).collect();
    let tail: String = compacted
        .chars()
        .skip(total_chars - tail_len)
        .collect();

    format!(
        "{}\n\n... [已省略 {} 字符以节省 Token，可通过 session_history / archive_read / archive_search 分页或检索查看] ...\n\n{}",
        head, omitted, tail
    )
}

#[cfg(test)]
mod tests {
    use super::strip_echoed_command;

    #[test]
    fn strip_echo_plain_with_output() {
        assert_eq!(
            strip_echoed_command("ls -la\r\nREADME.md\r\n", "ls -la"),
            "README.md\r\n"
        );
    }

    #[test]
    fn strip_echo_only_becomes_empty() {
        assert_eq!(strip_echoed_command("echo hi\r\n", "echo hi"), "");
        assert_eq!(strip_echoed_command("echo hi", "echo hi"), "");
    }

    #[test]
    fn strip_echo_wrapped_and_crlf() {
        let out = "cd /tmp && \r\necho done\r\nOK\r\n";
        assert_eq!(strip_echoed_command(out, "cd /tmp && echo done"), "OK\r\n");
        let out2 = "cd /tmp && \necho done\nOK\n";
        assert_eq!(strip_echoed_command(out2, "cd /tmp && echo done"), "OK\n");
    }

    #[test]
    fn strip_echo_indented_next_line_keeps_indent() {
        assert_eq!(
            strip_echoed_command("cmd\r\n    indented\r\n", "cmd"),
            "    indented\r\n"
        );
    }

    #[test]
    fn strip_echo_skips_ansi_around_command() {
        let out = "\x1b[32msleep 1\x1b[0m\r\ndone\r\n";
        assert_eq!(strip_echoed_command(out, "sleep 1"), "done\r\n");
    }

    #[test]
    fn strip_echo_no_echo_returns_unchanged() {
        // Serial/raw backends do not echo input; output must stay intact.
        assert_eq!(strip_echoed_command("hello\r\n", "ls -la"), "hello\r\n");
        assert_eq!(strip_echoed_command("OK\r\n", "echo hi"), "OK\r\n");
    }

    #[test]
    fn strip_echo_command_prefix_of_longer_output_unchanged() {
        // Output starts with the command text as a prefix of a longer word:
        // must not be mistaken for an echo line.
        assert_eq!(
            strip_echoed_command("echo hixyz\r\n", "echo hi"),
            "echo hixyz\r\n"
        );
    }

    #[test]
    fn strip_echo_partial_chunk_unchanged() {
        // Echo split across chunks: partial chunk alone must stay untouched.
        assert_eq!(strip_echoed_command("ls -l", "ls -la"), "ls -l");
    }

    struct MockConsoleSession {
        rx_chunks: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>>,
        sent: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl MockConsoleSession {
        fn new() -> (
            Self,
            std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>>,
            std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        ) {
            let rx = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
            let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let s = Self {
                rx_chunks: rx.clone(),
                sent: sent.clone(),
                closed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            };
            (s, rx, sent)
        }
    }

    #[async_trait::async_trait]
    impl super::ConsoleSession for MockConsoleSession {
        async fn send(&mut self, data: &[u8]) -> Result<(), String> {
            self.sent.lock().unwrap().push(data.to_vec());
            Ok(())
        }

        async fn read(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String> {
            let deadline = tokio::time::Instant::now()
                + std::time::Duration::from_millis(timeout_ms.min(50));
            loop {
                if let Some(chunk) = self.rx_chunks.lock().unwrap().pop_front() {
                    return Ok(chunk);
                }
                if tokio::time::Instant::now() >= deadline {
                    return Ok(Vec::new());
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }

        async fn close(&mut self) -> Result<(), String> {
            self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn session_type(&self) -> &'static str {
            "mock"
        }

        fn target(&self) -> &str {
            "mock://test"
        }
    }

    #[tokio::test]
    async fn wait_matches_keyword_split_across_chunks() {
        let mgr = super::SessionManager::new();
        let (mock, rx, _sent) = MockConsoleSession::new();
        mgr.insert("s-split".into(), Box::new(mock)).await;

        let rx_bg = rx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            rx_bg.lock().unwrap().push_back(b"Tasks: all suc".to_vec());
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            rx_bg.lock().unwrap().push_back(b"ceeded!\n".to_vec());
        });

        let res = mgr
            .wait_for_session(super::WaitRequest {
                session_id: "s-split".into(),
                keywords: vec!["all succeeded".into()],
                regex: None,
                case_sensitive: false,
                preset: None,
                quiet_ms: None,
                timeout_ms: 2_000,
                since_event_id: Some(0),
                context_after: 4,
                max_chars: None,
                read_as_hex: false,
            })
            .await
            .unwrap();

        assert_eq!(res.status, "matched");
        assert_eq!(res.matched_pattern.as_deref(), Some("all succeeded"));
        assert!(res.output.contains("all succeeded!"));
        let _ = mgr.remove_and_close("s-split").await;
    }

    #[tokio::test]
    async fn wait_timeout_returns_tail_and_cursor() {
        let mgr = super::SessionManager::new();
        let (mock, rx, _sent) = MockConsoleSession::new();
        mgr.insert("s-timeout".into(), Box::new(mock)).await;

        rx.lock().unwrap().push_back(b"compiling step 1/100\n".to_vec());

        let res = mgr
            .wait_for_session(super::WaitRequest {
                session_id: "s-timeout".into(),
                keywords: vec!["DONE".into()],
                regex: None,
                case_sensitive: false,
                preset: None,
                quiet_ms: None,
                timeout_ms: 1_000,
                since_event_id: Some(0),
                context_after: 2,
                max_chars: None,
                read_as_hex: false,
            })
            .await
            .unwrap();

        assert_eq!(res.status, "timeout");
        assert!(res.still_running);
        assert!(res.new_events >= 1);
        assert!(res.output.contains("compiling step 1/100"));
        assert!(res.next_cursor >= 1);
        let _ = mgr.remove_and_close("s-timeout").await;
    }

    #[tokio::test]
    async fn wait_returns_closed_on_session_close() {
        let mgr = super::SessionManager::new();
        let (mock, _rx, _sent) = MockConsoleSession::new();
        mgr.insert("s-close".into(), Box::new(mock)).await;

        let mgr_bg = mgr.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            let _ = mgr_bg.remove_and_close("s-close").await;
        });

        let res = mgr
            .wait_for_session(super::WaitRequest {
                session_id: "s-close".into(),
                keywords: vec!["NEVER_APPEARS".into()],
                regex: None,
                case_sensitive: false,
                preset: None,
                quiet_ms: None,
                timeout_ms: 3_000,
                since_event_id: Some(0),
                context_after: 2,
                max_chars: None,
                read_as_hex: false,
            })
            .await
            .unwrap();

        assert_eq!(res.status, "closed");
        assert!(!res.still_running);
    }

    #[tokio::test]
    async fn wait_does_not_block_concurrent_send() {
        let mgr = super::SessionManager::new();
        let (mock, _rx, sent) = MockConsoleSession::new();
        mgr.insert("s-send".into(), Box::new(mock)).await;

        let mgr_wait = mgr.clone();
        let wait_task = tokio::spawn(async move {
            mgr_wait
                .wait_for_session(super::WaitRequest {
                    session_id: "s-send".into(),
                    keywords: vec!["DONE".into()],
                    regex: None,
                    case_sensitive: false,
                    preset: None,
                    quiet_ms: None,
                    timeout_ms: 2_000,
                    since_event_id: Some(0),
                    context_after: 2,
                    max_chars: None,
                    read_as_hex: false,
                })
                .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let send_start = std::time::Instant::now();
        let sess_arc = mgr.get("s-send").await.unwrap();
        {
            let mut guard = sess_arc.lock().await;
            guard.send(b"\x03").await.unwrap();
        }
        // Must acquire session lock and send well before wait timeout (2000ms)
        assert!(send_start.elapsed() < std::time::Duration::from_millis(500));
        assert_eq!(sent.lock().unwrap().as_slice(), &[b"\x03".to_vec()]);

        let _ = mgr.remove_and_close("s-send").await;
        let _ = wait_task.await;
    }

    #[tokio::test]
    async fn wait_triggers_on_quiet_ms() {
        let mgr = super::SessionManager::new();
        let (mock, rx, _sent) = MockConsoleSession::new();
        mgr.insert("s-quiet".into(), Box::new(mock)).await;

        rx.lock().unwrap().push_back(b"burst output\n".to_vec());

        let res = mgr
            .wait_for_session(super::WaitRequest {
                session_id: "s-quiet".into(),
                keywords: vec![],
                regex: None,
                case_sensitive: false,
                preset: Some("idle_quiet".into()),
                quiet_ms: Some(150),
                timeout_ms: 3_000,
                since_event_id: Some(0),
                context_after: 2,
                max_chars: None,
                read_as_hex: false,
            })
            .await
            .unwrap();

        assert_eq!(res.status, "matched");
        assert_eq!(res.matched_pattern.as_deref(), Some("quiet_ms"));
        assert!(res.output.contains("burst output"));
        let _ = mgr.remove_and_close("s-quiet").await;
    }

    #[tokio::test]
    async fn watcher_matches_split_chunk_with_precompiled_regex() {
        let mgr = super::SessionManager::new();
        let (mock, _rx, _sent) = MockConsoleSession::new();
        mgr.insert("s-watch".into(), Box::new(mock)).await;
        mgr.add_watcher(
            r"Kernel\s+panic".into(),
            true,
            false,
            Some("s-watch".into()),
        )
        .await
        .unwrap();

        mgr.record_event_raw("s-watch", "system", "out", "pump", "Kernel ", 7, None)
            .await;
        mgr.record_event_raw("s-watch", "system", "out", "pump", "panic!", 6, None)
            .await;

        let alerts = mgr.list_alerts(10).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].session_id, "s-watch");
        let _ = mgr.remove_and_close("s-watch").await;
    }

    #[tokio::test]
    async fn wait_cancel_drop_cleans_up_waiter_count() {
        let mgr = super::SessionManager::new();
        let (mock, _rx, _sent) = MockConsoleSession::new();
        mgr.insert("s-cancel".into(), Box::new(mock)).await;

        let mgr_wait = mgr.clone();
        let handle = tokio::spawn(async move {
            let _ = mgr_wait
                .wait_for_session(super::WaitRequest {
                    session_id: "s-cancel".into(),
                    keywords: vec!["X".into()],
                    regex: None,
                    case_sensitive: false,
                    preset: None,
                    quiet_ms: None,
                    timeout_ms: 5_000,
                    since_event_id: Some(0),
                    context_after: 2,
                    max_chars: None,
                    read_as_hex: false,
                })
                .await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        handle.abort();
        let _ = handle.await;

        let entry = mgr.sessions.read().await.get("s-cancel").cloned().unwrap();
        assert_eq!(
            entry
                .active_waiters
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
        assert_eq!(
            mgr.global_waiters
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
        let _ = mgr.remove_and_close("s-cancel").await;
    }

    #[test]
    fn compact_console_output_collapses_spinner_frames() {
        assert_eq!(
            super::compact_console_output("/\r-\r\\\r|\r"),
            "[spinner ×4]"
        );
        assert_eq!(
            super::compact_console_output("/\x08-\x08\\\x08|"),
            "[spinner ×4]"
        );
        assert_eq!(
            super::compact_console_output("Building...\n/\n-\n\\\n|\nDone!\n"),
            "Building...\n[spinner ×4]\nDone!\n"
        );
        // Single isolated dash in normal text should not be rewritten
        assert_eq!(super::compact_console_output("a\n-\nb"), "a\n-\nb");
    }

    #[tokio::test]
    async fn pump_events_coalesce_consecutive_spinners() {
        let mgr = super::SessionManager::new();
        let (mock, _rx, _sent) = MockConsoleSession::new();
        mgr.insert("s-spin".into(), Box::new(mock)).await;

        mgr.record_event_raw("s-spin", "system", "out", "pump", "/", 1, None)
            .await;
        mgr.record_event_raw("s-spin", "system", "out", "pump", "-", 1, None)
            .await;
        mgr.record_event_raw("s-spin", "system", "out", "pump", "\\", 1, None)
            .await;
        mgr.record_event_raw("s-spin", "system", "out", "pump", "|", 1, None)
            .await;

        let hist = mgr.get_history("s-spin").await.unwrap();
        assert_eq!(hist.events.len(), 1);
        assert_eq!(hist.events[0].content, "[spinner ×4]");
        assert_eq!(hist.events[0].byte_len, 4);

        // An inbound command breaks coalescing
        mgr.record_event_raw("s-spin", "ai", "in", "exec", "ls\n", 3, None)
            .await;
        mgr.record_event_raw("s-spin", "system", "out", "pump", "ok\n", 3, None)
            .await;

        let hist2 = mgr.get_history("s-spin").await.unwrap();
        assert_eq!(hist2.events.len(), 3);
        let _ = mgr.remove_and_close("s-spin").await;
    }

    #[tokio::test]
    async fn hot_reload_snapshot_exports_and_restores_session() {
        let mgr1 = super::SessionManager::new();
        mgr1.create_ingest_session("s-hot".into(), "uart-log".into())
            .await;
        mgr1.push_ingest_data("s-hot", b"booting...\n", None, false)
            .await
            .unwrap();

        let snap_path = std::env::temp_dir().join(format!(
            "rcm_hot_test_{}.json",
            uuid::Uuid::new_v4()
        ));
        let exported = mgr1
            .export_hot_reload_snapshot_and_close(&snap_path)
            .await
            .unwrap();
        assert_eq!(exported, 1);
        assert!(snap_path.exists());

        let mgr2 = super::SessionManager::new();
        let restored = mgr2
            .restore_from_hot_reload_snapshot(&snap_path)
            .await
            .unwrap();
        assert_eq!(restored, 1);
        assert!(!snap_path.exists());

        let hist = mgr2.get_history("s-hot").await.unwrap();
        assert!(hist
            .events
            .iter()
            .any(|e| e.content.contains("booting...")));
        assert!(hist
            .events
            .iter()
            .any(|e| e.kind == "hot_reload"));
        let _ = mgr2.remove_and_close("s-hot").await;
    }

    #[test]
    fn compute_tmux_delta_avoids_scrollback_replay_when_prompt_mutates() {
        let mut last: Vec<String> = (1..=118).map(|i| format!("old_line_{}", i)).collect();
        last.push("robot@HomeService:~$".to_string());

        let mut next: Vec<String> = (41..=118).map(|i| format!("old_line_{}", i)).collect();
        next.push("robot@HomeService:~$ ls".to_string());
        for i in 1..=39 {
            next.push(format!("new_file_{}", i));
        }
        next.push("robot@HomeService:~$".to_string());

        let delta = super::compute_tmux_delta(&last, &next);
        assert_eq!(delta.first().map(String::as_str), Some("robot@HomeService:~$ ls"));
        assert_eq!(delta.len(), 41);
        assert!(!delta.iter().any(|l| l.starts_with("old_line_")));
    }
}
