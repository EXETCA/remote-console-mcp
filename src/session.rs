use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

pub struct SessionEntry {
    pub session: Arc<Mutex<Box<dyn ConsoleSession>>>,
    pub session_type: &'static str,
    pub target: String,
    pub created_at: DateTime<Utc>,
    pub history: Mutex<HistoryBuffer>,
    pub next_event_id: AtomicU64,
    pub next_archive_seq: AtomicU64,
    pub tx: broadcast::Sender<SessionEvent>,
    pub lock_state: Mutex<Option<SessionLockInfo>>,
    pub busy_state: Mutex<Option<SessionBusyInfo>>,
    pub ingest_sink: Option<(Arc<StdMutex<VecDeque<u8>>>, Arc<Notify>)>,
    /// Ensures a peer-disconnect event is logged only once per session.
    pub disconnect_logged: AtomicBool,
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

    pub async fn insert(&self, id: SessionId, session: Box<dyn ConsoleSession>) {
        let session_type = session.session_type();
        let target = session.target().to_string();
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let entry = Arc::new(SessionEntry {
            session: Arc::new(Mutex::new(session)),
            session_type,
            target,
            created_at: Utc::now(),
            history: Mutex::new(HistoryBuffer::new()),
            next_event_id: AtomicU64::new(1),
            next_archive_seq: AtomicU64::new(1),
            tx,
            lock_state: Mutex::new(None),
            busy_state: Mutex::new(None),
            ingest_sink: None,
            disconnect_logged: AtomicBool::new(false),
        });
        self.sessions.write().await.insert(id, entry);
    }

    pub async fn create_ingest_session(&self, id: SessionId, source_label: String) {
        let (sess, rx_buf, rx_notify) = IngestSession::new(source_label.clone());
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let entry = Arc::new(SessionEntry {
            session: Arc::new(Mutex::new(Box::new(sess))),
            session_type: "ingest",
            target: source_label.clone(),
            created_at: Utc::now(),
            history: Mutex::new(HistoryBuffer::new()),
            next_event_id: AtomicU64::new(1),
            next_archive_seq: AtomicU64::new(1),
            tx,
            lock_state: Mutex::new(None),
            busy_state: Mutex::new(None),
            ingest_sink: Some((rx_buf, rx_notify)),
            disconnect_logged: AtomicBool::new(false),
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

        // Compact/deduplicate noisy terminal output (progress bars, \r overwrites, duplicate lines)
        // before storing in memory and disk archives.
        let mut content_str: String = if direction == "out" {
            compact_console_output(&content.into())
        } else {
            content.into()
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
            let sz = HistoryBuffer::event_mem_bytes(&event);
            hist.total_bytes += sz;
            hist.events.push_back(event.clone());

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

    pub async fn subscribe(&self, session_id: &str) -> Result<broadcast::Receiver<SessionEvent>, String> {
        let guard = self.sessions.read().await;
        guard
            .get(session_id)
            .map(|e| e.tx.subscribe())
            .ok_or_else(|| format!("Unknown or closed session_id: '{}'", session_id))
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

    pub async fn remove_and_close(&self, session_id: &str) -> Result<(), String> {
        self.remove_and_close_with_actor(session_id, "ai").await
    }

    pub async fn remove_and_close_with_actor(
        &self,
        session_id: &str,
        actor: &str,
    ) -> Result<(), String> {
        let entry = self
            .sessions
            .write()
            .await
            .remove(session_id)
            .ok_or_else(|| format!("Unknown session_id: '{}'", session_id))?;

        let close_res = {
            let mut sess = entry.session.lock().await;
            sess.close().await
        };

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

        close_res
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
        &self,
        pattern: String,
        is_regex: bool,
        auto_flush: bool,
        session_id: Option<String>,
    ) -> Result<WatcherRule, String> {
        if pattern.trim().is_empty() {
            return Err("Watcher pattern cannot be empty".to_string());
        }
        if is_regex {
            regex::Regex::new(&pattern).map_err(|e| format!("Invalid regex: {}", e))?;
        }
        let rule = WatcherRule {
            id: format!("watch-{}", &Uuid::new_v4().to_string()[..8]),
            pattern,
            is_regex,
            auto_flush,
            session_id: session_id.filter(|s| !s.trim().is_empty()),
            created_at: Utc::now(),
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
        let rules = self.watchers.read().await.clone();
        if rules.is_empty() {
            return;
        }
        let content_lower = content.to_lowercase();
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
                regex::Regex::new(&rule.pattern)
                    .map(|re| re.is_match(content))
                    .unwrap_or(false)
            } else {
                content_lower.contains(&rule.pattern.to_lowercase())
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

/// Collapses `\r`-overwritten progress bars, consecutive progress-indicator lines,
/// consecutive identical lines `(×N)`, and excessive blank lines to save RAM and AI tokens.
pub fn compact_console_output(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let normalized = input.replace("\r\n", "\n");
    let mut lines: Vec<String> = Vec::new();

    for raw_line in normalized.split('\n') {
        if raw_line.contains('\r') {
            let parts: Vec<&str> = raw_line
                .split('\r')
                .map(|s| s.trim_end())
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                lines.push(String::new());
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

    // Pass 2: collapse consecutive progress lines with same skeleton & consecutive identical lines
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
}
