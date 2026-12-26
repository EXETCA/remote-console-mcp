use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

pub type SessionId = String;

#[async_trait]
pub trait ConsoleSession: Send + Sync {
    async fn send(&mut self, data: &[u8]) -> Result<(), String>;
    async fn read(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String>;
    async fn close(&mut self) -> Result<(), String>;
    fn session_type(&self) -> &'static str;
    fn target(&self) -> &str;
}

pub struct SessionEntry {
    pub session: Arc<Mutex<Box<dyn ConsoleSession>>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub session_type: &'static str,
    pub target: String,
    pub created_at: DateTime<Utc>,
}

pub struct SessionManager {
    sessions: RwLock<HashMap<SessionId, SessionEntry>>,
}

impl SessionManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            sessions: RwLock::new(HashMap::new()),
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
        let entry = SessionEntry {
            session: Arc::new(Mutex::new(session)),
            created_at: Utc::now(),
        };
        self.sessions.write().await.insert(id, entry);
    }

    pub async fn get(&self, session_id: &str) -> Result<Arc<Mutex<Box<dyn ConsoleSession>>>, String> {
        self.sessions
            .read()
            .await
            .get(session_id)
            .map(|e| e.session.clone())
            .ok_or_else(|| format!("Unknown session_id: '{}'", session_id))
    }

    pub async fn remove_and_close(&self, session_id: &str) -> Result<(), String> {
        let entry = self
            .sessions
            .write()
            .await
            .remove(session_id)
            .ok_or_else(|| format!("Unknown session_id: '{}'", session_id))?;

        let mut sess = entry.session.lock().await;
        sess.close().await
    }

    pub async fn list(&self) -> Vec<SessionSummary> {
        let entries: Vec<(String, Arc<Mutex<Box<dyn ConsoleSession>>>, DateTime<Utc>)> = self
            .sessions
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.session.clone(), v.created_at))
            .collect();

        let mut out = Vec::with_capacity(entries.len());
        for (id, sess_arc, created_at) in entries {
            let guard = sess_arc.lock().await;
            out.push(SessionSummary {
                session_id: id,
                session_type: guard.session_type(),
                target: guard.target().to_string(),
                created_at,
            });
        }
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        out
    }
}
