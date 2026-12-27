use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub name: String,
    /// "ssh", "telnet", "serial", "tcp", "process", "ingest"
    pub session_type: String,
    #[serde(default)]
    pub description: Option<String>,
    // SSH / Telnet / TCP
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    // Serial
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub baud: Option<u32>,
    #[serde(default)]
    pub data_bits: Option<u8>,
    #[serde(default)]
    pub parity: Option<String>,
    #[serde(default)]
    pub stop_bits: Option<u8>,
    #[serde(default)]
    pub flow_control: Option<String>,
    // Process
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub cwd: Option<String>,
    // Ingest
    #[serde(default)]
    pub source_label: Option<String>,
}

pub struct ProfileStore {
    file_path: PathBuf,
    profiles: RwLock<BTreeMap<String, DeviceProfile>>,
}

impl ProfileStore {
    pub fn new() -> Arc<Self> {
        let file_path = std::env::var("MCP_PROFILES_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("profiles.json"));

        let initial = std::fs::read_to_string(&file_path)
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, DeviceProfile>>(&s).ok())
            .unwrap_or_default();

        Arc::new(Self {
            file_path,
            profiles: RwLock::new(initial),
        })
    }

    async fn persist(&self, map: &BTreeMap<String, DeviceProfile>) -> Result<(), String> {
        let json = serde_json::to_string_pretty(map)
            .map_err(|e| format!("Failed to serialize profiles: {}", e))?;
        tokio::fs::write(&self.file_path, json)
            .await
            .map_err(|e| format!("Failed to write '{}': {}", self.file_path.display(), e))
    }

    pub async fn list(&self) -> Vec<DeviceProfile> {
        self.profiles.read().await.values().cloned().collect()
    }

    pub async fn get(&self, name: &str) -> Option<DeviceProfile> {
        self.profiles.read().await.get(name).cloned()
    }

    pub async fn upsert(&self, profile: DeviceProfile) -> Result<DeviceProfile, String> {
        let name = profile.name.trim().to_string();
        if name.is_empty() {
            return Err("Profile name cannot be empty".to_string());
        }
        let mut p = profile;
        p.name = name.clone();
        let mut guard = self.profiles.write().await;
        guard.insert(name, p.clone());
        self.persist(&guard).await?;
        Ok(p)
    }

    pub async fn delete(&self, name: &str) -> Result<(), String> {
        let mut guard = self.profiles.write().await;
        if guard.remove(name).is_none() {
            return Err(format!("Unknown profile: '{}'", name));
        }
        self.persist(&guard).await
    }
}
