use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use russh::client;
use russh::keys::{PrivateKeyWithHashAlg, decode_secret_key, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tracing::{debug, warn};

use crate::session::{ConsoleSession, RemoteFsEntry, RemoteFsListResponse};

const MAX_BUF: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteOs {
    Linux,
    Windows,
}

struct SshClientHandler;

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Production deployments can verify against ~/.ssh/known_hosts here.
        Ok(true)
    }
}

pub struct SshConnectParams {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub private_key_path: Option<String>,
    pub private_key_pem: Option<String>,
    pub key_passphrase: Option<String>,
}

struct SharedState {
    buf: VecDeque<u8>,
    last_write: Option<Instant>,
    closed_reason: Option<String>,
}

pub struct SshSession {
    target: String,
    handle: Arc<client::Handle<SshClientHandler>>,
    input_tx: mpsc::Sender<Vec<u8>>,
    shared: Arc<Mutex<SharedState>>,
    notify: Arc<Notify>,
    close_tx: Option<oneshot::Sender<()>>,
    remote_os: Option<RemoteOs>,
}

impl SshSession {
    pub async fn connect(params: SshConnectParams) -> Result<Self, String> {
        let target = format!("{}@{}:{}", params.user, params.host, params.port);

        let mut config = client::Config::default();
        config.inactivity_timeout = None;
        config.keepalive_interval = Some(Duration::from_secs(30));
        config.keepalive_max = 3;
        let config = Arc::new(config);

        let addr = format!("{}:{}", params.host, params.port);
        let mut handle = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(config, addr.as_str(), SshClientHandler),
        )
        .await
        .map_err(|_| format!("SSH connection to {} timed out", addr))?
        .map_err(|e| format!("SSH connect error to {}: {}", addr, e))?;

        let mut authed = false;

        if let Some(pem) = &params.private_key_pem {
            let key = decode_secret_key(pem, params.key_passphrase.as_deref())
                .map_err(|e| format!("Failed to decode private_key_pem: {}", e))?;
            let hash_alg = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
            let res = handle
                .authenticate_publickey(
                    &params.user,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
                .map_err(|e| format!("SSH publickey auth error: {}", e))?;
            authed = res.success();
        } else if let Some(path) = &params.private_key_path {
            let key = load_secret_key(path, params.key_passphrase.as_deref())
                .map_err(|e| format!("Failed to load private key '{}': {}", path, e))?;
            let hash_alg = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
            let res = handle
                .authenticate_publickey(
                    &params.user,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
                .map_err(|e| format!("SSH publickey auth error: {}", e))?;
            authed = res.success();
        }

        if !authed {
            if let Some(password) = &params.password {
                let res = handle
                    .authenticate_password(&params.user, password)
                    .await
                    .map_err(|e| format!("SSH password auth error: {}", e))?;
                authed = res.success();
            }
        }

        if !authed {
            return Err(format!("SSH authentication failed for {}", target));
        }

        let mut channel = handle
            .channel_open_session()
            .await
            .map_err(|e| format!("Failed to open SSH session channel: {}", e))?;

        channel
            .request_pty(false, "xterm-256color", 120, 40, 0, 0, &[])
            .await
            .map_err(|e| format!("Failed to request PTY: {}", e))?;

        channel
            .request_shell(false)
            .await
            .map_err(|e| format!("Failed to request shell: {}", e))?;

        let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(256);
        let (close_tx, mut close_rx) = oneshot::channel::<()>();
        let shared = Arc::new(Mutex::new(SharedState {
            buf: VecDeque::with_capacity(8192),
            last_write: None,
            closed_reason: None,
        }));
        let notify = Arc::new(Notify::new());

        let handle = Arc::new(handle);
        let handle_bg = handle.clone();
        let shared_bg = shared.clone();
        let notify_bg = notify.clone();
        let target_bg = target.clone();

        tokio::spawn(async move {
            let reason: String;
            loop {
                tokio::select! {
                    _ = &mut close_rx => {
                        let _ = channel.eof().await;
                        let _ = handle_bg.disconnect(Disconnect::ByApplication, "", "en").await;
                        reason = "Closed by client".to_string();
                        break;
                    }
                    maybe_in = input_rx.recv() => {
                        match maybe_in {
                            Some(bytes) => {
                                if let Err(e) = channel.data(&bytes[..]).await {
                                    reason = format!("SSH write error: {}", e);
                                    break;
                                }
                            }
                            None => {
                                reason = "Input channel closed".to_string();
                                break;
                            }
                        }
                    }
                    msg = channel.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => {
                                let mut st = shared_bg.lock().await;
                                st.buf.extend(&*data);
                                if st.buf.len() > MAX_BUF {
                                    let excess = st.buf.len() - MAX_BUF;
                                    st.buf.drain(..excess);
                                }
                                st.last_write = Some(Instant::now());
                                drop(st);
                                notify_bg.notify_waiters();
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                let mut st = shared_bg.lock().await;
                                st.buf.extend(&*data);
                                if st.buf.len() > MAX_BUF {
                                    let excess = st.buf.len() - MAX_BUF;
                                    st.buf.drain(..excess);
                                }
                                st.last_write = Some(Instant::now());
                                drop(st);
                                notify_bg.notify_waiters();
                            }
                            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                                reason = "Remote SSH channel closed".to_string();
                                break;
                            }
                            Some(other) => {
                                debug!(?other, target = %target_bg, "SSH channel event");
                            }
                        }
                    }
                }
            }
            warn!(target = %target_bg, %reason, "SSH session ended");
            shared_bg.lock().await.closed_reason = Some(reason);
            notify_bg.notify_waiters();
        });

        Ok(Self {
            target,
            handle,
            input_tx,
            shared,
            notify,
            close_tx: Some(close_tx),
            remote_os: None,
        })
    }

    async fn exec_raw(&self, cmd: &str) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
        let mut ch = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| format!("Failed to open SSH exec channel: {}", e))?;
        ch.exec(true, cmd)
            .await
            .map_err(|e| format!("SSH exec failed: {}", e))?;

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut exit_code = 0u32;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout_buf.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, .. } => stderr_buf.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => exit_code = exit_status,
                ChannelMsg::Close | ChannelMsg::Eof => {}
                _ => {}
            }
        }
        Ok((exit_code, stdout_buf, stderr_buf))
    }

    async fn detect_os(&mut self) -> RemoteOs {
        if let Some(os) = self.remote_os {
            return os;
        }
        let os = match self.exec_raw("uname -s").await {
            Ok((0, out, _)) => {
                let s = String::from_utf8_lossy(&out).to_lowercase();
                if s.contains("linux")
                    || s.contains("darwin")
                    || s.contains("bsd")
                    || s.contains("sunos")
                {
                    RemoteOs::Linux
                } else {
                    RemoteOs::Windows
                }
            }
            _ => RemoteOs::Windows,
        };
        self.remote_os = Some(os);
        os
    }
}

#[async_trait]
impl ConsoleSession for SshSession {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(reason) = &self.shared.lock().await.closed_reason {
            return Err(format!("SSH session '{}' closed: {}", self.target, reason));
        }
        self.input_tx
            .send(data.to_vec())
            .await
            .map_err(|_| format!("SSH session '{}' input channel closed", self.target))
    }

    async fn read(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let idle = Duration::from_millis(100.min(timeout_ms.max(10)));

        loop {
            let now = Instant::now();
            let done = {
                let st = self.shared.lock().await;
                if !st.buf.is_empty() {
                    match st.last_write {
                        Some(t) => now.duration_since(t) >= idle || now >= deadline,
                        None => true,
                    }
                } else {
                    st.closed_reason.is_some() || now >= deadline
                }
            };
            if done {
                break;
            }
            let step = deadline.saturating_duration_since(now).min(idle);
            let _ = tokio::time::timeout(step, self.notify.notified()).await;
        }

        let mut st = self.shared.lock().await;
        let out: Vec<u8> = st.buf.drain(..).collect();
        if out.is_empty() {
            if let Some(reason) = &st.closed_reason {
                return Err(format!("SSH session '{}' closed: {}", self.target, reason));
            }
        }
        Ok(out)
    }

    async fn close(&mut self) -> Result<(), String> {
        if let Some(tx) = self.close_tx.take() {
            let _ = tx.send(());
        }
        Ok(())
    }

    fn session_type(&self) -> &'static str {
        "ssh"
    }

    fn target(&self) -> &str {
        &self.target
    }

    async fn upload_file(&mut self, remote_path: &str, data: &[u8]) -> Result<usize, String> {
        let os = self.detect_os().await;
        let norm = normalize_path_for_os(remote_path, os);
        if os == RemoteOs::Windows {
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::STANDARD.encode(data);
            let ps_path = norm.replace('\'', "''");
            let cmd = format!(
                "powershell -NoProfile -Command \"[IO.File]::WriteAllBytes('{}', [Convert]::FromBase64String('{}'))\"",
                ps_path, b64
            );
            let (code, _, err) = self.exec_raw(&cmd).await?;
            if code != 0 {
                return Err(format!(
                    "Windows SSH upload failed ({}): {}",
                    code,
                    String::from_utf8_lossy(&err).trim()
                ));
            }
            return Ok(data.len());
        }

        let mut ch = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| format!("Failed to open SSH exec channel: {}", e))?;
        let quoted = shell_quote(&norm);
        let cmd = format!("cat > {}", quoted);
        ch.exec(true, cmd)
            .await
            .map_err(|e| format!("SSH exec upload failed: {}", e))?;

        for chunk in data.chunks(32 * 1024) {
            ch.data(chunk)
                .await
                .map_err(|e| format!("SSH upload data error: {}", e))?;
        }
        ch.eof()
            .await
            .map_err(|e| format!("SSH upload eof error: {}", e))?;

        let mut exit_code: Option<u32> = None;
        let mut stderr_buf = Vec::new();
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::ExtendedData { data, .. } => stderr_buf.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                ChannelMsg::Close | ChannelMsg::Eof => {}
                _ => {}
            }
        }
        if exit_code.unwrap_or(0) != 0 {
            let err_msg = String::from_utf8_lossy(&stderr_buf);
            return Err(format!(
                "Remote upload exited with {}: {}",
                exit_code.unwrap_or(1),
                err_msg.trim()
            ));
        }
        Ok(data.len())
    }

    async fn download_file(&mut self, remote_path: &str) -> Result<Vec<u8>, String> {
        let os = self.detect_os().await;
        let norm = normalize_path_for_os(remote_path, os);
        if os == RemoteOs::Windows {
            use base64::Engine as _;
            let ps_path = norm.replace('\'', "''");
            let cmd = format!(
                "powershell -NoProfile -Command \"[Convert]::ToBase64String([IO.File]::ReadAllBytes('{}'))\"",
                ps_path
            );
            let (code, out, err) = self.exec_raw(&cmd).await?;
            if code != 0 {
                return Err(format!(
                    "Windows SSH download failed ({}): {}",
                    code,
                    String::from_utf8_lossy(&err).trim()
                ));
            }
            let cleaned: String = String::from_utf8_lossy(&out)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            return base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .map_err(|e| format!("Base64 decode failed: {}", e));
        }

        let quoted = shell_quote(&norm);
        let cmd = format!("cat {}", quoted);
        let (code, out, err) = self.exec_raw(&cmd).await?;
        if code != 0 {
            let err_msg = String::from_utf8_lossy(&err);
            return Err(format!(
                "Remote download exited with {}: {}",
                code,
                err_msg.trim()
            ));
        }
        Ok(out)
    }

    async fn fs_list(&mut self, path: &str) -> Result<RemoteFsListResponse, String> {
        let os = self.detect_os().await;
        let norm = normalize_path_for_os(path, os);

        if os == RemoteOs::Windows {
            let ps_path = norm.replace('\'', "''");
            let cmd = format!(
                "powershell -NoProfile -Command \"Get-ChildItem -LiteralPath '{}' -Force | Select-Object Name,PSIsContainer,Length | ConvertTo-Json -Compress\"",
                ps_path
            );
            let (code, out, err) = self.exec_raw(&cmd).await?;
            if code != 0 {
                return Err(format!(
                    "Windows dir list failed: {}",
                    String::from_utf8_lossy(&err).trim()
                ));
            }
            let text = String::from_utf8_lossy(&out).trim().to_string();
            let mut entries = Vec::new();
            if !text.is_empty() {
                let items: Vec<serde_json::Value> = if text.starts_with('[') {
                    serde_json::from_str(&text).unwrap_or_default()
                } else if text.starts_with('{') {
                    serde_json::from_str::<serde_json::Value>(&text)
                        .map(|v| vec![v])
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                for item in items {
                    let name = item["Name"].as_str().unwrap_or("").to_string();
                    if name.is_empty() {
                        continue;
                    }
                    let is_dir = item["PSIsContainer"].as_bool().unwrap_or(false);
                    let size = item["Length"].as_u64().unwrap_or(0);
                    let full = if norm.ends_with('\\') {
                        format!("{}{}", norm, name)
                    } else {
                        format!("{}\\{}", norm, name)
                    };
                    entries.push(RemoteFsEntry {
                        name,
                        path: full,
                        is_dir,
                        size,
                    });
                }
            }
            entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
            let parent = windows_parent_dir(&norm);
            return Ok(RemoteFsListResponse {
                os: "windows".to_string(),
                path: norm,
                parent,
                entries,
            });
        }

        // Linux / Unix
        let quoted = shell_quote(&norm);
        let cmd = format!("ls -la {}", quoted);
        let (code, out, err) = self.exec_raw(&cmd).await?;
        if code != 0 {
            return Err(format!(
                "Linux ls failed: {}",
                String::from_utf8_lossy(&err).trim()
            ));
        }

        let text = String::from_utf8_lossy(&out);
        let mut entries = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("total ") {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() < 8 {
                continue;
            }
            let perms = parts[0];
            let is_dir = perms.starts_with('d') || perms.starts_with('l');
            let size = parts[4].parse::<u64>().unwrap_or(0);
            let raw_name = parts[7..].join(" ");
            let name = raw_name
                .split(" -> ")
                .next()
                .unwrap_or(&raw_name)
                .to_string();
            if name == "." || name == ".." || name.is_empty() {
                continue;
            }
            let full = if norm == "/" {
                format!("/{}", name)
            } else {
                format!("{}/{}", norm.trim_end_matches('/'), name)
            };
            entries.push(RemoteFsEntry {
                name,
                path: full,
                is_dir,
                size,
            });
        }
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        let parent = linux_parent_dir(&norm);
        Ok(RemoteFsListResponse {
            os: "linux".to_string(),
            path: norm,
            parent,
            entries,
        })
    }
}

fn normalize_path_for_os(raw: &str, os: RemoteOs) -> String {
    let trimmed = raw.trim();
    match os {
        RemoteOs::Linux => {
            if trimmed.is_empty() {
                return "/".to_string();
            }
            let mut s = trimmed.replace('\\', "/");
            let bytes = s.as_bytes();
            if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
                s = s[2..].to_string();
            }
            if s.is_empty() { "/".to_string() } else { s }
        }
        RemoteOs::Windows => {
            if trimmed.is_empty() || trimmed == "/" {
                return "C:\\".to_string();
            }
            let mut s = trimmed.to_string();
            let bytes = s.as_bytes();
            if bytes.len() >= 2 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && (bytes.len() == 2 || bytes[2] == b'/') {
                let drive = (bytes[1] as char).to_ascii_uppercase();
                let rest = if bytes.len() > 2 { &s[2..] } else { "\\" };
                s = format!("{}:{}", drive, rest);
            }
            s = s.replace('/', "\\");
            if s.len() == 2 && s.ends_with(':') {
                s.push('\\');
            }
            s
        }
    }
}

fn linux_parent_dir(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.rfind('/') {
        Some(0) => Some("/".to_string()),
        Some(idx) => Some(trimmed[..idx].to_string()),
        None => None,
    }
}

fn windows_parent_dir(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('\\');
    if trimmed.len() <= 2 && trimmed.ends_with(':') {
        return None;
    }
    match trimmed.rfind('\\') {
        Some(idx) => {
            let p = &trimmed[..idx];
            if p.len() == 2 && p.ends_with(':') {
                Some(format!("{}\\", p))
            } else {
                Some(p.to_string())
            }
        }
        None => None,
    }
}

fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}
