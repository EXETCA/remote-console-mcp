use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use russh::client;
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, decode_secret_key, load_secret_key};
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
    session_type_label: &'static str,
    disconnect_on_close: bool,
    handle: Arc<client::Handle<SshClientHandler>>,
    input_tx: mpsc::Sender<Vec<u8>>,
    shared: Arc<Mutex<SharedState>>,
    notify: Arc<Notify>,
    close_tx: Option<oneshot::Sender<()>>,
    remote_os: Option<RemoteOs>,
}

impl SshSession {
    async fn try_publickey_auth(
        handle: &mut client::Handle<SshClientHandler>,
        user: &str,
        key: PrivateKey,
    ) -> Result<bool, String> {
        let key = Arc::new(key);
        let best_hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
        let mut algs: Vec<Option<HashAlg>> = vec![best_hash];
        if key.algorithm().is_rsa() {
            for candidate in [Some(HashAlg::Sha512), Some(HashAlg::Sha256), None] {
                if !algs.contains(&candidate) {
                    algs.push(candidate);
                }
            }
        }
        let mut last_err = None;
        for alg in algs {
            match handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key.clone(), alg))
                .await
            {
                Ok(res) if res.success() => return Ok(true),
                Ok(_) => {}
                Err(e) => {
                    last_err = Some(format!("SSH publickey auth error ({:?}): {}", alg, e));
                }
            }
        }
        if let Some(e) = last_err {
            Err(e)
        } else {
            Ok(false)
        }
    }

    pub async fn connect(mut params: SshConnectParams) -> Result<Self, String> {
        let mut candidate_keys = apply_ssh_config_defaults(&mut params);
        if let Some(explicit) = &params.private_key_path {
            let exp = expand_tilde(explicit);
            if !exp.is_empty() && !candidate_keys.contains(&exp) {
                candidate_keys.insert(0, exp);
            }
        }
        if params.user.trim().is_empty() {
            params.user = "root".to_string();
        }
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
        let mut auth_notes: Vec<String> = Vec::new();
        let passphrase = params
            .key_passphrase
            .as_deref()
            .or(params.password.as_deref());

        if let Some(pem) = &params.private_key_pem {
            let key = decode_secret_key(pem, passphrase)
                .map_err(|e| format!("Failed to decode private_key_pem: {}", e))?;
            match Self::try_publickey_auth(&mut handle, &params.user, key).await {
                Ok(true) => authed = true,
                Ok(false) => auth_notes.push("private_key_pem rejected".to_string()),
                Err(e) => auth_notes.push(e),
            }
        }

        if !authed {
            for key_path in &candidate_keys {
                if !std::path::Path::new(key_path).is_file() {
                    continue;
                }
                match load_secret_key(key_path, passphrase) {
                    Ok(key) => match Self::try_publickey_auth(&mut handle, &params.user, key).await {
                        Ok(true) => {
                            authed = true;
                            break;
                        }
                        Ok(false) => auth_notes.push(format!("key '{}' rejected", key_path)),
                        Err(e) => auth_notes.push(format!("key '{}': {}", key_path, e)),
                    },
                    Err(e) => {
                        if params.private_key_path.is_some()
                            && expand_tilde(params.private_key_path.as_deref().unwrap_or(""))
                                == *key_path
                        {
                            return Err(format!(
                                "Failed to load private key '{}': {}",
                                key_path, e
                            ));
                        }
                        auth_notes.push(format!("skip key '{}': {}", key_path, e));
                    }
                }
            }
        }

        if !authed {
            if let Some(password) = &params.password {
                if !password.is_empty() {
                    match handle.authenticate_password(&params.user, password).await {
                        Ok(res) if res.success() => authed = true,
                        Ok(_) => auth_notes.push("password rejected".to_string()),
                        Err(e) => auth_notes.push(format!("password auth error: {}", e)),
                    }
                }

                if !authed {
                    match handle
                        .authenticate_keyboard_interactive_start(&params.user, None::<String>)
                        .await
                    {
                        Ok(mut kbi) => loop {
                            match kbi {
                                client::KeyboardInteractiveAuthResponse::Success => {
                                    authed = true;
                                    break;
                                }
                                client::KeyboardInteractiveAuthResponse::Failure { .. } => {
                                    auth_notes.push("keyboard-interactive rejected".to_string());
                                    break;
                                }
                                client::KeyboardInteractiveAuthResponse::InfoRequest {
                                    prompts,
                                    ..
                                } => {
                                    let responses = vec![password.clone(); prompts.len()];
                                    match handle
                                        .authenticate_keyboard_interactive_respond(responses)
                                        .await
                                    {
                                        Ok(next) => kbi = next,
                                        Err(e) => {
                                            auth_notes.push(format!(
                                                "keyboard-interactive respond error: {}",
                                                e
                                            ));
                                            break;
                                        }
                                    }
                                }
                            }
                        },
                        Err(e) => auth_notes.push(format!("keyboard-interactive error: {}", e)),
                    }
                }
            }
        }

        if !authed {
            if let Ok(res) = handle.authenticate_none(&params.user).await {
                if res.success() {
                    authed = true;
                }
            }
        }

        if !authed {
            let detail = if auth_notes.is_empty() {
                String::new()
            } else {
                format!(" ({})", auth_notes.join("; "))
            };
            return Err(format!("SSH authentication failed for {}{}", target, detail));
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

        let disconnect_on_close = true;
        tokio::spawn(async move {
            let reason: String;
            loop {
                tokio::select! {
                    _ = &mut close_rx => {
                        let _ = channel.eof().await;
                        let _ = channel.close().await;
                        if disconnect_on_close {
                            let _ = handle_bg.disconnect(Disconnect::ByApplication, "", "en").await;
                        }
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
            session_type_label: "ssh",
            disconnect_on_close: true,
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

    async fn disconnect_reason(&mut self) -> Option<String> {
        if let Some(reason) = self.shared.lock().await.closed_reason.clone() {
            return Some(reason);
        }
        if self.input_tx.is_closed() {
            return Some("SSH transport closed".to_string());
        }
        None
    }

    fn session_type(&self) -> &'static str {
        self.session_type_label
    }

    fn target(&self) -> &str {
        &self.target
    }

    async fn open_tmux_pty_for_target(
        &self,
        tmux_target: &str,
        cols: u32,
        rows: u32,
    ) -> Result<crate::session::TmuxPtyStream, String> {
        let trimmed = tmux_target.trim();
        if trimmed.is_empty()
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.' | '%'))
        {
            return Err("Invalid tmux target".to_string());
        }

        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| format!("Failed to open SSH PTY channel: {}", e))?;

        let cols = cols.clamp(20, 500);
        let rows = rows.clamp(5, 200);
        channel
            .request_pty(false, "xterm-256color", cols, rows, 0, 0, &[])
            .await
            .map_err(|e| format!("Failed to request PTY for tmux attach: {}", e))?;

        let attach_cmd = if trimmed.starts_with('%') {
            format!(
                "S=$(tmux display-message -p -t '{t}' '#{{session_name}}' 2>/dev/null); if [ -n \"$S\" ]; then exec tmux attach-session -t \"$S\" \\; select-pane -t '{t}'; else exec tmux attach-session; fi",
                t = trimmed
            )
        } else if let Some((sess, rest)) = trimmed.split_once(':') {
            if rest.contains('.') {
                let win = rest.split('.').next().unwrap_or("0");
                format!(
                    "exec tmux attach-session -t '{s}' \\; select-window -t '{s}:{w}' \\; select-pane -t '{t}'",
                    s = sess,
                    w = win,
                    t = trimmed
                )
            } else {
                format!(
                    "exec tmux attach-session -t '{s}' \\; select-window -t '{t}'",
                    s = sess,
                    t = trimmed
                )
            }
        } else {
            format!("exec tmux attach-session -t '{}'", trimmed)
        };

        channel
            .exec(true, attach_cmd.as_bytes())
            .await
            .map_err(|e| format!("Failed to exec tmux attach: {}", e))?;

        let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(256);
        let (resize_tx, mut resize_rx) = mpsc::channel::<(u32, u32)>(32);
        let (output_tx, output_rx) = mpsc::channel::<Vec<u8>>(256);
        let (close_tx, mut close_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut close_rx => {
                        let _ = channel.eof().await;
                        let _ = channel.close().await;
                        break;
                    }
                    maybe_in = input_rx.recv() => {
                        match maybe_in {
                            Some(bytes) => {
                                if channel.data(&bytes[..]).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                break;
                            }
                        }
                    }
                    maybe_rs = resize_rx.recv() => {
                        if let Some((c, r)) = maybe_rs {
                            let _ = channel.window_change(c.clamp(20, 500), r.clamp(5, 200), 0, 0).await;
                        }
                    }
                    msg = channel.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => {
                                if output_tx.send(data.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                if output_tx.send(data.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok(crate::session::TmuxPtyStream {
            input_tx,
            resize_tx,
            output_rx,
            close_tx,
        })
    }

    async fn open_tmux_attach(
        &self,
        tmux_target: &str,
    ) -> Result<Box<dyn ConsoleSession>, String> {
        let trimmed = tmux_target.trim();
        if trimmed.is_empty()
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.' | '%'))
        {
            return Err("Invalid tmux target".to_string());
        }

        // Open a dedicated non-PTY SSH shell channel for clean, isolated capture-pane + send-keys
        // (avoids 2D ncurses TUI redraws, split-pane crosstalk, and _mcp_v_* view sessions).
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| format!("Failed to open SSH tmux channel: {}", e))?;

        channel
            .request_shell(false)
            .await
            .map_err(|e| format!("Failed to request shell for tmux channel: {}", e))?;

        let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(256);
        let (close_tx, mut close_rx) = oneshot::channel::<()>();
        let shared = Arc::new(Mutex::new(SharedState {
            buf: VecDeque::with_capacity(8192),
            last_write: None,
            closed_reason: None,
        }));
        let notify = Arc::new(Notify::new());

        let shared_bg = shared.clone();
        let notify_bg = notify.clone();
        let display_target = format!("{} · {}", self.target, trimmed);
        let target_bg = display_target.clone();

        tokio::spawn(async move {
            let reason: String;
            loop {
                tokio::select! {
                    _ = &mut close_rx => {
                        let _ = channel.eof().await;
                        let _ = channel.close().await;
                        reason = "Detached tmux channel".to_string();
                        break;
                    }
                    maybe_in = input_rx.recv() => {
                        match maybe_in {
                            Some(bytes) => {
                                if let Err(e) = channel.data(&bytes[..]).await {
                                    reason = format!("SSH tmux write error: {}", e);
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
                                reason = "Remote tmux channel closed".to_string();
                                break;
                            }
                            Some(other) => {
                                debug!(?other, target = %target_bg, "SSH tmux channel event");
                            }
                        }
                    }
                }
            }
            shared_bg.lock().await.closed_reason = Some(reason);
            notify_bg.notify_waiters();
        });

        let quiet_ssh: Box<dyn ConsoleSession> = Box::new(Self {
            target: display_target.clone(),
            session_type_label: "ssh",
            disconnect_on_close: false,
            handle: self.handle.clone(),
            input_tx,
            shared,
            notify,
            close_tx: Some(close_tx),
            remote_os: self.remote_os,
        });

        Ok(Box::new(crate::session::VirtualTmuxSession::new(
            Arc::new(Mutex::new(quiet_ssh)),
            trimmed.to_string(),
            display_target,
        )))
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
                "powershell -NoProfile -Command \"Get-ChildItem -LiteralPath '{}' -Force | Select-Object Name,PSIsContainer,Length,Mode,LastWriteTime | ConvertTo-Json -Compress\"",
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
                        perms: item["Mode"].as_str().unwrap_or("").to_string(),
                        date: item["LastWriteTime"].as_str().unwrap_or("").to_string(),
                        ..Default::default()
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
            let Some(item) = parse_ls_long_line(line) else {
                continue;
            };
            let full = if norm == "/" {
                format!("/{}", item.name)
            } else {
                format!("{}/{}", norm.trim_end_matches('/'), item.name)
            };
            entries.push(RemoteFsEntry {
                name: item.name,
                path: full,
                is_dir: item.is_dir,
                size: item.size,
                perms: item.perms,
                links: item.links,
                owner: item.owner,
                group: item.group,
                date: item.date,
                target: item.target,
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

fn find_user_ssh_dir() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("MCP_SSH_CONFIG_PATH") {
        let pb = std::path::PathBuf::from(p);
        if let Some(parent) = pb.parent() {
            if parent.is_dir() {
                return Some(parent.to_path_buf());
            }
        }
    }
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let ssh_dir = std::path::PathBuf::from(home).join(".ssh");
        if ssh_dir.is_dir() {
            return Some(ssh_dir);
        }
    }
    if let Ok(entries) = std::fs::read_dir(r"C:\Users") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if matches!(s.as_ref(), "Public" | "Default" | "Default User" | "All Users") {
                continue;
            }
            let ssh_dir = entry.path().join(".ssh");
            if ssh_dir.join("config").is_file() || ssh_dir.is_dir() {
                return Some(ssh_dir);
            }
        }
    }
    None
}

fn expand_tilde(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"').trim_matches('\'');
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        if let Some(home) = find_user_ssh_dir()
            .and_then(|d| d.parent().map(|p| p.to_path_buf()))
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .or_else(|| std::env::var_os("HOME"))
                    .map(std::path::PathBuf::from)
            })
        {
            return home.join(rest).to_string_lossy().into_owned();
        }
    }
    trimmed.to_string()
}

fn apply_ssh_config_defaults(params: &mut SshConnectParams) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    let Some(ssh_dir) = find_user_ssh_dir() else {
        return keys;
    };
    let cfg_path = ssh_dir.join("config");
    if let Ok(content) = std::fs::read_to_string(&cfg_path) {
        #[derive(Default)]
        struct HostBlock {
            patterns: Vec<String>,
            hostname: Option<String>,
            user: Option<String>,
            port: Option<u16>,
            identity_files: Vec<String>,
        }

        let mut blocks: Vec<HostBlock> = Vec::new();
        let mut cur: Option<HostBlock> = None;

        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
            let key = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let val = parts
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches('=')
                .trim()
                .trim_matches('"')
                .to_string();
            if val.is_empty() {
                continue;
            }
            if key == "host" {
                if let Some(b) = cur.take() {
                    blocks.push(b);
                }
                cur = Some(HostBlock {
                    patterns: val.split_whitespace().map(|s| s.to_string()).collect(),
                    ..Default::default()
                });
            } else if let Some(b) = cur.as_mut() {
                match key.as_str() {
                    "hostname" => b.hostname = Some(val),
                    "user" => b.user = Some(val),
                    "port" => b.port = val.parse::<u16>().ok(),
                    "identityfile" => b.identity_files.push(val),
                    _ => {}
                }
            }
        }
        if let Some(b) = cur.take() {
            blocks.push(b);
        }

        let target_host = params.host.trim().to_string();
        for b in blocks {
            let matches_host = b.patterns.iter().any(|p| p == &target_host);
            let matches_hostname = b.hostname.as_deref() == Some(target_host.as_str());
            let is_wildcard = b.patterns.iter().any(|p| p == "*");
            if matches_host || matches_hostname || is_wildcard {
                if matches_host {
                    if let Some(hn) = b.hostname {
                        params.host = hn;
                    }
                }
                if params.user.trim().is_empty() {
                    if let Some(u) = b.user {
                        params.user = u;
                    }
                }
                if params.port == 22 {
                    if let Some(p) = b.port {
                        params.port = p;
                    }
                }
                for id_file in b.identity_files {
                    let expanded = expand_tilde(&id_file);
                    if !expanded.is_empty() && !keys.contains(&expanded) {
                        keys.push(expanded);
                    }
                }
                if params.private_key_path.is_none() && params.private_key_pem.is_none() {
                    if let Some(first) = keys.first() {
                        params.private_key_path = Some(first.clone());
                    }
                }
            }
        }
    }

    for default_name in ["id_ed25519", "id_ecdsa", "id_rsa", "id_dsa"] {
        let p = ssh_dir.join(default_name);
        if p.is_file() {
            let s = p.to_string_lossy().into_owned();
            if !keys.contains(&s) {
                keys.push(s);
            }
        }
    }
    keys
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

#[derive(Debug, PartialEq, Eq)]
struct LsLongLine {
    perms: String,
    links: String,
    owner: String,
    group: String,
    size: u64,
    date: String,
    name: String,
    target: Option<String>,
    is_dir: bool,
}

/// Byte ranges of each whitespace-separated token, used to preserve the exact
/// spacing inside the date column and filenames from `ls -la` output.
fn token_spans(s: &str) -> Vec<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i > start {
            spans.push((start, i));
        }
    }
    spans
}

/// Parse one line of `ls -la` output (GNU coreutils / BusyBox / BSD).
///
/// Column layout is: `<perms> <links> <owner> <group> <size> <month> <day> <time-or-year> <name...>`
/// The timestamp always occupies 3 whitespace-separated fields in default `ls -la` output,
/// so the filename starts at index 8. Starting at index 7 (a previous off-by-one) swallowed
/// the year of older entries — e.g. `Jun 19  2024 home` became `2024 home`, producing
/// `ls: cannot access '/2024 home': No such file or directory`.
fn parse_ls_long_line(line: &str) -> Option<LsLongLine> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("total ") {
        return None;
    }
    let spans = token_spans(trimmed);
    if spans.len() < 9 {
        return None;
    }
    let field = |idx: usize| -> String { trimmed[spans[idx].0..spans[idx].1].to_string() };
    let perms = field(0);
    let is_dir = perms.starts_with('d') || perms.starts_with('l');
    let size = field(4).parse::<u64>().unwrap_or(0);
    let date = trimmed[spans[5].0..spans[7].1].to_string();
    let raw_name = trimmed[spans[8].0..].to_string();
    let (name, target) = if perms.starts_with('l') {
        match raw_name.split_once(" -> ") {
            Some((n, t)) => (n.to_string(), Some(t.to_string())),
            None => (raw_name, None),
        }
    } else {
        (raw_name, None)
    };
    if name == "." || name == ".." || name.is_empty() {
        return None;
    }
    Some(LsLongLine {
        perms,
        links: field(1),
        owner: field(2),
        group: field(3),
        size,
        date,
        name,
        target,
        is_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected(perms: &str, links: &str, size: u64, date: &str, name: &str, target: Option<&str>) -> LsLongLine {
        LsLongLine {
            perms: perms.to_string(),
            links: links.to_string(),
            owner: "root".to_string(),
            group: "root".to_string(),
            size,
            date: date.to_string(),
            name: name.to_string(),
            target: target.map(|s| s.to_string()),
            is_dir: perms.starts_with('d') || perms.starts_with('l'),
        }
    }

    #[test]
    fn parse_ls_long_line_extracts_all_columns_and_keeps_spaces() {
        // Old directory: timestamp uses the year column instead of HH:MM
        assert_eq!(
            parse_ls_long_line("drwxr-xr-x   5 root root       4096 Jun 19  2024 home"),
            Some(expected("drwxr-xr-x", "5", 4096, "Jun 19  2024", "home", None))
        );
        // Filename with spaces
        assert_eq!(
            parse_ls_long_line("drwxr-xr-x   2 root root       4096 Dec 27 12:00 2024 home"),
            Some(expected("drwxr-xr-x", "2", 4096, "Dec 27 12:00", "2024 home", None))
        );
        // Symlink: split target arrow only for links
        assert_eq!(
            parse_ls_long_line("lrwxrwxrwx   1 root root          7 Dec 23  2022 bin -> usr/bin"),
            Some(expected("lrwxrwxrwx", "1", 7, "Dec 23  2022", "bin", Some("usr/bin")))
        );
        // BusyBox padding + old year + hidden dir
        assert_eq!(
            parse_ls_long_line("drwxr-xr-x    3 root     root          4096 Jul 25  2025 .config"),
            Some(expected("drwxr-xr-x", "3", 4096, "Jul 25  2025", ".config", None))
        );
        // Regular file whose name contains " -> " must not be truncated
        assert_eq!(
            parse_ls_long_line("-rw-r--r--   1 root root         12 Dec 27 12:00 notes -> todo.txt"),
            Some(expected("-rw-r--r--", "1", 12, "Dec 27 12:00", "notes -> todo.txt", None))
        );
        // Multiple consecutive spaces inside filename are preserved verbatim
        assert_eq!(
            parse_ls_long_line("-rw-r--r--   1 root root         12 Dec 27 12:00 2024  home"),
            Some(expected("-rw-r--r--", "1", 12, "Dec 27 12:00", "2024  home", None))
        );
        assert_eq!(parse_ls_long_line("total 8388688"), None);
        assert_eq!(
            parse_ls_long_line("drwxr-xr-x  18 root root 4096 Aug  9 15:04 ."),
            None
        );
        assert_eq!(
            parse_ls_long_line("drwxr-xr-x  18 root root 4096 Aug  9 15:04 .."),
            None
        );
    }
}
