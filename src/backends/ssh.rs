use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use russh::client;
use russh::keys::{PrivateKeyWithHashAlg, decode_secret_key, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tracing::{debug, warn};

use crate::session::ConsoleSession;

const MAX_BUF: usize = 2 * 1024 * 1024;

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
    input_tx: mpsc::Sender<Vec<u8>>,
    shared: Arc<Mutex<SharedState>>,
    notify: Arc<Notify>,
    close_tx: Option<oneshot::Sender<()>>,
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

        let shared_bg = shared.clone();
        let notify_bg = notify.clone();
        let target_bg = target.clone();

        tokio::spawn(async move {
            let reason: String;
            loop {
                tokio::select! {
                    _ = &mut close_rx => {
                        let _ = channel.eof().await;
                        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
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
            input_tx,
            shared,
            notify,
            close_tx: Some(close_tx),
        })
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
}
