use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tracing::warn;

use crate::session::ConsoleSession;

const MAX_BUF: usize = 2 * 1024 * 1024;

// Telnet RFC 854 commands
const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

#[derive(Debug, Clone, Copy)]
enum TelnetParseState {
    Data,
    Iac,
    Negotiate(u8),
    Subnegotiate,
    SubnegotiateIac,
}

struct TelnetParser {
    state: TelnetParseState,
}

impl TelnetParser {
    fn new() -> Self {
        Self {
            state: TelnetParseState::Data,
        }
    }

    fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut clean = Vec::with_capacity(input.len());
        let mut replies = Vec::new();

        for &b in input {
            match self.state {
                TelnetParseState::Data => {
                    if b == IAC {
                        self.state = TelnetParseState::Iac;
                    } else {
                        clean.push(b);
                    }
                }
                TelnetParseState::Iac => match b {
                    IAC => {
                        clean.push(IAC);
                        self.state = TelnetParseState::Data;
                    }
                    WILL | WONT | DO | DONT => {
                        self.state = TelnetParseState::Negotiate(b);
                    }
                    SB => {
                        self.state = TelnetParseState::Subnegotiate;
                    }
                    _ => {
                        self.state = TelnetParseState::Data;
                    }
                },
                TelnetParseState::Negotiate(cmd) => {
                    match cmd {
                        DO => replies.extend_from_slice(&[IAC, WONT, b]),
                        WILL => {
                            if b == 1 || b == 3 {
                                replies.extend_from_slice(&[IAC, DO, b]);
                            } else {
                                replies.extend_from_slice(&[IAC, DONT, b]);
                            }
                        }
                        _ => {}
                    }
                    self.state = TelnetParseState::Data;
                }
                TelnetParseState::Subnegotiate => {
                    if b == IAC {
                        self.state = TelnetParseState::SubnegotiateIac;
                    }
                }
                TelnetParseState::SubnegotiateIac => {
                    if b == SE {
                        self.state = TelnetParseState::Data;
                    } else if b != IAC {
                        self.state = TelnetParseState::Subnegotiate;
                    }
                }
            }
        }

        (clean, replies)
    }
}

fn escape_iac(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        out.push(b);
        if b == IAC {
            out.push(IAC);
        }
    }
    out
}

/// Strip common ANSI/VT100 CSI/OSC escape sequences so network device output is clean text.
pub fn strip_ansi_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == 0x1b {
            if i + 1 < input.len() {
                match input[i + 1] {
                    b'[' => {
                        // CSI sequence: ESC [ ... final byte (0x40..=0x7E)
                        i += 2;
                        while i < input.len() && !(0x40..=0x7E).contains(&input[i]) {
                            i += 1;
                        }
                        i += 1;
                        continue;
                    }
                    b']' => {
                        // OSC sequence: ESC ] ... BEL (0x07) or ST (ESC \)
                        i += 2;
                        while i < input.len() {
                            if input[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if input[i] == 0x1b && i + 1 < input.len() && input[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                        continue;
                    }
                    _ => {
                        i += 2;
                        continue;
                    }
                }
            } else {
                i += 1;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

struct SharedState {
    buf: VecDeque<u8>,
    last_write: Option<Instant>,
    closed_reason: Option<String>,
}

pub struct TelnetSession {
    target: String,
    input_tx: mpsc::Sender<Vec<u8>>,
    shared: Arc<Mutex<SharedState>>,
    notify: Arc<Notify>,
    close_tx: Option<oneshot::Sender<()>>,
}

impl TelnetSession {
    pub async fn connect(host: String, port: u16) -> Result<Self, String> {
        let addr = format!("{}:{}", host, port);
        let stream = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("Telnet connection to {} timed out", addr))?
            .map_err(|e| format!("Telnet connect error to {}: {}", addr, e))?;

        let _ = stream.set_nodelay(true);
        let (mut reader, mut writer) = stream.into_split();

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
        let target_bg = addr.clone();

        tokio::spawn(async move {
            let mut parser = TelnetParser::new();
            let mut read_buf = [0u8; 4096];
            let reason: String;

            loop {
                tokio::select! {
                    _ = &mut close_rx => {
                        let _ = writer.shutdown().await;
                        reason = "Closed by client".to_string();
                        break;
                    }
                    maybe_in = input_rx.recv() => {
                        match maybe_in {
                            Some(bytes) => {
                                let escaped = escape_iac(&bytes);
                                if let Err(e) = writer.write_all(&escaped).await {
                                    reason = format!("Telnet write error: {}", e);
                                    break;
                                }
                                let _ = writer.flush().await;
                            }
                            None => {
                                reason = "Input channel closed".to_string();
                                break;
                            }
                        }
                    }
                    res = reader.read(&mut read_buf) => {
                        match res {
                            Ok(0) => {
                                reason = "Remote Telnet peer closed connection".to_string();
                                break;
                            }
                            Ok(n) => {
                                let (clean, replies) = parser.feed(&read_buf[..n]);
                                if !replies.is_empty() {
                                    if let Err(e) = writer.write_all(&replies).await {
                                        reason = format!("Telnet IAC reply error: {}", e);
                                        break;
                                    }
                                }
                                let stripped = strip_ansi_bytes(&clean);
                                if !stripped.is_empty() {
                                    let mut st = shared_bg.lock().await;
                                    st.buf.extend(&stripped);
                                    if st.buf.len() > MAX_BUF {
                                        let excess = st.buf.len() - MAX_BUF;
                                        st.buf.drain(..excess);
                                    }
                                    st.last_write = Some(Instant::now());
                                    drop(st);
                                    notify_bg.notify_waiters();
                                }
                            }
                            Err(e) => {
                                reason = format!("Telnet read error: {}", e);
                                break;
                            }
                        }
                    }
                }
            }
            warn!(target = %target_bg, %reason, "Telnet session ended");
            shared_bg.lock().await.closed_reason = Some(reason);
            notify_bg.notify_waiters();
        });

        Ok(Self {
            target: addr,
            input_tx,
            shared,
            notify,
            close_tx: Some(close_tx),
        })
    }
}

#[async_trait]
impl ConsoleSession for TelnetSession {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(reason) = &self.shared.lock().await.closed_reason {
            return Err(format!("Telnet session '{}' closed: {}", self.target, reason));
        }
        self.input_tx
            .send(data.to_vec())
            .await
            .map_err(|_| format!("Telnet session '{}' input channel closed", self.target))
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
                return Err(format!("Telnet session '{}' closed: {}", self.target, reason));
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
            return Some("Telnet transport closed".to_string());
        }
        None
    }

    fn session_type(&self) -> &'static str {
        "telnet"
    }

    fn target(&self) -> &str {
        &self.target
    }
}
