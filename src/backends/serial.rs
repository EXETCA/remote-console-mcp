use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serialport::{DataBits, FlowControl, Parity, SerialPort, StopBits};
use tokio::sync::Notify;

use crate::session::ConsoleSession;

const SERIAL_RING_MAX_BYTES: usize = 2 * 1024 * 1024; // 2 MiB ring buffer

pub struct SerialSession {
    target: String,
    port: Option<Arc<StdMutex<Box<dyn SerialPort>>>>,
    rx_buf: Arc<StdMutex<VecDeque<u8>>>,
    rx_notify: Arc<Notify>,
    stop_flag: Arc<AtomicBool>,
}

impl SerialSession {
    pub fn connect(
        path: String,
        baud: u32,
        data_bits: u8,
        parity: &str,
        stop_bits: u8,
        flow_control: &str,
    ) -> Result<Self, String> {
        let db = match data_bits {
            5 => DataBits::Five,
            6 => DataBits::Six,
            7 => DataBits::Seven,
            8 => DataBits::Eight,
            other => return Err(format!("Unsupported data_bits: {}", other)),
        };

        let par = match parity.to_lowercase().as_str() {
            "none" | "n" => Parity::None,
            "odd" | "o" => Parity::Odd,
            "even" | "e" => Parity::Even,
            other => return Err(format!("Unsupported parity: {}", other)),
        };

        let sb = match stop_bits {
            1 => StopBits::One,
            2 => StopBits::Two,
            other => return Err(format!("Unsupported stop_bits: {}", other)),
        };

        let fc = match flow_control.to_lowercase().as_str() {
            "none" => FlowControl::None,
            "software" | "xonxoff" => FlowControl::Software,
            "hardware" | "rtscts" => FlowControl::Hardware,
            other => return Err(format!("Unsupported flow_control: {}", other)),
        };

        let target = format!("{}@{}", path, baud);
        let port = serialport::new(&path, baud)
            .data_bits(db)
            .parity(par)
            .stop_bits(sb)
            .flow_control(fc)
            .timeout(Duration::from_millis(50))
            .open()
            .map_err(|e| format!("Failed to open serial port '{}': {}", path, e))?;

        let mut reader_port = port
            .try_clone()
            .map_err(|e| format!("Failed to clone serial port for background reader: {}", e))?;
        let _ = reader_port.set_timeout(Duration::from_millis(40));

        let rx_buf = Arc::new(StdMutex::new(VecDeque::with_capacity(8192)));
        let rx_notify = Arc::new(Notify::new());
        let stop_flag = Arc::new(AtomicBool::new(false));

        let buf_clone = rx_buf.clone();
        let notify_clone = rx_notify.clone();
        let stop_clone = stop_flag.clone();

        // Dedicated background reader thread so bootlogs never overflow OS serial buffers
        std::thread::spawn(move || {
            let mut tmp = [0u8; 4096];
            while !stop_clone.load(Ordering::Relaxed) {
                match reader_port.read(&mut tmp) {
                    Ok(0) => continue,
                    Ok(n) => {
                        if let Ok(mut q) = buf_clone.lock() {
                            for &b in &tmp[..n] {
                                if q.len() >= SERIAL_RING_MAX_BYTES {
                                    q.pop_front();
                                }
                                q.push_back(b);
                            }
                        }
                        notify_clone.notify_waiters();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            target,
            port: Some(Arc::new(StdMutex::new(port))),
            rx_buf,
            rx_notify,
            stop_flag,
        })
    }
}

#[async_trait]
impl ConsoleSession for SerialSession {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        let port_arc = self
            .port
            .clone()
            .ok_or_else(|| format!("Serial session '{}' is closed", self.target))?;
        let payload = data.to_vec();

        tokio::task::spawn_blocking(move || {
            let mut guard = port_arc
                .lock()
                .map_err(|_| "Serial port mutex poisoned".to_string())?;
            guard
                .write_all(&payload)
                .map_err(|e| format!("Serial write error: {}", e))?;
            guard
                .flush()
                .map_err(|e| format!("Serial flush error: {}", e))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("Serial write task panicked: {}", e))?
    }

    async fn read(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String> {
        if self.port.is_none() {
            return Err(format!("Serial session '{}' is closed", self.target));
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        let mut out = Vec::new();

        loop {
            {
                let mut q = self
                    .rx_buf
                    .lock()
                    .map_err(|_| "Serial rx_buf mutex poisoned".to_string())?;
                if !q.is_empty() {
                    out.extend(q.drain(..));
                }
            }

            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if !out.is_empty() {
                // Brief settle window to coalesce burst bytes
                let settle = deadline.saturating_duration_since(now).min(Duration::from_millis(25));
                let _ = tokio::time::timeout(settle, self.rx_notify.notified()).await;
                let mut q = self
                    .rx_buf
                    .lock()
                    .map_err(|_| "Serial rx_buf mutex poisoned".to_string())?;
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
        self.stop_flag.store(true, Ordering::Relaxed);
        self.port.take();
        Ok(())
    }

    async fn disconnect_reason(&mut self) -> Option<String> {
        if self.port.is_none() {
            return Some(format!("Serial session '{}' closed", self.target));
        }
        None
    }

    fn session_type(&self) -> &'static str {
        "serial"
    }

    fn target(&self) -> &str {
        &self.target
    }

    async fn set_dtr_rts(&mut self, dtr: Option<bool>, rts: Option<bool>) -> Result<(), String> {
        let port_arc = self
            .port
            .clone()
            .ok_or_else(|| format!("Serial session '{}' is closed", self.target))?;
        tokio::task::spawn_blocking(move || {
            let mut guard = port_arc
                .lock()
                .map_err(|_| "Serial port mutex poisoned".to_string())?;
            if let Some(level) = dtr {
                guard
                    .write_data_terminal_ready(level)
                    .map_err(|e| format!("Failed to set DTR={}: {}", level, e))?;
            }
            if let Some(level) = rts {
                guard
                    .write_request_to_send(level)
                    .map_err(|e| format!("Failed to set RTS={}: {}", level, e))?;
            }
            Ok(())
        })
        .await
        .map_err(|e| format!("Serial DTR/RTS task panicked: {}", e))?
    }

    async fn send_break(&mut self, duration_ms: u64) -> Result<(), String> {
        let port_arc = self
            .port
            .clone()
            .ok_or_else(|| format!("Serial session '{}' is closed", self.target))?;
        let ms = duration_ms.clamp(10, 5000);
        tokio::task::spawn_blocking(move || {
            let guard = port_arc
                .lock()
                .map_err(|_| "Serial port mutex poisoned".to_string())?;
            guard
                .set_break()
                .map_err(|e| format!("Failed to assert BREAK: {}", e))?;
            std::thread::sleep(Duration::from_millis(ms));
            guard
                .clear_break()
                .map_err(|e| format!("Failed to clear BREAK: {}", e))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("Serial break task panicked: {}", e))?
    }

    async fn set_baud_rate(&mut self, baud: u32) -> Result<(), String> {
        let port_arc = self
            .port
            .clone()
            .ok_or_else(|| format!("Serial session '{}' is closed", self.target))?;
        let ok = tokio::task::spawn_blocking(move || {
            let mut guard = port_arc
                .lock()
                .map_err(|_| "Serial port mutex poisoned".to_string())?;
            guard
                .set_baud_rate(baud)
                .map_err(|e| format!("Failed to set baud rate {}: {}", baud, e))
        })
        .await
        .map_err(|e| format!("Serial baud task panicked: {}", e))?;
        ok?;
        if let Some((path, _)) = self.target.rsplit_once('@') {
            self.target = format!("{}@{}", path, baud);
        }
        Ok(())
    }
}

pub fn list_serial_ports() -> Vec<String> {
    let mut ports = Vec::new();
    if let Ok(available) = serialport::available_ports() {
        for p in available {
            ports.push(p.port_name);
        }
    }
    if ports.is_empty() {
        if let Ok(entries) = std::fs::read_dir("/dev") {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with("ttyUSB")
                        || name.starts_with("ttyACM")
                        || name.starts_with("ttyAMA")
                        || name.starts_with("ttyS")
                    {
                        ports.push(format!("/dev/{}", name));
                    }
                }
            }
        }
        ports.sort();
    }
    ports
}
