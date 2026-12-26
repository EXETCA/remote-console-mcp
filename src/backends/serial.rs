use std::io::{Read, Write};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serialport::{DataBits, FlowControl, Parity, SerialPort, StopBits};

use crate::session::ConsoleSession;

pub struct SerialSession {
    target: String,
    port: Option<Arc<StdMutex<Box<dyn SerialPort>>>>,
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
            .timeout(Duration::from_millis(100))
            .open()
            .map_err(|e| format!("Failed to open serial port '{}': {}", path, e))?;

        Ok(Self {
            target,
            port: Some(Arc::new(StdMutex::new(port))),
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
        let port_arc = self
            .port
            .clone()
            .ok_or_else(|| format!("Serial session '{}' is closed", self.target))?;

        tokio::task::spawn_blocking(move || {
            let mut guard = port_arc
                .lock()
                .map_err(|_| "Serial port mutex poisoned".to_string())?;

            let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];

            loop {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let rem = deadline.saturating_duration_since(now);
                let slice_timeout = if out.is_empty() {
                    rem.min(Duration::from_millis(100))
                } else {
                    rem.min(Duration::from_millis(50))
                };
                guard
                    .set_timeout(slice_timeout)
                    .map_err(|e| format!("Serial set_timeout error: {}", e))?;

                match guard.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        if !out.is_empty() {
                            break;
                        }
                    }
                    Err(e) => return Err(format!("Serial read error: {}", e)),
                }
            }

            Ok(out)
        })
        .await
        .map_err(|e| format!("Serial read task panicked: {}", e))?
    }

    async fn close(&mut self) -> Result<(), String> {
        self.port.take();
        Ok(())
    }

    fn session_type(&self) -> &'static str {
        "serial"
    }

    fn target(&self) -> &str {
        &self.target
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
