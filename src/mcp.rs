use std::sync::Arc;

use rmcp::{
    ErrorData, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    schemars::{self, JsonSchema},
    tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::json;

use crate::backends::serial::{SerialSession, list_serial_ports};
use crate::backends::ssh::{SshConnectParams, SshSession};
use crate::backends::telnet::TelnetSession;
use crate::session::{ConsoleSession, SessionManager};

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SshConnectArgs {
    #[schemars(description = "SSH hostname or IP address")]
    pub host: String,
    #[schemars(description = "SSH port (default: 22)")]
    pub port: Option<u16>,
    #[schemars(description = "SSH username")]
    pub user: String,
    #[schemars(description = "SSH password (optional if using private key)")]
    pub password: Option<String>,
    #[schemars(description = "Path to private key file on the MCP server host")]
    pub private_key_path: Option<String>,
    #[schemars(description = "Private key PEM content")]
    pub private_key_pem: Option<String>,
    #[schemars(description = "Passphrase for encrypted private key")]
    pub key_passphrase: Option<String>,
    #[schemars(description = "Initial wait time in ms to capture login banner/prompt (default: 600)")]
    pub initial_wait_ms: Option<u64>,
    #[schemars(description = "Optional custom session_id")]
    pub session_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TelnetConnectArgs {
    #[schemars(description = "Telnet hostname or IP address")]
    pub host: String,
    #[schemars(description = "Telnet port (default: 23)")]
    pub port: Option<u16>,
    #[schemars(description = "Initial wait time in ms to capture banner/prompt (default: 600)")]
    pub initial_wait_ms: Option<u64>,
    #[schemars(description = "Optional custom session_id")]
    pub session_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SerialConnectArgs {
    #[schemars(description = "Serial device path, e.g. /dev/ttyUSB0, /dev/ttyACM0, or COM3")]
    pub path: String,
    #[schemars(description = "Baud rate (default: 115200)")]
    pub baud: Option<u32>,
    #[schemars(description = "Data bits: 5, 6, 7, or 8 (default: 8)")]
    pub data_bits: Option<u8>,
    #[schemars(description = "Parity: none, odd, even (default: none)")]
    pub parity: Option<String>,
    #[schemars(description = "Stop bits: 1 or 2 (default: 1)")]
    pub stop_bits: Option<u8>,
    #[schemars(description = "Flow control: none, software, hardware (default: none)")]
    pub flow_control: Option<String>,
    #[schemars(description = "Optional custom session_id")]
    pub session_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionExecArgs {
    #[schemars(description = "Target session_id")]
    pub session_id: String,
    #[schemars(description = "Command text to execute")]
    pub command: String,
    #[schemars(description = "Milliseconds to wait for output (default: 2000)")]
    pub wait_ms: Option<u64>,
    #[schemars(description = "Newline style: lf (\\n), crlf (\\r\\n), or cr (\\r). Default: lf")]
    pub newline_style: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionSendArgs {
    #[schemars(description = "Target session_id")]
    pub session_id: String,
    #[schemars(description = "Raw text or hex bytes to send to stdin")]
    pub data: String,
    #[schemars(description = "Append newline after data (default: false for raw send; set true if sending a line)")]
    pub append_newline: Option<bool>,
    #[schemars(description = "Newline style: lf, crlf, or cr (default: lf)")]
    pub newline_style: Option<String>,
    #[schemars(description = "If true, interpret data as hex bytes (e.g. '03' for Ctrl+C)")]
    pub is_hex: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionReadArgs {
    #[schemars(description = "Target session_id")]
    pub session_id: String,
    #[schemars(description = "Timeout in milliseconds to wait for output (default: 500)")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionCloseArgs {
    #[schemars(description = "Target session_id to close")]
    pub session_id: String,
}

#[derive(Clone)]
pub struct ConsoleMcpServer {
    sessions: Arc<SessionManager>,
    tool_router: ToolRouter<Self>,
}

impl ConsoleMcpServer {
    pub fn new(sessions: Arc<SessionManager>) -> Self {
        Self {
            sessions,
            tool_router: Self::tool_router(),
        }
    }
}

fn ok_json(val: serde_json::Value) -> Result<CallToolResult, ErrorData> {
    let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn err_text(msg: impl Into<String>) -> Result<CallToolResult, ErrorData> {
    Ok(CallToolResult::error(vec![ContentBlock::text(msg.into())]))
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() % 2 != 0 {
        return Err("Hex string must have an even number of characters".to_string());
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let b = u8::from_str_radix(&cleaned[i..i + 2], 16)
            .map_err(|e| format!("Invalid hex at {}: {}", i, e))?;
        bytes.push(b);
    }
    Ok(bytes)
}

fn append_nl(buf: &mut Vec<u8>, style: Option<&str>) {
    match style.unwrap_or("lf") {
        "crlf" => buf.extend_from_slice(b"\r\n"),
        "cr" => buf.push(b'\r'),
        _ => buf.push(b'\n'),
    }
}

#[tool_router(router = tool_router)]
impl ConsoleMcpServer {
    #[tool(
        name = "ssh_connect",
        description = "Open a persistent interactive SSH PTY shell session. Returns session_id and initial banner/prompt output."
    )]
    pub async fn ssh_connect(
        &self,
        Parameters(args): Parameters<SshConnectArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session_id = match self.sessions.allocate_id(args.session_name).await {
            Ok(id) => id,
            Err(e) => return err_text(e),
        };
        let port = args.port.unwrap_or(22);
        let initial_wait_ms = args.initial_wait_ms.unwrap_or(600);

        let mut sess = match SshSession::connect(SshConnectParams {
            host: args.host,
            port,
            user: args.user,
            password: args.password,
            private_key_path: args.private_key_path,
            private_key_pem: args.private_key_pem,
            key_passphrase: args.key_passphrase,
        })
        .await
        {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let initial_bytes = sess.read(initial_wait_ms).await.unwrap_or_default();
        let initial_output = String::from_utf8_lossy(&initial_bytes).into_owned();
        let target = sess.target().to_string();

        self.sessions
            .insert(session_id.clone(), Box::new(sess))
            .await;

        ok_json(json!({
            "session_id": session_id,
            "session_type": "ssh",
            "target": target,
            "initial_output": initial_output
        }))
    }

    #[tool(
        name = "telnet_connect",
        description = "Open a persistent interactive Telnet TCP session with IAC negotiation and ANSI stripping. Returns session_id."
    )]
    pub async fn telnet_connect(
        &self,
        Parameters(args): Parameters<TelnetConnectArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session_id = match self.sessions.allocate_id(args.session_name).await {
            Ok(id) => id,
            Err(e) => return err_text(e),
        };
        let port = args.port.unwrap_or(23);
        let initial_wait_ms = args.initial_wait_ms.unwrap_or(600);

        let mut sess = match TelnetSession::connect(args.host, port).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let initial_bytes = sess.read(initial_wait_ms).await.unwrap_or_default();
        let initial_output = String::from_utf8_lossy(&initial_bytes).into_owned();
        let target = sess.target().to_string();

        self.sessions
            .insert(session_id.clone(), Box::new(sess))
            .await;

        ok_json(json!({
            "session_id": session_id,
            "session_type": "telnet",
            "target": target,
            "initial_output": initial_output
        }))
    }

    #[tool(
        name = "serial_connect",
        description = "Open a persistent Serial/UART Console session. Returns session_id."
    )]
    pub async fn serial_connect(
        &self,
        Parameters(args): Parameters<SerialConnectArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session_id = match self.sessions.allocate_id(args.session_name).await {
            Ok(id) => id,
            Err(e) => return err_text(e),
        };
        let baud = args.baud.unwrap_or(115200);
        let data_bits = args.data_bits.unwrap_or(8);
        let parity = args.parity.unwrap_or_else(|| "none".to_string());
        let stop_bits = args.stop_bits.unwrap_or(1);
        let flow_control = args.flow_control.unwrap_or_else(|| "none".to_string());

        let sess = match SerialSession::connect(
            args.path,
            baud,
            data_bits,
            &parity,
            stop_bits,
            &flow_control,
        ) {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let target = sess.target().to_string();
        self.sessions
            .insert(session_id.clone(), Box::new(sess))
            .await;

        ok_json(json!({
            "session_id": session_id,
            "session_type": "serial",
            "target": target
        }))
    }

    #[tool(
        name = "session_exec",
        description = "Send a command to a persistent session and wait wait_ms for output, returning stdout."
    )]
    pub async fn session_exec(
        &self,
        Parameters(args): Parameters<SessionExecArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let mut payload = args.command.into_bytes();
        append_nl(&mut payload, args.newline_style.as_deref());
        let wait_ms = args.wait_ms.unwrap_or(2000);

        let mut guard = sess_arc.lock().await;
        if let Err(e) = guard.send(&payload).await {
            return err_text(e);
        }
        match guard.read(wait_ms).await {
            Ok(bytes) => {
                let output = String::from_utf8_lossy(&bytes).into_owned();
                ok_json(json!({
                    "session_id": args.session_id,
                    "output": output
                }))
            }
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "session_send",
        description = "Send raw data or hex control bytes (e.g. '03' for Ctrl+C) to a session's stdin without waiting for output."
    )]
    pub async fn session_send(
        &self,
        Parameters(args): Parameters<SessionSendArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let bytes = if args.is_hex.unwrap_or(false) {
            match decode_hex(&args.data) {
                Ok(b) => b,
                Err(e) => return err_text(e),
            }
        } else {
            let mut b = args.data.into_bytes();
            if args.append_newline.unwrap_or(false) {
                append_nl(&mut b, args.newline_style.as_deref());
            }
            b
        };

        let len = bytes.len();
        let mut guard = sess_arc.lock().await;
        match guard.send(&bytes).await {
            Ok(()) => ok_json(json!({
                "session_id": args.session_id,
                "bytes_sent": len,
                "status": "ok"
            })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "session_read",
        description = "Read buffered output from a session's stdout up to timeout_ms."
    )]
    pub async fn session_read(
        &self,
        Parameters(args): Parameters<SessionReadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let timeout_ms = args.timeout_ms.unwrap_or(500);
        let mut guard = sess_arc.lock().await;
        match guard.read(timeout_ms).await {
            Ok(bytes) => {
                let output = String::from_utf8_lossy(&bytes).into_owned();
                ok_json(json!({
                    "session_id": args.session_id,
                    "output": output
                }))
            }
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "session_close",
        description = "Close a persistent session and release its underlying SSH/Telnet/Serial connection."
    )]
    pub async fn session_close(
        &self,
        Parameters(args): Parameters<SessionCloseArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        match self.sessions.remove_and_close(&args.session_id).await {
            Ok(()) => ok_json(json!({
                "session_id": args.session_id,
                "status": "closed"
            })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "list_sessions",
        description = "List all active SSH, Telnet, and Serial sessions."
    )]
    pub async fn list_sessions(&self) -> Result<CallToolResult, ErrorData> {
        let sessions = self.sessions.list().await;
        ok_json(json!({ "sessions": sessions }))
    }

    #[tool(
        name = "list_serial_ports",
        description = "List available serial console ports on the host."
    )]
    pub async fn list_serial_ports(&self) -> Result<CallToolResult, ErrorData> {
        let ports = list_serial_ports();
        ok_json(json!({ "ports": ports }))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for ConsoleMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Persistent Streamable HTTP MCP server for SSH, Telnet, and Serial Console sessions. \
             Use ssh_connect / telnet_connect / serial_connect once, then session_exec (or session_send + session_read) \
             to interact with the persistent session, and session_close when finished.",
        )
    }
}
