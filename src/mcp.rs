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

use crate::backends::process::ProcessSession;
use crate::backends::serial::{SerialSession, list_serial_ports};
use crate::backends::ssh::{SshConnectParams, SshSession};
use crate::backends::tcp::RawTcpSession;
use crate::backends::telnet::TelnetSession;
use crate::backends::xmodem::{SerialTransferProtocol, send_file_serial};
use crate::profiles::{DeviceProfile, ProfileStore};
use crate::session::{
    ConsoleSession, ReconnectSpec, SessionManager, format_for_ai, strip_echoed_command,
};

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
    #[schemars(description = "Optional agent identifier for multi-agent tracking")]
    pub agent_id: Option<String>,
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
    #[schemars(description = "Optional agent identifier for multi-agent tracking")]
    pub agent_id: Option<String>,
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
    #[schemars(description = "Optional agent identifier for multi-agent tracking")]
    pub agent_id: Option<String>,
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
    #[schemars(description = "Optional agent identifier for multi-agent lock & progress tracking")]
    pub agent_id: Option<String>,
    #[schemars(description = "Optional regex pattern to return early once output matches (e.g. '[$#>] $') instead of waiting full wait_ms")]
    pub wait_for_regex: Option<String>,
    #[schemars(description = "Maximum characters to return to AI using head+tail truncation (default: 16000)")]
    pub max_chars: Option<usize>,
    #[schemars(description = "If true, return output formatted as hex bytes (e.g. '01 03 00 02') for binary/Modbus/CAN protocols")]
    pub read_as_hex: Option<bool>,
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
    #[schemars(description = "Optional agent identifier for multi-agent lock & progress tracking")]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionReadArgs {
    #[schemars(description = "Target session_id")]
    pub session_id: String,
    #[schemars(description = "Timeout in milliseconds to wait for output (default: 500)")]
    pub timeout_ms: Option<u64>,
    #[schemars(description = "Optional agent identifier for multi-agent lock & progress tracking")]
    pub agent_id: Option<String>,
    #[schemars(description = "Maximum characters to return to AI (default: 16000)")]
    pub max_chars: Option<usize>,
    #[schemars(description = "If true, return output formatted as hex bytes (e.g. '01 03 00 02') for binary protocols")]
    pub read_as_hex: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionWaitArgs {
    #[schemars(description = "Target session_id")]
    pub session_id: String,
    #[schemars(description = "Literal keywords to wait for (any match triggers). Example: [\"all succeeded\", \"ERROR:\", \"Summary:\"]")]
    pub keywords: Option<Vec<String>>,
    #[schemars(description = "Regex pattern to wait for (alternative or addition to keywords)")]
    pub regex: Option<String>,
    #[schemars(description = "Case-sensitive matching (default: false)")]
    pub case_sensitive: Option<bool>,
    #[schemars(description = "Built-in keyword preset: bitbake, shell_prompt, u_boot, reboot, login, linux_boot, build_fail_fast, idle_quiet")]
    pub preset: Option<String>,
    #[schemars(description = "Quiescence trigger: return once new output stops for this many milliseconds")]
    pub quiet_ms: Option<u64>,
    #[schemars(description = "Maximum milliseconds to block in this call (default: 30000, server max: MCP_WAIT_MAX_MS=120000)")]
    pub timeout_ms: Option<u64>,
    #[schemars(description = "Event ID cursor to resume from; defaults to current latest event ID")]
    pub since_event_id: Option<u64>,
    #[schemars(description = "Number of trailing context events to include (default: 4)")]
    pub context_after: Option<usize>,
    #[schemars(description = "Maximum characters to return (default: 16000)")]
    pub max_chars: Option<usize>,
    #[schemars(description = "If true, format non-UTF-8 output as hex")]
    pub read_as_hex: Option<bool>,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionCloseArgs {
    #[schemars(description = "Target session_id to close")]
    pub session_id: String,
    #[schemars(description = "Optional list of specific tmux session names to kill before closing (selective cleanup)")]
    pub kill_tmux_sessions: Option<Vec<String>>,
    #[schemars(description = "If true, also kill tmux sessions created by this session via tmux_new_pane (default: false)")]
    pub cleanup_owned_tmux: Option<bool>,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionAcquireArgs {
    #[schemars(description = "Target session_id to lock")]
    pub session_id: String,
    #[schemars(description = "Unique agent identifier acquiring the lock")]
    pub agent_id: String,
    #[schemars(description = "Lock TTL in milliseconds (default: 30000, max: 600000)")]
    pub ttl_ms: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionReleaseArgs {
    #[schemars(description = "Target session_id to unlock")]
    pub session_id: String,
    #[schemars(description = "Agent identifier releasing the lock")]
    pub agent_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionHistoryArgs {
    #[schemars(description = "Target session_id (active or recently closed)")]
    pub session_id: String,
    #[schemars(description = "Maximum number of recent events to return (default: 50)")]
    pub limit: Option<usize>,
    #[schemars(description = "Optional actor filter: ai, human, or system")]
    pub actor_filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TmuxAttachArgs {
    #[schemars(description = "Parent persistent session_id (SSH/Telnet/Serial)")]
    pub session_id: String,
    #[schemars(description = "tmux target to attach as an independent session (e.g. yocto-build:0.0 or mcp:build)")]
    pub target: String,
    #[schemars(description = "Optional custom session_id for the promoted TMUX session")]
    pub custom_session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TmuxListSessionsArgs {
    #[schemars(description = "Target persistent session_id")]
    pub session_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TmuxNewPaneArgs {
    #[schemars(description = "Target persistent session_id (SSH/Telnet/Serial)")]
    pub session_id: String,
    #[schemars(description = "tmux session name (default: mcp)")]
    pub tmux_session: Option<String>,
    #[schemars(description = "Window/pane name for this agent (e.g. agent1)")]
    pub pane_name: String,
    #[schemars(description = "Optional initial command to run in the new pane")]
    pub command: Option<String>,
    #[schemars(description = "Automatically attach the new tmux window as an independent active session with OutputPump (default: true)")]
    pub attach: Option<bool>,
    #[schemars(description = "Optional custom session_id when attach=true")]
    pub custom_session_id: Option<String>,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TmuxListPanesArgs {
    #[schemars(description = "Target persistent session_id")]
    pub session_id: String,
    #[schemars(description = "Optional tmux session name filter")]
    pub tmux_session: Option<String>,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TmuxSendArgs {
    #[schemars(description = "Target persistent session_id")]
    pub session_id: String,
    #[schemars(description = "tmux target (e.g. mcp:agent1 or %1)")]
    pub target: String,
    #[schemars(description = "Command to send to the isolated tmux pane")]
    pub command: String,
    #[schemars(description = "Milliseconds to wait before capturing pane output (default: 600)")]
    pub wait_ms: Option<u64>,
    #[schemars(description = "Number of scrollback lines to capture (default: 80)")]
    pub capture_lines: Option<u32>,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
    #[schemars(description = "Maximum characters to return to AI (default: 16000)")]
    pub max_chars: Option<usize>,
    #[schemars(description = "If true, return output formatted as hex bytes (e.g. '01 03 00 02') for binary protocols")]
    pub read_as_hex: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TmuxCaptureArgs {
    #[schemars(description = "Target persistent session_id")]
    pub session_id: String,
    #[schemars(description = "tmux target (e.g. mcp:agent1 or %1)")]
    pub target: String,
    #[schemars(description = "Number of scrollback lines to capture (default: 100)")]
    pub lines: Option<u32>,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
    #[schemars(description = "Maximum characters to return to AI (default: 16000)")]
    pub max_chars: Option<usize>,
    #[schemars(description = "If true, return output formatted as hex bytes (e.g. '01 03 00 02') for binary protocols")]
    pub read_as_hex: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TmuxKillPaneArgs {
    #[schemars(description = "Target persistent session_id")]
    pub session_id: String,
    #[schemars(description = "tmux target to kill (e.g. mcp:agent1 or %1)")]
    pub target: String,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ArchiveListArgs {
    #[schemars(description = "Optional session_id filter")]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ArchiveReadArgs {
    #[schemars(description = "Archive ID returned by archive_list")]
    pub archive_id: String,
    #[schemars(description = "Zero-based event offset for pagination (default: 0)")]
    pub offset: Option<usize>,
    #[schemars(description = "Maximum number of events to return (default: 100, max: 500)")]
    pub limit: Option<usize>,
    #[schemars(description = "Optional actor filter: ai, human, or system")]
    pub actor_filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ArchiveFlushArgs {
    #[schemars(description = "Active session_id whose in-memory history should be compressed to disk and cleared")]
    pub session_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ArchiveSearchArgs {
    #[schemars(description = "Keyword or regex pattern to search inside compressed archives")]
    pub query: String,
    #[schemars(description = "Optional specific archive_id to search")]
    pub archive_id: Option<String>,
    #[schemars(description = "Optional session_id to filter which archives are searched")]
    pub session_id: Option<String>,
    #[schemars(description = "Number of context events before/after each match (default: 2, max: 10)")]
    pub context_events: Option<usize>,
    #[schemars(description = "Maximum matched hits to return (default: 20, max: 100)")]
    pub max_hits: Option<usize>,
    #[schemars(description = "Treat query as regex instead of case-insensitive substring (default: false)")]
    pub use_regex: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TcpConnectArgs {
    #[schemars(description = "TCP hostname or IP (e.g. 127.0.0.1 for J-Link RTT, OpenOCD, QEMU, or ser2net)")]
    pub host: String,
    #[schemars(description = "TCP port (e.g. 19021 for J-Link RTT, 4444 for OpenOCD)")]
    pub port: u16,
    #[schemars(description = "Initial wait time in ms to capture greeting/logs (default: 300)")]
    pub initial_wait_ms: Option<u64>,
    #[schemars(description = "Optional custom session_id")]
    pub session_name: Option<String>,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProcessConnectArgs {
    #[schemars(description = "Executable or command name (e.g. adb, openocd, probe-rs, gdb, powershell)")]
    pub command: String,
    #[schemars(description = "Command arguments (e.g. [\"shell\"] for adb shell)")]
    pub args: Option<Vec<String>>,
    #[schemars(description = "Optional working directory")]
    pub cwd: Option<String>,
    #[schemars(description = "Initial wait time in ms to capture startup output (default: 400)")]
    pub initial_wait_ms: Option<u64>,
    #[schemars(description = "Optional custom session_id")]
    pub session_name: Option<String>,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SerialControlArgs {
    #[schemars(description = "Target serial session_id")]
    pub session_id: String,
    #[schemars(description = "Set DTR line level (true/false)")]
    pub dtr: Option<bool>,
    #[schemars(description = "Set RTS line level (true/false)")]
    pub rts: Option<bool>,
    #[schemars(description = "Send BREAK signal for duration_ms (e.g. 200)")]
    pub break_ms: Option<u64>,
    #[schemars(description = "Change baud rate at runtime without closing the port (e.g. 921600)")]
    pub baud_rate: Option<u32>,
    #[schemars(description = "Optional preset hardware sequence: 'reset' (pulse RTS/DTR) or 'esp32_bootloader'")]
    pub sequence: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SerialAutobootInterruptArgs {
    #[schemars(description = "Target serial/console session_id")]
    pub session_id: String,
    #[schemars(description = "Key text to spam (default: ' ' space). Ignored if is_hex=true")]
    pub key: Option<String>,
    #[schemars(description = "If true, interpret key as hex bytes (e.g. '03' for Ctrl+C)")]
    pub is_hex: Option<bool>,
    #[schemars(description = "Send interval in milliseconds (default: 25, min: 10)")]
    pub interval_ms: Option<u64>,
    #[schemars(description = "Total timeout in milliseconds (default: 8000, max: 30000)")]
    pub timeout_ms: Option<u64>,
    #[schemars(description = "Regex that stops spamming once matched (default: '(?i)(=>|u-boot>|autoboot stopped|bootrom|rom>)')")]
    pub stop_regex: Option<String>,
    #[schemars(description = "Optional agent identifier")]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IngestCreateArgs {
    #[schemars(description = "Optional custom session_id for the read-only ingest/bridge channel")]
    pub session_name: Option<String>,
    #[schemars(description = "Human-readable source label (e.g. 'J-Link RTT', 'COM5-Bridge')")]
    pub source_label: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProfileSaveArgs {
    #[schemars(description = "Unique profile name (e.g. 'taishanpi-uart', 'tftp-host')")]
    pub name: String,
    #[schemars(description = "Session type: ssh, telnet, serial, tcp, process, or ingest")]
    pub session_type: String,
    #[schemars(description = "Optional description")]
    pub description: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub private_key_path: Option<String>,
    pub path: Option<String>,
    pub baud: Option<u32>,
    pub data_bits: Option<u8>,
    pub parity: Option<String>,
    pub stop_bits: Option<u8>,
    pub flow_control: Option<String>,
    pub command: Option<String>,
    pub args: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub source_label: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProfileNameArgs {
    #[schemars(description = "Profile name")]
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ConnectProfileArgs {
    #[schemars(description = "Saved profile name to connect")]
    pub name: String,
    #[schemars(description = "Optional custom session_id")]
    pub session_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SerialSendFileArgs {
    #[schemars(description = "Target serial session_id (e.g. after running 'loady' or 'loadx' in U-Boot)")]
    pub session_id: String,
    #[schemars(description = "Local file path on the MCP server host to transmit")]
    pub local_path: String,
    #[schemars(description = "Transfer protocol: 'ymodem' (default), 'xmodem', or 'xmodem-1k'")]
    pub protocol: Option<String>,
    #[schemars(description = "Handshake timeout in ms waiting for receiver 'C' (default: 15000)")]
    pub handshake_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SshUploadArgs {
    #[schemars(description = "Target SSH session_id")]
    pub session_id: String,
    #[schemars(description = "Local file path on the MCP server host")]
    pub local_path: String,
    #[schemars(description = "Destination file path on the remote SSH host")]
    pub remote_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SshDownloadArgs {
    #[schemars(description = "Target SSH session_id")]
    pub session_id: String,
    #[schemars(description = "Source file path on the remote SSH host")]
    pub remote_path: String,
    #[schemars(description = "Destination local file path on the MCP server host")]
    pub local_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WatcherAddArgs {
    #[schemars(description = "Keyword or regex pattern to watch for in terminal output (e.g. 'Kernel panic|Oops')")]
    pub pattern: String,
    #[schemars(description = "Treat pattern as regex (default: false)")]
    pub is_regex: Option<bool>,
    #[schemars(description = "Automatically flush & archive session history when matched (default: false)")]
    pub auto_flush: Option<bool>,
    #[schemars(description = "Optional session_id filter (omit to watch all sessions)")]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WatcherRemoveArgs {
    #[schemars(description = "Watcher rule ID to remove")]
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WatcherAlertsArgs {
    #[schemars(description = "Maximum recent alerts to return (default: 50)")]
    pub limit: Option<usize>,
}

#[derive(Clone)]
pub struct ConsoleMcpServer {
    sessions: Arc<SessionManager>,
    profiles: Arc<ProfileStore>,
    tool_router: ToolRouter<Self>,
}

impl ConsoleMcpServer {
    pub fn new(sessions: Arc<SessionManager>, profiles: Arc<ProfileStore>) -> Self {
        Self {
            sessions,
            profiles,
            tool_router: Self::tool_router(),
        }
    }
}

pub(crate) async fn connect_from_profile(
    sessions: &Arc<SessionManager>,
    profile: &DeviceProfile,
    session_name: Option<String>,
) -> Result<serde_json::Value, String> {
    let session_id = sessions.allocate_id(session_name).await?;
    let stype = profile.session_type.to_lowercase();
    let (sess, initial_bytes, reconnect_spec): (Box<dyn ConsoleSession>, Vec<u8>, ReconnectSpec) =
        match stype.as_str() {
            "ssh" => {
                let host = profile
                    .host
                    .clone()
                    .ok_or_else(|| "Profile missing 'host' for ssh".to_string())?;
                let user = profile
                    .user
                    .clone()
                    .ok_or_else(|| "Profile missing 'user' for ssh".to_string())?;
                let port = profile.port.unwrap_or(22);
                let spec = ReconnectSpec::Ssh {
                    host: host.clone(),
                    port,
                    user: user.clone(),
                    password: profile.password.clone(),
                    private_key_path: profile.private_key_path.clone(),
                    private_key_pem: None,
                    key_passphrase: None,
                };
                let mut s = SshSession::connect(SshConnectParams {
                    host,
                    port,
                    user,
                    password: profile.password.clone(),
                    private_key_path: profile.private_key_path.clone(),
                    private_key_pem: None,
                    key_passphrase: None,
                })
                .await?;
                let init = s.read(600).await.unwrap_or_default();
                (Box::new(s), init, spec)
            }
            "telnet" => {
                let host = profile
                    .host
                    .clone()
                    .ok_or_else(|| "Profile missing 'host' for telnet".to_string())?;
                let port = profile.port.unwrap_or(23);
                let spec = ReconnectSpec::Telnet {
                    host: host.clone(),
                    port,
                };
                let mut s = TelnetSession::connect(host, port).await?;
                let init = s.read(600).await.unwrap_or_default();
                (Box::new(s), init, spec)
            }
            "tcp" => {
                let host = profile
                    .host
                    .clone()
                    .ok_or_else(|| "Profile missing 'host' for tcp".to_string())?;
                let port = profile
                    .port
                    .ok_or_else(|| "Profile missing 'port' for tcp".to_string())?;
                let spec = ReconnectSpec::Tcp {
                    host: host.clone(),
                    port,
                };
                let mut s = RawTcpSession::connect(host, port).await?;
                let init = s.read(300).await.unwrap_or_default();
                (Box::new(s), init, spec)
            }
            "serial" => {
                let path = profile
                    .path
                    .clone()
                    .ok_or_else(|| "Profile missing 'path' for serial".to_string())?;
                let baud = profile.baud.unwrap_or(115200);
                let data_bits = profile.data_bits.unwrap_or(8);
                let parity = profile.parity.as_deref().unwrap_or("none").to_string();
                let stop_bits = profile.stop_bits.unwrap_or(1);
                let flow_control = profile.flow_control.as_deref().unwrap_or("none").to_string();
                let spec = ReconnectSpec::Serial {
                    path: path.clone(),
                    baud,
                    data_bits,
                    parity: parity.clone(),
                    stop_bits,
                    flow_control: flow_control.clone(),
                };
                let s = SerialSession::connect(
                    path,
                    baud,
                    data_bits,
                    &parity,
                    stop_bits,
                    &flow_control,
                )?;
                (Box::new(s), Vec::new(), spec)
            }
            "process" => {
                let cmd = profile
                    .command
                    .clone()
                    .ok_or_else(|| "Profile missing 'command' for process".to_string())?;
                let args = profile.args.clone().unwrap_or_default();
                let cwd = profile.cwd.clone();
                let spec = ReconnectSpec::Process {
                    command: cmd.clone(),
                    args: args.clone(),
                    cwd: cwd.clone(),
                };
                let mut s = ProcessSession::connect(cmd, args, cwd)?;
                let init = s.read(400).await.unwrap_or_default();
                (Box::new(s), init, spec)
            }
            "ingest" => {
                let label = profile
                    .source_label
                    .clone()
                    .unwrap_or_else(|| profile.name.clone());
                sessions
                    .create_ingest_session(session_id.clone(), label.clone())
                    .await;
                return Ok(json!({
                    "session_id": session_id,
                    "session_type": "ingest",
                    "target": label,
                    "profile": profile.name
                }));
            }
            other => return Err(format!("Unsupported profile session_type: '{}'", other)),
        };

    let target = sess.target().to_string();
    let s_type = sess.session_type();
    sessions.insert(session_id.clone(), sess).await;
    sessions.set_reconnect_spec(&session_id, reconnect_spec).await;
    sessions
        .record_event(
            &session_id,
            "system",
            "info",
            "connect",
            format!("Connected via profile '{}' ({})", profile.name, target),
            0,
        )
        .await;
    let initial_raw = String::from_utf8_lossy(&initial_bytes).into_owned();
    if !initial_raw.is_empty() {
        sessions
            .record_event_raw(
                &session_id,
                "system",
                "out",
                "connect",
                initial_raw.clone(),
                initial_bytes.len(),
                Some(&initial_bytes),
            )
            .await;
    }

    Ok(json!({
        "session_id": session_id,
        "session_type": s_type,
        "target": target,
        "profile": profile.name,
        "initial_output": format_for_ai(&initial_raw, None)
    }))
}

fn ok_json(val: serde_json::Value) -> Result<CallToolResult, ErrorData> {
    let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn err_text(msg: impl Into<String>) -> Result<CallToolResult, ErrorData> {
    Ok(CallToolResult::error(vec![ContentBlock::text(msg.into())]))
}

/// Marker appended to polled output when the peer has disconnected.
const DISCONNECT_MARKER: &str = "[DISCONNECTED]";

fn append_disconnect_marker(output: &str, reason: &str) -> String {
    let mut s = output.to_string();
    if !s.is_empty() {
        if !s.ends_with('\n') {
            s.push('\n');
        }
    }
    s.push_str(DISCONNECT_MARKER);
    s.push(' ');
    s.push_str(reason);
    s.push('\n');
    s
}

fn disconnected_json(session_id: &str, reason: &str, output: &str) -> serde_json::Value {
    let marker = append_disconnect_marker(output, reason);
    json!({
        "session_id": session_id,
        "status": "disconnected",
        "disconnected": true,
        "reason": reason,
        "output": marker,
        "message": format!("Session already disconnected: {}", reason)
    })
}

async fn collect_pump_output_for_exec(
    sessions: &Arc<SessionManager>,
    session_id: &str,
    after_id: u64,
    wait_ms: u64,
    wait_re: Option<&regex::Regex>,
    read_as_hex: bool,
) -> (String, Option<String>) {
    let mut rx = match sessions.subscribe(session_id).await {
        Ok(rx) => rx,
        Err(e) => return (String::new(), Some(e)),
    };

    let mut acc = String::new();
    let mut last_id = after_id;
    let mut disc_reason: Option<String> = None;

    if let Ok((initial, max_id, disc)) = sessions.collect_out_events_since(session_id, after_id).await
    {
        if max_id > last_id {
            last_id = max_id;
        }
        for ev in initial {
            if read_as_hex {
                if let Some(ref hx) = ev.raw_hex {
                    acc.push_str(hx);
                    acc.push('\n');
                    continue;
                }
            }
            acc.push_str(&ev.content);
        }
        disc_reason = disc;
    }

    let already_matched = wait_re.is_some_and(|re| re.is_match(&acc));
    if !already_matched && disc_reason.is_none() && wait_ms > 0 {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            tokio::select! {
                recv_res = rx.recv() => {
                    match recv_res {
                        Ok(ev) => {
                            if ev.id <= last_id {
                                continue;
                            }
                            last_id = ev.id;
                            if ev.direction == "out" {
                                if read_as_hex {
                                    if let Some(ref hx) = ev.raw_hex {
                                        acc.push_str(hx);
                                        acc.push('\n');
                                    } else {
                                        acc.push_str(&ev.content);
                                    }
                                } else {
                                    acc.push_str(&ev.content);
                                }
                                if wait_re.is_some_and(|re| re.is_match(&acc)) {
                                    break;
                                }
                            } else if ev.kind == "disconnect" || ev.kind == "close" {
                                disc_reason = Some(ev.content);
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if let Ok((missed, max_id, disc)) = sessions.collect_out_events_since(session_id, last_id).await {
                                if max_id > last_id {
                                    last_id = max_id;
                                }
                                for ev in missed {
                                    if read_as_hex {
                                        if let Some(ref hx) = ev.raw_hex {
                                            acc.push_str(hx);
                                            acc.push('\n');
                                            continue;
                                        }
                                    }
                                    acc.push_str(&ev.content);
                                }
                                if disc.is_some() {
                                    disc_reason = disc;
                                    break;
                                }
                                if wait_re.is_some_and(|re| re.is_match(&acc)) {
                                    break;
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            disc_reason = Some("Session closed".to_string());
                            break;
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
    }

    sessions.advance_read_cursor(session_id, last_id).await;
    (acc, disc_reason)
}

pub(crate) fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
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

pub(crate) fn append_nl(buf: &mut Vec<u8>, style: Option<&str>) {
    match style.unwrap_or("lf") {
        "crlf" => buf.extend_from_slice(b"\r\n"),
        "cr" => buf.push(b'\r'),
        _ => buf.push(b'\n'),
    }
}

fn format_hex_dump(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn kind_with_agent(base: &str, agent_id: Option<&str>) -> String {
    match agent_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(a) => format!("{}@{}", base, a),
        None => base.to_string(),
    }
}

fn validate_tmux_ident(s: &str, field: &str) -> Result<String, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(format!("{} cannot be empty", field));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '%'))
    {
        return Err(format!(
            "Invalid {} '{}': only ASCII alphanumeric and _-.:% allowed",
            field, trimmed
        ));
    }
    Ok(trimmed.to_string())
}

fn shell_single_quote(s: &str) -> String {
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

        let reconnect_spec = ReconnectSpec::Ssh {
            host: args.host.clone(),
            port,
            user: args.user.clone(),
            password: args.password.clone(),
            private_key_path: args.private_key_path.clone(),
            private_key_pem: args.private_key_pem.clone(),
            key_passphrase: args.key_passphrase.clone(),
        };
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
        let initial_raw = String::from_utf8_lossy(&initial_bytes).into_owned();
        let initial_output = format_for_ai(&initial_raw, None);
        let target = sess.target().to_string();

        self.sessions
            .insert(session_id.clone(), Box::new(sess))
            .await;
        self.sessions
            .set_reconnect_spec(&session_id, reconnect_spec)
            .await;
        self.sessions
            .record_event(
                &session_id,
                "ai",
                "info",
                "connect",
                format!("Connected SSH to {}", target),
                0,
            )
            .await;
        if !initial_output.is_empty() {
            self.sessions
                .record_event_raw(
                    &session_id,
                    "ai",
                    "out",
                    "connect",
                    initial_output.clone(),
                    initial_bytes.len(),
                    Some(&initial_bytes),
                )
                .await;
        }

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

        let reconnect_spec = ReconnectSpec::Telnet {
            host: args.host.clone(),
            port,
        };
        let mut sess = match TelnetSession::connect(args.host, port).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let initial_bytes = sess.read(initial_wait_ms).await.unwrap_or_default();
        let initial_raw = String::from_utf8_lossy(&initial_bytes).into_owned();
        let initial_output = format_for_ai(&initial_raw, None);
        let target = sess.target().to_string();

        self.sessions
            .insert(session_id.clone(), Box::new(sess))
            .await;
        self.sessions
            .set_reconnect_spec(&session_id, reconnect_spec)
            .await;
        self.sessions
            .record_event(
                &session_id,
                "ai",
                "info",
                "connect",
                format!("Connected Telnet to {}", target),
                0,
            )
            .await;
        if !initial_output.is_empty() {
            self.sessions
                .record_event_raw(
                    &session_id,
                    "ai",
                    "out",
                    "connect",
                    initial_output.clone(),
                    initial_bytes.len(),
                    Some(&initial_bytes),
                )
                .await;
        }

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

        let reconnect_spec = ReconnectSpec::Serial {
            path: args.path.clone(),
            baud,
            data_bits,
            parity: parity.clone(),
            stop_bits,
            flow_control: flow_control.clone(),
        };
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
        self.sessions
            .set_reconnect_spec(&session_id, reconnect_spec)
            .await;
        self.sessions
            .record_event(
                &session_id,
                "ai",
                "info",
                "connect",
                format!("Connected Serial to {}", target),
                0,
            )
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
        if let Err(e) = self
            .sessions
            .check_lock_for_agent(&args.session_id, args.agent_id.as_deref())
            .await
        {
            return err_text(e);
        }
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let mut payload = args.command.clone().into_bytes();
        append_nl(&mut payload, args.newline_style.as_deref());
        let wait_ms = args.wait_ms.unwrap_or(2000);
        let wait_re = match args.wait_for_regex.as_deref() {
            Some(pat) => match regex::Regex::new(pat) {
                Ok(re) => Some(re),
                Err(e) => return err_text(format!("Invalid wait_for_regex: {}", e)),
            },
            None => None,
        };
        let agent_label = args.agent_id.as_deref().unwrap_or("ai");
        let kind_in = kind_with_agent("exec", args.agent_id.as_deref());

        self.sessions
            .set_busy(
                &args.session_id,
                Some(agent_label),
                Some(&format!("exec: {}", args.command)),
            )
            .await;

        self.sessions
            .record_event_raw(
                &args.session_id,
                "ai",
                "in",
                &kind_in,
                args.command.clone(),
                payload.len(),
                Some(&payload),
            )
            .await;

        let pump_active = self.sessions.is_pump_active(&args.session_id).await;
        let cursor_before = if pump_active {
            self.sessions.current_event_cursor(&args.session_id).await
        } else {
            0
        };

        let mut guard = sess_arc.lock().await;
        if let Err(e) = guard.send(&payload).await {
            drop(guard);
            self.sessions.set_busy(&args.session_id, None, None).await;
            self.sessions
                .record_event(&args.session_id, "ai", "info", "error", &e, 0)
                .await;
            return err_text(e);
        }

        if pump_active {
            drop(guard);
            let (raw_text, disc_reason) = collect_pump_output_for_exec(
                &self.sessions,
                &args.session_id,
                cursor_before,
                wait_ms,
                wait_re.as_ref(),
                args.read_as_hex.unwrap_or(false),
            )
            .await;
            self.sessions.set_busy(&args.session_id, None, None).await;
            let cleaned = if args.read_as_hex.unwrap_or(false) {
                raw_text
            } else {
                strip_echoed_command(&raw_text, &args.command).to_string()
            };
            let mut output = format_for_ai(&cleaned, args.max_chars);
            return if let Some(reason) = disc_reason {
                output = append_disconnect_marker(&output, &reason);
                ok_json(json!({
                    "session_id": args.session_id,
                    "status": "disconnected",
                    "disconnected": true,
                    "reason": reason,
                    "output": output
                }))
            } else {
                ok_json(json!({
                    "session_id": args.session_id,
                    "status": "ok",
                    "output": output
                }))
            };
        }

        let read_res: Result<Vec<u8>, String> = if let Some(re) = wait_re {
            let start = std::time::Instant::now();
            let deadline = std::time::Duration::from_millis(wait_ms);
            let mut acc = Vec::new();
            let mut last_err = None;
            while start.elapsed() < deadline {
                let rem = deadline
                    .saturating_sub(start.elapsed())
                    .as_millis()
                    .min(50) as u64;
                match guard.read(rem.max(10)).await {
                    Ok(chunk) if !chunk.is_empty() => {
                        acc.extend_from_slice(&chunk);
                        let text = String::from_utf8_lossy(&acc);
                        if re.is_match(&text) {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                }
            }
            if acc.is_empty() {
                if let Some(e) = last_err {
                    Err(e)
                } else {
                    Ok(acc)
                }
            } else {
                Ok(acc)
            }
        } else {
            guard.read(wait_ms).await
        };
        let disconnect = guard.disconnect_reason().await;
        drop(guard);
        self.sessions.set_busy(&args.session_id, None, None).await;

        match read_res {
            Ok(bytes) => {
                let raw_text = if args.read_as_hex.unwrap_or(false) {
                    format_hex_dump(&bytes)
                } else {
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    strip_echoed_command(&text, &args.command).to_string()
                };
                let mut output = format_for_ai(&raw_text, args.max_chars);
                if !raw_text.is_empty() {
                    self.sessions
                        .record_event_raw(
                            &args.session_id,
                            "ai",
                            "out",
                            &kind_in,
                            raw_text,
                            bytes.len(),
                            Some(&bytes),
                        )
                        .await;
                }
                if let Some(reason) = disconnect {
                    self.sessions
                        .report_disconnect_once(&args.session_id, &reason)
                        .await;
                    output = append_disconnect_marker(&output, &reason);
                    ok_json(json!({
                        "session_id": args.session_id,
                        "status": "disconnected",
                        "disconnected": true,
                        "reason": reason,
                        "output": output
                    }))
                } else {
                    ok_json(json!({
                        "session_id": args.session_id,
                        "status": "ok",
                        "output": output
                    }))
                }
            }
            Err(e) => {
                if let Some(reason) = disconnect {
                    self.sessions
                        .report_disconnect_once(&args.session_id, &reason)
                        .await;
                    ok_json(disconnected_json(&args.session_id, &reason, ""))
                } else {
                    self.sessions
                        .record_event(&args.session_id, "ai", "info", "error", &e, 0)
                        .await;
                    err_text(e)
                }
            }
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
        if let Err(e) = self
            .sessions
            .check_lock_for_agent(&args.session_id, args.agent_id.as_deref())
            .await
        {
            return err_text(e);
        }
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let is_hex = args.is_hex.unwrap_or(false);
        let (bytes, display) = if is_hex {
            match decode_hex(&args.data) {
                Ok(b) => (b, format!("[HEX] {}", args.data.trim())),
                Err(e) => return err_text(e),
            }
        } else {
            let mut b = args.data.clone().into_bytes();
            if args.append_newline.unwrap_or(false) {
                append_nl(&mut b, args.newline_style.as_deref());
            }
            (b, args.data)
        };

        let len = bytes.len();
        let kind_in = kind_with_agent("send", args.agent_id.as_deref());
        self.sessions
            .record_event_raw(
                &args.session_id,
                "ai",
                "in",
                &kind_in,
                display,
                len,
                Some(&bytes),
            )
            .await;

        let mut guard = sess_arc.lock().await;
        match guard.send(&bytes).await {
            Ok(()) => ok_json(json!({
                "session_id": args.session_id,
                "bytes_sent": len,
                "status": "ok"
            })),
            Err(e) => {
                drop(guard);
                self.sessions
                    .record_event(&args.session_id, "ai", "info", "error", &e, 0)
                    .await;
                err_text(e)
            }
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
        if self.sessions.is_pump_active(&args.session_id).await {
            let cursor = self.sessions.last_read_cursor(&args.session_id).await;
            let (raw_text, disc_reason) = collect_pump_output_for_exec(
                &self.sessions,
                &args.session_id,
                cursor,
                timeout_ms,
                None,
                args.read_as_hex.unwrap_or(false),
            )
            .await;
            let cleaned = if args.read_as_hex.unwrap_or(false) {
                raw_text
            } else {
                self.sessions
                    .strip_echo_for_session(&args.session_id, &raw_text)
                    .await
            };
            let mut output = format_for_ai(&cleaned, args.max_chars);
            return if let Some(reason) = disc_reason {
                if output.trim().is_empty() {
                    ok_json(disconnected_json(&args.session_id, &reason, ""))
                } else {
                    output = append_disconnect_marker(&output, &reason);
                    ok_json(json!({
                        "session_id": args.session_id,
                        "status": "disconnected",
                        "disconnected": true,
                        "reason": reason,
                        "output": output
                    }))
                }
            } else {
                ok_json(json!({
                    "session_id": args.session_id,
                    "status": "ok",
                    "output": output
                }))
            };
        }

        let mut guard = sess_arc.lock().await;
        let read_res = guard.read(timeout_ms).await;
        let disconnect = guard.disconnect_reason().await;
        drop(guard);

        match read_res {
            Ok(bytes) => {
                let raw_text = if args.read_as_hex.unwrap_or(false) {
                    format_hex_dump(&bytes)
                } else {
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    self.sessions
                        .strip_echo_for_session(&args.session_id, &text)
                        .await
                };
                let mut output = format_for_ai(&raw_text, args.max_chars);
                if !raw_text.is_empty() {
                    self.sessions
                        .record_event_raw(
                            &args.session_id,
                            "ai",
                            "out",
                            "read",
                            raw_text,
                            bytes.len(),
                            Some(&bytes),
                        )
                        .await;
                }
                if let Some(reason) = disconnect {
                    self.sessions
                        .report_disconnect_once(&args.session_id, &reason)
                        .await;
                    if output.trim().is_empty() {
                        ok_json(disconnected_json(&args.session_id, &reason, ""))
                    } else {
                        output = append_disconnect_marker(&output, &reason);
                        ok_json(json!({
                            "session_id": args.session_id,
                            "status": "disconnected",
                            "disconnected": true,
                            "reason": reason,
                            "output": output
                        }))
                    }
                } else {
                    ok_json(json!({
                        "session_id": args.session_id,
                        "status": "ok",
                        "output": output
                    }))
                }
            }
            Err(e) => {
                if let Some(reason) = disconnect {
                    self.sessions
                        .report_disconnect_once(&args.session_id, &reason)
                        .await;
                    ok_json(disconnected_json(&args.session_id, &reason, ""))
                } else {
                    self.sessions
                        .record_event(&args.session_id, "ai", "info", "error", &e, 0)
                        .await;
                    err_text(e)
                }
            }
        }
    }

    #[tool(
        name = "session_close",
        description = "Close a persistent session and release its underlying SSH/Telnet/Serial connection. Optionally kill selected tmux sessions (kill_tmux_sessions) or owned tmux sessions (cleanup_owned_tmux=true) without affecting other users' background tmux sessions."
    )]
    pub async fn session_close(
        &self,
        Parameters(args): Parameters<SessionCloseArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = self
            .sessions
            .check_lock_for_agent(&args.session_id, args.agent_id.as_deref())
            .await
        {
            return err_text(e);
        }
        let mut kill_list = Vec::new();
        if let Some(names) = &args.kill_tmux_sessions {
            for n in names {
                match validate_tmux_ident(n, "kill_tmux_sessions") {
                    Ok(v) => kill_list.push(v),
                    Err(e) => return err_text(e),
                }
            }
        }
        let cleanup_owned = args.cleanup_owned_tmux.unwrap_or(false);
        match self
            .sessions
            .remove_and_close_with_tmux(&args.session_id, "ai", &kill_list, cleanup_owned)
            .await
        {
            Ok(killed_tmux) => ok_json(json!({
                "session_id": args.session_id,
                "killed_tmux_sessions": killed_tmux,
                "status": "closed"
            })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "session_acquire",
        description = "Acquire an exclusive cooperative lock on a shared session so other agents do not interleave commands. Auto-expires after ttl_ms."
    )]
    pub async fn session_acquire(
        &self,
        Parameters(args): Parameters<SessionAcquireArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let ttl_ms = args.ttl_ms.unwrap_or(30_000);
        match self
            .sessions
            .acquire_lock(&args.session_id, &args.agent_id, ttl_ms)
            .await
        {
            Ok(info) => ok_json(json!({
                "session_id": args.session_id,
                "lock": info
            })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "session_release",
        description = "Release a cooperative lock previously acquired with session_acquire."
    )]
    pub async fn session_release(
        &self,
        Parameters(args): Parameters<SessionReleaseArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        match self
            .sessions
            .release_lock(&args.session_id, &args.agent_id)
            .await
        {
            Ok(()) => ok_json(json!({
                "session_id": args.session_id,
                "status": "released"
            })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "session_history",
        description = "Inspect recent commands, terminal outputs, lock state, and another agent's progress in a session without consuming the live read buffer."
    )]
    pub async fn session_history(
        &self,
        Parameters(args): Parameters<SessionHistoryArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let mut hist = match self.sessions.get_history(&args.session_id).await {
            Ok(h) => h,
            Err(e) => return err_text(e),
        };
        if let Some(actor) = args.actor_filter.as_deref() {
            hist.events.retain(|ev| ev.actor == actor);
        }
        let limit = args.limit.unwrap_or(50).min(500);
        if hist.events.len() > limit {
            let start = hist.events.len() - limit;
            hist.events = hist.events.split_off(start);
        }
        let summaries = self.sessions.list().await;
        let active_meta = summaries.into_iter().find(|s| s.session_id == args.session_id);
        ok_json(json!({
            "session_id": hist.session_id,
            "session_type": hist.session_type,
            "target": hist.target,
            "status": hist.status,
            "locked_by": active_meta.as_ref().and_then(|m| m.locked_by.clone()),
            "busy_by": active_meta.as_ref().and_then(|m| m.busy_by.clone()),
            "busy_operation": active_meta.as_ref().and_then(|m| m.busy_operation.clone()),
            "events": hist.events
        }))
    }

    #[tool(
        name = "tmux_new_pane",
        description = "Create an isolated tmux window/pane on the remote host so multiple agents can run commands independently without interfering with each other."
    )]
    pub async fn tmux_new_pane(
        &self,
        Parameters(args): Parameters<TmuxNewPaneArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let tmux_sess = match validate_tmux_ident(
            args.tmux_session.as_deref().unwrap_or("mcp"),
            "tmux_session",
        ) {
            Ok(v) => v,
            Err(e) => return err_text(e),
        };
        let pane_name = match validate_tmux_ident(&args.pane_name, "pane_name") {
            Ok(v) => v,
            Err(e) => return err_text(e),
        };
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let target = format!("{}:{}", tmux_sess, pane_name);
        let init_cmd = args
            .command
            .as_deref()
            .map(|c| format!(" {}", shell_single_quote(c)))
            .unwrap_or_default();
        let shell_cmd = format!(
            "if tmux has-session -t {s} 2>/dev/null; then tmux new-window -d -t {s} -n {w}{c}; else tmux new-session -d -s {s} -n {w}{c}; fi; echo __TMUX_READY__",
            s = tmux_sess,
            w = pane_name,
            c = init_cmd
        );

        let kind = kind_with_agent("tmux_new_pane", args.agent_id.as_deref());
        self.sessions
            .record_event(
                &args.session_id,
                "ai",
                "info",
                &kind,
                format!("Creating isolated tmux pane {}", target),
                0,
            )
            .await;

        let mut payload = shell_cmd.into_bytes();
        payload.push(b'\n');
        let mut guard = sess_arc.lock().await;
        if let Err(e) = guard.send(&payload).await {
            return err_text(e);
        }
        let bytes = guard.read(800).await.unwrap_or_default();
        drop(guard);
        self.sessions
            .track_tmux_session(&args.session_id, &tmux_sess)
            .await;
        let output = format_for_ai(&String::from_utf8_lossy(&bytes), None);

        let mut attached_session_id: Option<String> = None;
        let mut attach_mode: Option<&'static str> = None;
        if args.attach.unwrap_or(true) {
            if let Ok((new_id, mode, _)) = self
                .sessions
                .attach_tmux_session(&args.session_id, &target, args.custom_session_id)
                .await
            {
                attached_session_id = Some(new_id);
                attach_mode = Some(mode);
            }
        }

        ok_json(json!({
            "session_id": args.session_id,
            "tmux_session": tmux_sess,
            "tmux_target": target,
            "attached_session_id": attached_session_id,
            "attach_mode": attach_mode,
            "owned_auto_cleanup": true,
            "output": output
        }))
    }

    #[tool(
        name = "tmux_attach",
        description = "Promote a remote tmux window/pane into a first-class independent session (Plan A: dedicated SSH PTY channel; Plan B fallback: virtual capture-pane/send-keys). The returned session_id appears in active sessions and supports session_exec, session_send, session_read, session_wait, watcher_add, and session_close (detaches without killing the remote tmux)."
    )]
    pub async fn tmux_attach(
        &self,
        Parameters(args): Parameters<TmuxAttachArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let target = match validate_tmux_ident(&args.target, "target") {
            Ok(v) => v,
            Err(e) => return err_text(e),
        };
        match self
            .sessions
            .attach_tmux_session(&args.session_id, &target, args.custom_session_id)
            .await
        {
            Ok((new_id, mode, display_target)) => ok_json(json!({
                "session_id": new_id,
                "parent_session_id": args.session_id,
                "tmux_target": target,
                "target": display_target,
                "mode": mode,
                "status": "connected"
            })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "tmux_list_sessions",
        description = "Run 'tmux ls' and 'tmux list-windows -a' to list all tmux sessions and map every window on the remote host."
    )]
    pub async fn tmux_list_sessions(
        &self,
        Parameters(args): Parameters<TmuxListSessionsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };
        let owned = self.sessions.list_owned_tmux_sessions(&args.session_id).await;
        let shell_cmd = concat!(
            "if command -v tmux >/dev/null 2>&1; then ",
            "printf '__TMUX_AVAIL__|1\\n'; ",
            "tmux ls -F \"__TS__|#{session_name}|#{session_windows}|#{session_attached}\" 2>/dev/null || true; ",
            "tmux list-windows -a -F \"__TW__|#{session_name}|#{window_index}|#{window_name}|#{window_active}|#{pane_current_command}\" 2>/dev/null || true; ",
            "else printf '__TMUX_AVAIL__|0\\n'; fi\n"
        );
        let mut guard = sess_arc.lock().await;
        if let Err(e) = guard.send(shell_cmd.as_bytes()).await {
            return err_text(e);
        }
        let bytes = guard.read(800).await.unwrap_or_default();
        drop(guard);
        let raw = format_for_ai(&String::from_utf8_lossy(&bytes), None);

        let mut tmux_available = false;
        let mut saw_avail_marker = false;
        let mut sessions_out = Vec::new();
        let mut windows_out = Vec::new();
        for line in raw.lines() {
            let l = line.trim();
            if l.contains("#{session_name}") || l.contains("tmux ls") || l.contains("tmux list-windows") || l.contains("command -v") || l.contains("printf ") {
                continue;
            }
            if let Some(av) = l.strip_prefix("__TMUX_AVAIL__|") {
                saw_avail_marker = true;
                tmux_available = av.trim() == "1";
            } else if let Some(rest) = l.strip_prefix("__TS__|") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() >= 3 && !parts[0].is_empty() && !parts[0].starts_with("_mcp_v_") {
                    let name = parts[0].to_string();
                    if !sessions_out.iter().any(|s: &serde_json::Value| s["name"] == name) {
                        sessions_out.push(json!({
                            "name": name,
                            "windows": parts[1].parse::<u32>().unwrap_or(1),
                            "attached": parts[2] != "0",
                            "owned": owned.contains(&name),
                        }));
                    }
                }
            } else if let Some(rest) = l.strip_prefix("__TW__|") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() >= 5 && !parts[0].is_empty() && !parts[0].starts_with("_mcp_v_") {
                    let sess_name = parts[0];
                    let win_idx = parts[1];
                    let target = format!("{}:{}", sess_name, win_idx);
                    if !windows_out.iter().any(|w: &serde_json::Value| w["target"] == target) {
                        windows_out.push(json!({
                            "session": sess_name,
                            "index": win_idx,
                            "name": parts[2],
                            "active": parts[3] == "1",
                            "command": parts[4],
                            "target": target,
                        }));
                    }
                }
            }
        }
        if sessions_out.is_empty() && !windows_out.is_empty() {
            let mut seen = std::collections::HashSet::new();
            for w in &windows_out {
                if let Some(sname) = w["session"].as_str() {
                    if seen.insert(sname.to_string()) {
                        let cnt = windows_out.iter().filter(|x| x["session"] == sname).count() as u32;
                        sessions_out.push(json!({
                            "name": sname,
                            "windows": cnt,
                            "attached": false,
                            "owned": owned.contains(&sname.to_string()),
                        }));
                    }
                }
            }
        }

        if !saw_avail_marker && (!sessions_out.is_empty() || !windows_out.is_empty()) {
            tmux_available = true;
        }
        ok_json(json!({
            "session_id": args.session_id,
            "tmux_available": tmux_available,
            "owned_tmux_sessions": owned,
            "sessions": sessions_out,
            "windows": windows_out,
            "raw_output": raw
        }))
    }

    #[tool(
        name = "tmux_list_panes",
        description = "List all isolated tmux panes and their current running commands on the remote host."
    )]
    pub async fn tmux_list_panes(
        &self,
        Parameters(args): Parameters<TmuxListPanesArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };
        let filter = match args.tmux_session.as_deref() {
            Some(s) => match validate_tmux_ident(s, "tmux_session") {
                Ok(v) => format!("-t {}", v),
                Err(e) => return err_text(e),
            },
            None => "-a".to_string(),
        };
        let shell_cmd = format!(
            "tmux list-panes {} -F \"#{{session_name}}:#{{window_name}}.#{{pane_index}} | id=#{{pane_id}} | cmd=#{{pane_current_command}}\"\n",
            filter
        );
        let mut guard = sess_arc.lock().await;
        if let Err(e) = guard.send(shell_cmd.as_bytes()).await {
            return err_text(e);
        }
        let bytes = guard.read(600).await.unwrap_or_default();
        drop(guard);
        let output = format_for_ai(&String::from_utf8_lossy(&bytes), None);
        ok_json(json!({
            "session_id": args.session_id,
            "panes_output": output
        }))
    }

    #[tool(
        name = "tmux_send",
        description = "Send a command to an isolated tmux pane and capture its pane output without interfering with other agents' panes."
    )]
    pub async fn tmux_send(
        &self,
        Parameters(args): Parameters<TmuxSendArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let target = match validate_tmux_ident(&args.target, "target") {
            Ok(v) => v,
            Err(e) => return err_text(e),
        };
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let wait_ms = args.wait_ms.unwrap_or(600).min(15_000);
        let lines = args.capture_lines.unwrap_or(80).clamp(10, 2000);
        let kind = kind_with_agent(&format!("tmux:{}", target), args.agent_id.as_deref());
        let agent_label = args.agent_id.as_deref().unwrap_or("ai");

        self.sessions
            .set_busy(
                &args.session_id,
                Some(agent_label),
                Some(&format!("tmux_send({})", target)),
            )
            .await;

        let cmd_bytes = args.command.as_bytes().to_vec();
        self.sessions
            .record_event_raw(
                &args.session_id,
                "ai",
                "in",
                &kind,
                args.command.clone(),
                cmd_bytes.len(),
                Some(&cmd_bytes),
            )
            .await;

        let quoted = shell_single_quote(&args.command);
        let send_cmd = format!("tmux send-keys -t {} {} Enter\n", target, quoted);
        {
            let mut guard = sess_arc.lock().await;
            if let Err(e) = guard.send(send_cmd.as_bytes()).await {
                drop(guard);
                self.sessions.set_busy(&args.session_id, None, None).await;
                return err_text(e);
            }
            let _ = guard.read(150).await;
        }

        if wait_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
        }

        let capture_cmd = format!("tmux capture-pane -t {} -p -S -{}\n", target, lines);
        let bytes = {
            let mut guard = sess_arc.lock().await;
            if let Err(e) = guard.send(capture_cmd.as_bytes()).await {
                drop(guard);
                self.sessions.set_busy(&args.session_id, None, None).await;
                return err_text(e);
            }
            guard.read(600).await.unwrap_or_default()
        };
        self.sessions.set_busy(&args.session_id, None, None).await;

        let raw_text = String::from_utf8_lossy(&bytes).into_owned();
        let output = format_for_ai(&raw_text, args.max_chars);
        if !raw_text.is_empty() {
            self.sessions
                .record_event_raw(
                    &args.session_id,
                    "ai",
                    "out",
                    &kind,
                    raw_text,
                    bytes.len(),
                    Some(&bytes),
                )
                .await;
        }

        ok_json(json!({
            "session_id": args.session_id,
            "tmux_target": target,
            "output": output
        }))
    }

    #[tool(
        name = "tmux_capture",
        description = "Capture the screen/scrollback of an isolated tmux pane so any agent can observe another agent's pane progress."
    )]
    pub async fn tmux_capture(
        &self,
        Parameters(args): Parameters<TmuxCaptureArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let target = match validate_tmux_ident(&args.target, "target") {
            Ok(v) => v,
            Err(e) => return err_text(e),
        };
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };
        let lines = args.lines.unwrap_or(100).clamp(10, 2000);
        let capture_cmd = format!("tmux capture-pane -t {} -p -S -{}\n", target, lines);

        let mut guard = sess_arc.lock().await;
        if let Err(e) = guard.send(capture_cmd.as_bytes()).await {
            return err_text(e);
        }
        let bytes = guard.read(600).await.unwrap_or_default();
        drop(guard);

        let output = format_for_ai(&String::from_utf8_lossy(&bytes), args.max_chars);
        ok_json(json!({
            "session_id": args.session_id,
            "tmux_target": target,
            "output": output
        }))
    }

    #[tool(
        name = "tmux_kill_pane",
        description = "Close an isolated tmux pane."
    )]
    pub async fn tmux_kill_pane(
        &self,
        Parameters(args): Parameters<TmuxKillPaneArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let target = match validate_tmux_ident(&args.target, "target") {
            Ok(v) => v,
            Err(e) => return err_text(e),
        };
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };
        let kill_cmd = format!("tmux kill-pane -t {}\n", target);
        let mut guard = sess_arc.lock().await;
        if let Err(e) = guard.send(kill_cmd.as_bytes()).await {
            return err_text(e);
        }
        let _ = guard.read(200).await;
        drop(guard);

        let kind = kind_with_agent("tmux_kill_pane", args.agent_id.as_deref());
        self.sessions
            .record_event(
                &args.session_id,
                "ai",
                "info",
                &kind,
                format!("Killed tmux pane {}", target),
                0,
            )
            .await;

        ok_json(json!({
            "session_id": args.session_id,
            "tmux_target": target,
            "status": "killed"
        }))
    }

    #[tool(
        name = "archive_list",
        description = "List compressed gzip history archives persisted on disk (for both active and past sessions) so agents can locate historical experience."
    )]
    pub async fn archive_list(
        &self,
        Parameters(args): Parameters<ArchiveListArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let archives = self
            .sessions
            .list_archives(args.session_id.as_deref())
            .await;
        ok_json(json!({
            "count": archives.len(),
            "archives": archives
        }))
    }

    #[tool(
        name = "archive_read",
        description = "Decompress a persisted gzip history archive purely in memory (never writing extracted files to disk) with pagination for agent review and experience summarization."
    )]
    pub async fn archive_read(
        &self,
        Parameters(args): Parameters<ArchiveReadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let offset = args.offset.unwrap_or(0);
        let limit = args.limit.unwrap_or(100).clamp(1, 500);
        match self
            .sessions
            .read_archive_in_memory(
                &args.archive_id,
                offset,
                limit,
                args.actor_filter.as_deref(),
            )
            .await
        {
            Ok((meta, events, total_matching)) => ok_json(json!({
                "archive": meta,
                "offset": offset,
                "limit": limit,
                "total_matching": total_matching,
                "returned": events.len(),
                "events": events
            })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "archive_flush",
        description = "Manually compress and persist an active session's in-memory history to gzip on disk and free its RAM buffer."
    )]
    pub async fn archive_flush(
        &self,
        Parameters(args): Parameters<ArchiveFlushArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        match self.sessions.flush_session_archive(&args.session_id).await {
            Ok(meta) => ok_json(json!({
                "status": "archived",
                "archive": meta
            })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "archive_search",
        description = "Search compressed gzip history archives purely in memory by keyword or regex, returning only matching events and small context windows to save AI tokens."
    )]
    pub async fn archive_search(
        &self,
        Parameters(args): Parameters<ArchiveSearchArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let context_events = args.context_events.unwrap_or(2);
        let max_hits = args.max_hits.unwrap_or(20);
        let use_regex = args.use_regex.unwrap_or(false);
        match self
            .sessions
            .search_archives_in_memory(
                &args.query,
                args.archive_id.as_deref(),
                args.session_id.as_deref(),
                context_events,
                max_hits,
                use_regex,
            )
            .await
        {
            Ok(hits) => ok_json(json!({
                "query": args.query,
                "hit_count": hits.len(),
                "hits": hits
            })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "tcp_connect",
        description = "Open a persistent Raw TCP console session (no Telnet IAC escaping) for J-Link RTT, OpenOCD, QEMU serial TCP, or ser2net."
    )]
    pub async fn tcp_connect(
        &self,
        Parameters(args): Parameters<TcpConnectArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session_id = match self.sessions.allocate_id(args.session_name).await {
            Ok(id) => id,
            Err(e) => return err_text(e),
        };
        let initial_wait_ms = args.initial_wait_ms.unwrap_or(300);

        let reconnect_spec = ReconnectSpec::Tcp {
            host: args.host.clone(),
            port: args.port,
        };
        let mut sess = match RawTcpSession::connect(args.host, args.port).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let initial_bytes = sess.read(initial_wait_ms).await.unwrap_or_default();
        let initial_raw = String::from_utf8_lossy(&initial_bytes).into_owned();
        let initial_output = format_for_ai(&initial_raw, None);
        let target = sess.target().to_string();

        self.sessions
            .insert(session_id.clone(), Box::new(sess))
            .await;
        self.sessions
            .set_reconnect_spec(&session_id, reconnect_spec)
            .await;
        self.sessions
            .record_event(
                &session_id,
                "ai",
                "info",
                &kind_with_agent("connect", args.agent_id.as_deref()),
                format!("Connected Raw TCP to {}", target),
                0,
            )
            .await;
        if !initial_raw.is_empty() {
            self.sessions
                .record_event_raw(
                    &session_id,
                    "ai",
                    "out",
                    "connect",
                    initial_raw,
                    initial_bytes.len(),
                    Some(&initial_bytes),
                )
                .await;
        }

        ok_json(json!({
            "session_id": session_id,
            "session_type": "tcp",
            "target": target,
            "initial_output": initial_output
        }))
    }

    #[tool(
        name = "process_connect",
        description = "Spawn a local interactive CLI process (e.g. adb shell, openocd, probe-rs, gdb) as a persistent console session."
    )]
    pub async fn process_connect(
        &self,
        Parameters(args): Parameters<ProcessConnectArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session_id = match self.sessions.allocate_id(args.session_name).await {
            Ok(id) => id,
            Err(e) => return err_text(e),
        };
        let initial_wait_ms = args.initial_wait_ms.unwrap_or(400);
        let cmd_args = args.args.unwrap_or_default();

        let reconnect_spec = ReconnectSpec::Process {
            command: args.command.clone(),
            args: cmd_args.clone(),
            cwd: args.cwd.clone(),
        };
        let mut sess = match ProcessSession::connect(args.command, cmd_args, args.cwd) {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let initial_bytes = sess.read(initial_wait_ms).await.unwrap_or_default();
        let initial_raw = String::from_utf8_lossy(&initial_bytes).into_owned();
        let initial_output = format_for_ai(&initial_raw, None);
        let target = sess.target().to_string();

        self.sessions
            .insert(session_id.clone(), Box::new(sess))
            .await;
        self.sessions
            .set_reconnect_spec(&session_id, reconnect_spec)
            .await;
        self.sessions
            .record_event(
                &session_id,
                "ai",
                "info",
                &kind_with_agent("connect", args.agent_id.as_deref()),
                format!("Spawned process: {}", target),
                0,
            )
            .await;
        if !initial_raw.is_empty() {
            self.sessions
                .record_event_raw(
                    &session_id,
                    "ai",
                    "out",
                    "connect",
                    initial_raw,
                    initial_bytes.len(),
                    Some(&initial_bytes),
                )
                .await;
        }

        ok_json(json!({
            "session_id": session_id,
            "session_type": "process",
            "target": target,
            "initial_output": initial_output
        }))
    }

    #[tool(
        name = "serial_control",
        description = "Control serial hardware lines (DTR/RTS), send BREAK, change baud rate at runtime, or run reset/ESP32-bootloader sequences."
    )]
    pub async fn serial_control(
        &self,
        Parameters(args): Parameters<SerialControlArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let mut actions = Vec::new();
        {
            let mut guard = sess_arc.lock().await;

            if let Some(seq) = args.sequence.as_deref() {
                match seq.to_lowercase().as_str() {
                    "reset" => {
                        if let Err(e) = guard.set_dtr_rts(Some(false), Some(true)).await {
                            return err_text(e);
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        if let Err(e) = guard.set_dtr_rts(Some(false), Some(false)).await {
                            return err_text(e);
                        }
                        actions.push("sequence:reset".to_string());
                    }
                    "esp32_bootloader" => {
                        // Classic ESP32/ESP8266 auto-bootloader DTR/RTS sequence
                        if let Err(e) = guard.set_dtr_rts(Some(false), Some(true)).await {
                            return err_text(e);
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        if let Err(e) = guard.set_dtr_rts(Some(true), Some(false)).await {
                            return err_text(e);
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        if let Err(e) = guard.set_dtr_rts(Some(false), Some(false)).await {
                            return err_text(e);
                        }
                        actions.push("sequence:esp32_bootloader".to_string());
                    }
                    other => {
                        return err_text(format!(
                            "Unknown sequence '{}': expected 'reset' or 'esp32_bootloader'",
                            other
                        ));
                    }
                }
            }

            if args.dtr.is_some() || args.rts.is_some() {
                if let Err(e) = guard.set_dtr_rts(args.dtr, args.rts).await {
                    return err_text(e);
                }
                actions.push(format!("dtr={:?},rts={:?}", args.dtr, args.rts));
            }

            if let Some(ms) = args.break_ms {
                if let Err(e) = guard.send_break(ms).await {
                    return err_text(e);
                }
                actions.push(format!("break={}ms", ms));
            }

            if let Some(baud) = args.baud_rate {
                if let Err(e) = guard.set_baud_rate(baud).await {
                    return err_text(e);
                }
                actions.push(format!("baud={}", baud));
            }
        }

        let summary = if actions.is_empty() {
            "No serial control action specified".to_string()
        } else {
            actions.join(", ")
        };
        self.sessions
            .record_event(&args.session_id, "ai", "info", "serial_control", &summary, 0)
            .await;

        ok_json(json!({
            "session_id": args.session_id,
            "status": "ok",
            "applied": actions
        }))
    }

    #[tool(
        name = "serial_autoboot_interrupt",
        description = "Rapidly send an interrupt key (e.g. space, Enter, or Ctrl+C) while reading output until a bootloader prompt (like U-Boot '=>') appears."
    )]
    pub async fn serial_autoboot_interrupt(
        &self,
        Parameters(args): Parameters<SerialAutobootInterruptArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = self
            .sessions
            .check_lock_for_agent(&args.session_id, args.agent_id.as_deref())
            .await
        {
            return err_text(e);
        }
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let key_bytes = if args.is_hex.unwrap_or(false) {
            match decode_hex(args.key.as_deref().unwrap_or("03")) {
                Ok(b) => b,
                Err(e) => return err_text(e),
            }
        } else {
            args.key.unwrap_or_else(|| " ".to_string()).into_bytes()
        };

        let stop_pat = args
            .stop_regex
            .unwrap_or_else(|| r"(?i)(=>|u-boot>|autoboot stopped|bootrom|rom>)".to_string());
        let stop_re = match regex::Regex::new(&stop_pat) {
            Ok(re) => re,
            Err(e) => return err_text(format!("Invalid stop_regex: {}", e)),
        };

        let interval_ms = args.interval_ms.unwrap_or(25).clamp(10, 500);
        let timeout_ms = args.timeout_ms.unwrap_or(8000).clamp(200, 30_000);
        let start = std::time::Instant::now();
        let deadline = std::time::Duration::from_millis(timeout_ms);

        let mut acc = Vec::new();
        let mut matched = false;
        let mut attempts = 0usize;

        self.sessions
            .set_busy(
                &args.session_id,
                Some(args.agent_id.as_deref().unwrap_or("ai")),
                Some("serial_autoboot_interrupt"),
            )
            .await;

        {
            let mut guard = sess_arc.lock().await;
            while start.elapsed() < deadline {
                if guard.send(&key_bytes).await.is_err() {
                    break;
                }
                attempts += 1;
                if let Ok(chunk) = guard.read(interval_ms).await {
                    if !chunk.is_empty() {
                        acc.extend_from_slice(&chunk);
                        let text = String::from_utf8_lossy(&acc);
                        if stop_re.is_match(&text) {
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        self.sessions.set_busy(&args.session_id, None, None).await;

        let raw_text = String::from_utf8_lossy(&acc).into_owned();
        if !raw_text.is_empty() {
            self.sessions
                .record_event_raw(
                    &args.session_id,
                    "ai",
                    "out",
                    "autoboot_interrupt",
                    raw_text.clone(),
                    acc.len(),
                    Some(&acc),
                )
                .await;
        }

        ok_json(json!({
            "session_id": args.session_id,
            "matched": matched,
            "attempts": attempts,
            "elapsed_ms": start.elapsed().as_millis(),
            "output": format_for_ai(&raw_text, None)
        }))
    }

    #[tool(
        name = "ingest_create",
        description = "Create a read-only external ingest/bridge console session. External tools (RTT, Python scripts, serial forwarders) can push logs into POST /api/sessions/<session_id>/ingest so AI can read them via session_read and session_history."
    )]
    pub async fn ingest_create(
        &self,
        Parameters(args): Parameters<IngestCreateArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session_id = match self.sessions.allocate_id(args.session_name).await {
            Ok(id) => id,
            Err(e) => return err_text(e),
        };
        let label = args
            .source_label
            .unwrap_or_else(|| "external-bridge".to_string());
        self.sessions
            .create_ingest_session(session_id.clone(), label.clone())
            .await;

        ok_json(json!({
            "session_id": session_id,
            "session_type": "ingest",
            "source_label": label,
            "ingest_endpoint": format!("/api/sessions/{}/ingest", session_id)
        }))
    }

    #[tool(
        name = "profile_list",
        description = "List all saved device connection profiles from profiles.json (passwords are masked)."
    )]
    pub async fn profile_list(&self) -> Result<CallToolResult, ErrorData> {
        let mut list = self.profiles.list().await;
        for p in &mut list {
            if p.password.is_some() {
                p.password = Some("******".to_string());
            }
        }
        ok_json(json!({ "count": list.len(), "profiles": list }))
    }

    #[tool(
        name = "profile_save",
        description = "Save or update a reusable device connection profile (ssh, telnet, serial, tcp, process, ingest) in profiles.json."
    )]
    pub async fn profile_save(
        &self,
        Parameters(args): Parameters<ProfileSaveArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let p = DeviceProfile {
            name: args.name,
            session_type: args.session_type,
            description: args.description,
            host: args.host,
            port: args.port,
            user: args.user,
            password: args.password,
            private_key_path: args.private_key_path,
            path: args.path,
            baud: args.baud,
            data_bits: args.data_bits,
            parity: args.parity,
            stop_bits: args.stop_bits,
            flow_control: args.flow_control,
            command: args.command,
            args: args.args,
            cwd: args.cwd,
            source_label: args.source_label,
        };
        match self.profiles.upsert(p).await {
            Ok(saved) => ok_json(json!({ "status": "saved", "profile": saved })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "profile_delete",
        description = "Delete a saved device connection profile by name."
    )]
    pub async fn profile_delete(
        &self,
        Parameters(args): Parameters<ProfileNameArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        match self.profiles.delete(&args.name).await {
            Ok(()) => ok_json(json!({ "status": "deleted", "name": args.name })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "connect_profile",
        description = "Connect to a saved device profile by name in one step."
    )]
    pub async fn connect_profile(
        &self,
        Parameters(args): Parameters<ConnectProfileArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let Some(profile) = self.profiles.get(&args.name).await else {
            return err_text(format!("Unknown profile: '{}'", args.name));
        };
        match connect_from_profile(&self.sessions, &profile, args.session_name).await {
            Ok(val) => ok_json(val),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "serial_send_file",
        description = "Transmit a local file over a serial session using YMODEM (default), XMODEM, or XMODEM-1K (e.g. after running 'loady' or 'loadx' in U-Boot)."
    )]
    pub async fn serial_send_file(
        &self,
        Parameters(args): Parameters<SerialSendFileArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let proto = match SerialTransferProtocol::parse(
            args.protocol.as_deref().unwrap_or("ymodem"),
        ) {
            Ok(p) => p,
            Err(e) => return err_text(e),
        };
        let data = match tokio::fs::read(&args.local_path).await {
            Ok(d) => d,
            Err(e) => return err_text(format!("Failed to read '{}': {}", args.local_path, e)),
        };
        let file_name = std::path::Path::new(&args.local_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("firmware.bin")
            .to_string();

        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };

        let timeout_ms = args.handshake_timeout_ms.unwrap_or(15_000).clamp(1000, 60_000);
        self.sessions
            .set_busy(
                &args.session_id,
                Some("ai"),
                Some(&format!("serial_send_file: {}", file_name)),
            )
            .await;

        let mut guard = sess_arc.lock().await;
        let res = send_file_serial(&mut **guard, &file_name, &data, proto, timeout_ms).await;
        drop(guard);
        self.sessions.set_busy(&args.session_id, None, None).await;

        match res {
            Ok(bytes_sent) => {
                self.sessions
                    .record_event(
                        &args.session_id,
                        "ai",
                        "info",
                        "file_transfer",
                        format!("Sent '{}' ({} bytes) via serial", file_name, bytes_sent),
                        bytes_sent,
                    )
                    .await;
                ok_json(json!({
                    "session_id": args.session_id,
                    "file_name": file_name,
                    "bytes_sent": bytes_sent,
                    "status": "ok"
                }))
            }
            Err(e) => {
                self.sessions
                    .record_event(&args.session_id, "ai", "info", "error", &e, 0)
                    .await;
                err_text(e)
            }
        }
    }

    #[tool(
        name = "ssh_upload",
        description = "Upload a local binary/text file to a remote SSH session using a dedicated non-PTY SSH channel (works even on Dropbear/embedded boards without sftp-server)."
    )]
    pub async fn ssh_upload(
        &self,
        Parameters(args): Parameters<SshUploadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let data = match tokio::fs::read(&args.local_path).await {
            Ok(d) => d,
            Err(e) => return err_text(format!("Failed to read '{}': {}", args.local_path, e)),
        };
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };
        let mut guard = sess_arc.lock().await;
        let res = guard.upload_file(&args.remote_path, &data).await;
        drop(guard);

        match res {
            Ok(len) => {
                self.sessions
                    .record_event(
                        &args.session_id,
                        "ai",
                        "info",
                        "ssh_upload",
                        format!("Uploaded '{}' -> '{}' ({} bytes)", args.local_path, args.remote_path, len),
                        len,
                    )
                    .await;
                ok_json(json!({
                    "session_id": args.session_id,
                    "local_path": args.local_path,
                    "remote_path": args.remote_path,
                    "bytes_uploaded": len,
                    "status": "ok"
                }))
            }
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "ssh_download",
        description = "Download a file from a remote SSH session to local_path using a dedicated non-PTY SSH channel."
    )]
    pub async fn ssh_download(
        &self,
        Parameters(args): Parameters<SshDownloadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let sess_arc = match self.sessions.get(&args.session_id).await {
            Ok(s) => s,
            Err(e) => return err_text(e),
        };
        let mut guard = sess_arc.lock().await;
        let res = guard.download_file(&args.remote_path).await;
        drop(guard);

        match res {
            Ok(bytes) => {
                if let Err(e) = tokio::fs::write(&args.local_path, &bytes).await {
                    return err_text(format!("Failed to write '{}': {}", args.local_path, e));
                }
                self.sessions
                    .record_event(
                        &args.session_id,
                        "ai",
                        "info",
                        "ssh_download",
                        format!("Downloaded '{}' -> '{}' ({} bytes)", args.remote_path, args.local_path, bytes.len()),
                        bytes.len(),
                    )
                    .await;
                ok_json(json!({
                    "session_id": args.session_id,
                    "remote_path": args.remote_path,
                    "local_path": args.local_path,
                    "bytes_downloaded": bytes.len(),
                    "status": "ok"
                }))
            }
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "watcher_add",
        description = "Add a keyword/regex alert watcher (e.g. 'Kernel panic|Oops|Watchdog') that records alerts and optionally auto-flushes an archive snapshot on match."
    )]
    pub async fn watcher_add(
        &self,
        Parameters(args): Parameters<WatcherAddArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        match self
            .sessions
            .add_watcher(
                args.pattern,
                args.is_regex.unwrap_or(false),
                args.auto_flush.unwrap_or(false),
                args.session_id,
            )
            .await
        {
            Ok(rule) => ok_json(json!({ "status": "added", "watcher": rule })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "watcher_list",
        description = "List all active keyword/regex alert watchers."
    )]
    pub async fn watcher_list(&self) -> Result<CallToolResult, ErrorData> {
        let watchers = self.sessions.list_watchers().await;
        ok_json(json!({ "count": watchers.len(), "watchers": watchers }))
    }

    #[tool(
        name = "watcher_remove",
        description = "Remove a keyword/regex alert watcher by id."
    )]
    pub async fn watcher_remove(
        &self,
        Parameters(args): Parameters<WatcherRemoveArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        match self.sessions.remove_watcher(&args.id).await {
            Ok(()) => ok_json(json!({ "status": "removed", "id": args.id })),
            Err(e) => err_text(e),
        }
    }

    #[tool(
        name = "watcher_alerts",
        description = "List recent triggered watcher alerts across sessions."
    )]
    pub async fn watcher_alerts(
        &self,
        Parameters(args): Parameters<WatcherAlertsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let alerts = self.sessions.list_alerts(args.limit.unwrap_or(50)).await;
        ok_json(json!({ "count": alerts.len(), "alerts": alerts }))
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
        name = "session_wait",
        description = "Wait for long-running command output using keywords, regex, built-in presets (bitbake/shell_prompt/u_boot/reboot/login/linux_boot/build_fail_fast/idle_quiet), or output quiescence (quiet_ms) without polling session_read. Returns status=matched|timeout|closed with next_cursor for continuation."
    )]
    pub async fn session_wait(
        &self,
        Parameters(args): Parameters<SessionWaitArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let _ = &args.agent_id;
        let req = crate::session::WaitRequest {
            session_id: args.session_id,
            keywords: args.keywords.unwrap_or_default(),
            regex: args.regex,
            case_sensitive: args.case_sensitive.unwrap_or(false),
            preset: args.preset,
            quiet_ms: args.quiet_ms,
            timeout_ms: args.timeout_ms.unwrap_or(30_000),
            since_event_id: args.since_event_id,
            context_after: args.context_after.unwrap_or(4),
            max_chars: args.max_chars,
            read_as_hex: args.read_as_hex.unwrap_or(false),
        };
        match self.sessions.wait_for_session(req).await {
            Ok(outcome) => ok_json(json!(outcome)),
            Err(e) => err_text(e),
        }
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
            "Persistent Streamable HTTP MCP server for SSH, Telnet, Serial, Raw TCP (J-Link RTT/OpenOCD/QEMU), Local Process (adb/gdb/probe-rs), and Read-Only Ingest sessions. \
             Multi-agent: pass agent_id, use session_acquire/session_release to avoid races, session_history to see another agent's progress, and tmux_new_pane/tmux_send/tmux_capture for isolated panes. \
             Long-running tasks (>2 min): avoid repeated schedule/session_read polling in the main conversation; instead delegate to a lightweight subagent (e.g. Model='flash_lite') that loops session_wait (with keywords/regex/preset/quiet_ms/since_event_id and max_chars=500) until matched or closed. \
             Embedded: use serial_autoboot_interrupt (e.g. key='03', is_hex=true for Ctrl+C) to catch U-Boot '=>', serial_control for DTR/RTS/Break/baud/reset, wait_for_regex for fast prompt return, and read_as_hex for binary frames. \
             Archives: histories auto-compress at 200 MiB (20 MiB chunks) and on shutdown; use archive_list, archive_search, archive_read, archive_flush to review history in memory.",
        )
    }
}
