# remote-console-mcp

Persistent **MCP Streamable HTTP** (and Stdio) server written in Rust (`rmcp` + `axum` + `russh` + `serialport`) for managing multiple long-lived **SSH**, **Telnet**, and **Serial Console** terminal sessions.

## Build (Windows / Linux / macOS)

```bash
cargo build --release
```

On Windows, the compiled binary will be at:
`target\release\remote-console-mcp.exe`

On Linux/macOS:
`target/release/remote-console-mcp`

## Run

```bash
# Default: listens on 127.0.0.1:8080, endpoint /mcp
./target/release/remote-console-mcp --listen 127.0.0.1:8080 --path /mcp

# With Bearer token authentication (recommended behind a reverse proxy for remote HTTPS)
./target/release/remote-console-mcp --listen 127.0.0.1:8080 --path /mcp --auth-token "your-secret-token"
```

## Available MCP Tools

- `ssh_connect` — Open a persistent interactive SSH PTY shell (`host`, `port`, `user`, `password` / `private_key_path` / `private_key_pem`)
- `telnet_connect` — Open a persistent Telnet TCP session with RFC 854 IAC negotiation & ANSI stripping
- `serial_connect` — Open a persistent Serial/UART console (`path`, `baud`, `data_bits`, `parity`, `stop_bits`, `flow_control`)
- `session_exec` — Send a command and wait `wait_ms` for output
- `session_send` — Send raw text or hex control bytes (e.g. `"03"` for Ctrl+C)
- `session_read` — Read buffered output up to `timeout_ms`
- `session_close` — Close a session and release resources
- `list_sessions` — List all active sessions
- `list_serial_ports` — List available serial ports on the host
