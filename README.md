# remote-console-mcp

Persistent **MCP Streamable HTTP** (and Stdio) server written in Rust (`rmcp` + `axum` + `russh` + `serialport`) for managing multiple long-lived **SSH**, **Telnet**, **Serial/UART**, **Raw TCP** (J-Link RTT / OpenOCD / QEMU), **Local Process** (`adb` / `gdb` / `probe-rs`), and **Read-Only Ingest** console sessions — with a built-in Web Management Console, multi-agent concurrency control, and gzip history archiving.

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
# Default: listens on 127.0.0.1:8080, MCP endpoint /mcp, Web UI at /
./target/release/remote-console-mcp --listen 127.0.0.1:8080 --path /mcp

# With Bearer token authentication (recommended behind a reverse proxy for remote HTTPS)
./target/release/remote-console-mcp --listen 127.0.0.1:8080 --path /mcp --auth-token "your-secret-token"
```

## Key Features (v0.2.0)

- **Multi-Protocol Console Backends**:
  - `ssh_connect`, `telnet_connect`, `serial_connect` (with background ring buffer), `tcp_connect` (Raw TCP for J-Link RTT / OpenOCD / QEMU), `process_connect`, and `ingest_create` (`POST /api/sessions/<id>/ingest`).
- **Embedded Development Toolkit**:
  - `serial_control` (DTR/RTS, BREAK, runtime baud rate switching, `reset` & `esp32_bootloader` sequences).
  - `serial_autoboot_interrupt` (high-frequency key/Ctrl+C spamming to catch U-Boot `=>` prompts).
  - `serial_send_file` (YMODEM / XMODEM / XMODEM-1K) and `ssh_upload` / `ssh_download`.
  - `wait_for_regex` early return and `read_as_hex` binary frame dump.
- **Multi-Agent Concurrency & `tmux` Isolation**:
  - `agent_id` tracking, `session_acquire` / `session_release` cooperative TTL locks, non-destructive `session_history`, and `tmux_new_pane` / `tmux_list_panes` / `tmux_send` / `tmux_capture` / `tmux_kill_pane`.
- **Token-Efficient Output & Compressed History Archives**:
  - ANSI stripping, progress-bar/`\r`/duplicate-line compaction, and `max_chars` head+tail truncation.
  - 200 MiB hot RAM cap with 20 MiB rolling `.jsonl.gz` + `.meta.json` chunks and auto-flush on shutdown; pure-memory `archive_list`, `archive_read`, `archive_search`, `archive_flush`.
- **Built-in Web Management UI (`/`)**:
  - Live SSE event stream, encoding switcher (`UTF-8`, `GBK`, `GB18030`, `Big5`, `Shift_JIS`, `Latin-1`), clear-screen modes, device profiles (`profiles.json`), keyword watchers/alerts, `.log` export, and dual-OS (Linux/Windows) SSH remote file browser & editor.

## Contributors

- **EXETCA**
- **@gemini** (Gemini AI Assistant — Co-authored Web UI, multi-agent concurrency, embedded tooling, and archiving)
