mod backends;
mod mcp;
mod profiles;
mod session;
mod web;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;

use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use clap::Parser;
use rmcp::ServiceExt;
use rmcp::transport::io::stdio;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

use crate::mcp::ConsoleMcpServer;
use crate::profiles::ProfileStore;
use crate::session::SessionManager;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "remote-console-mcp",
    version,
    about = "Persistent rmcp Streamable HTTP MCP server for SSH, Telnet, and Serial Console sessions"
)]
struct Cli {
    /// Listen address (defaults to 127.0.0.1:8080; put behind reverse proxy for remote HTTPS)
    #[arg(long, env = "MCP_LISTEN", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,

    /// HTTP endpoint path for StreamableHttpService
    #[arg(long, env = "MCP_PATH", default_value = "/mcp")]
    path: String,

    /// Allowed Origin prefixes (comma-separated). Requests with a mismatched Origin header are rejected with 403.
    #[arg(
        long,
        env = "MCP_ALLOWED_ORIGINS",
        default_value = "http://localhost,https://localhost,http://127.0.0.1,https://127.0.0.1"
    )]
    allowed_origins: String,

    /// Optional Bearer token required in Authorization: Bearer <token>
    #[arg(long, env = "MCP_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Run in stdio MCP mode instead of Streamable HTTP
    #[arg(long)]
    stdio: bool,

    /// Run as a Windows Service managed by the SCM
    #[arg(long)]
    service: bool,

    /// Internal flag: run as hot-reloadable worker process
    #[arg(long, hide = true)]
    worker: bool,

    /// Disable automatic hot-reload supervisor
    #[arg(long)]
    no_hot_reload: bool,
}

#[derive(Clone)]
struct SecurityConfig {
    allowed_origins: Vec<String>,
    auth_token: Option<String>,
}

#[derive(Clone)]
struct LogFile(Arc<Mutex<std::fs::File>>);

impl std::io::Write for LogFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().unwrap().flush()
    }
}

impl<'a> MakeWriter<'a> for LogFile {
    type Writer = LogFile;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn init_tracing(log_file: Option<std::path::PathBuf>) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match log_file {
        Some(path) => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap_or_else(|e| panic!("Failed to open log file {}: {}", path.display(), e));
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(LogFile(Arc::new(Mutex::new(file))))
                .init();
        }
        None => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .init();
        }
    }
}

async fn security_middleware(
    axum::extract::State(sec): axum::extract::State<SecurityConfig>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let allowed = sec
            .allowed_origins
            .iter()
            .any(|prefix| origin == prefix || origin.starts_with(&format!("{}:", prefix)));
        if !allowed {
            return (StatusCode::FORBIDDEN, "Origin not allowed").into_response();
        }
    }

    if let Some(expected) = &sec.auth_token {
        let ok = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(|t| t.trim() == expected.as_str())
            .unwrap_or(false);
        if !ok {
            return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
        }
    }

    next.run(req).await
}

async fn serve_http(cli: Cli, service_stop: Option<CancellationToken>) {
    let sessions = SessionManager::new();
    let profiles = ProfileStore::new();

    let snapshot_path = std::env::var_os("REMOTE_CONSOLE_SNAPSHOT").map(std::path::PathBuf::from);
    let stop_flag_path = std::env::var_os("REMOTE_CONSOLE_STOP_FLAG").map(std::path::PathBuf::from);

    if let Some(ref snap_p) = snapshot_path {
        if snap_p.exists() {
            match sessions.restore_from_hot_reload_snapshot(snap_p).await {
                Ok(n) => info!(restored_sessions = n, "Restored sessions from hot-reload snapshot"),
                Err(e) => tracing::warn!(error = %e, "Failed to restore hot-reload snapshot"),
            }
        }
    }

    let ct = CancellationToken::new();
    let config = StreamableHttpServerConfig::default().with_cancellation_token(ct.clone());
    let sessions_for_service = sessions.clone();
    let profiles_for_service = profiles.clone();
    let sessions_for_shutdown = sessions.clone();
    let sessions_for_hot_reload = sessions.clone();

    let service: StreamableHttpService<ConsoleMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || {
                Ok(ConsoleMcpServer::new(
                    sessions_for_service.clone(),
                    profiles_for_service.clone(),
                ))
            },
            Default::default(),
            config,
        );

    let path = if cli.path.starts_with('/') {
        cli.path.clone()
    } else {
        format!("/{}", cli.path)
    };

    let sec = SecurityConfig {
        allowed_origins: cli
            .allowed_origins
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        auth_token: cli.auth_token.clone(),
    };

    let router = axum::Router::new()
        .route_service(&path, service)
        .merge(web::web_router(sessions, profiles))
        .layer(middleware::from_fn_with_state(sec, security_middleware));

    let listener = tokio::net::TcpListener::bind(cli.listen)
        .await
        .expect("Failed to bind TCP listener");

    info!(
        listen = %cli.listen,
        path = %path,
        auth_enabled = cli.auth_token.is_some(),
        "remote-console-mcp (rmcp StreamableHttpService) listening"
    );

    let hot_reload_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    if let Some(stop_flag) = stop_flag_path.clone() {
        let notify = hot_reload_notify.clone();
        tokio::spawn(async move {
            loop {
                if stop_flag.exists() {
                    notify.notify_waiters();
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        });
    }

    let hot_reload_notify_wait = hot_reload_notify.clone();
    let snap_for_shutdown = snapshot_path.clone();
    let ct_for_shutdown = ct.clone();
    let server_fut = axum::serve(listener, router).with_graceful_shutdown(async move {
        match service_stop {
            Some(stop) => stop.cancelled().await,
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        info!("Shutting down remote-console-mcp, flushing session archives...");
        let flushed = sessions_for_shutdown.flush_all_active_archives().await;
        info!(flushed_sessions = flushed, "Session archives flushed");
        ct.cancel();
    });

    tokio::select! {
        res = server_fut => {
            if let Err(e) = res {
                panic!("HTTP server error: {}", e);
            }
        }
        _ = hot_reload_notify_wait.notified() => {
            info!("Hot-reload stop signal received; exporting active sessions...");
            if let Some(ref snap_p) = snap_for_shutdown {
                match sessions_for_hot_reload.export_hot_reload_snapshot_and_close(snap_p).await {
                    Ok(n) => info!(exported_sessions = n, "Hot-reload snapshot exported"),
                    Err(e) => tracing::warn!(error = %e, "Failed to export hot-reload snapshot"),
                }
            }
            ct_for_shutdown.cancel();
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
    }
}

fn main() {
    let cli = Cli::parse();

    #[cfg(target_os = "windows")]
    if cli.service {
        win_service::run(cli);
        return;
    }

    init_tracing(None);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to build tokio runtime");

    rt.block_on(async move {
        if cli.stdio {
            info!("Starting remote-console-mcp in stdio mode");
            let sessions = SessionManager::new();
            let profiles = ProfileStore::new();
            let server = ConsoleMcpServer::new(sessions, profiles);
            let running = server
                .serve(stdio())
                .await
                .expect("Failed to start stdio MCP server");
            let _ = running.waiting().await;
            return;
        }
        if !cli.worker && !cli.no_hot_reload {
            hot_reload::run_supervisor(cli, None).await;
            return;
        }
        serve_http(cli, None).await;
    });
}

#[cfg(target_os = "windows")]
mod win_service {
    use super::*;
    use std::ffi::OsString;
    use std::sync::OnceLock;
    use std::time::Duration;
    use windows_service::define_windows_service;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{
        self, ServiceControlHandlerResult, ServiceStatusHandle,
    };
    use windows_service::service_dispatcher;

    const SERVICE_NAME: &str = "RemoteConsoleMcp";
    static CLI: OnceLock<Cli> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    fn service_status(state: ServiceState, controls: ServiceControlAccept) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: controls,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        }
    }

    fn service_main(_arguments: Vec<OsString>) {
        let stop = CancellationToken::new();
        let stop_for_handler = stop.clone();
        let status_handle: ServiceStatusHandle =
            service_control_handler::register(SERVICE_NAME, move |event| match event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    stop_for_handler.cancel();
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            })
            .expect("Failed to register service control handler");

        status_handle
            .set_service_status(service_status(
                ServiceState::Running,
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            ))
            .expect("Failed to set service status to Running");

        let cli = CLI.get().expect("CLI not set").clone();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to build tokio runtime");
        if !cli.worker && !cli.no_hot_reload {
            rt.block_on(hot_reload::run_supervisor(cli, Some(stop)));
        } else {
            rt.block_on(serve_http(cli, Some(stop)));
        }

        let _ = status_handle.set_service_status(service_status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
        ));
    }

    pub fn run(cli: Cli) {
        let log_path = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("service.log")))
            .unwrap_or_else(|| std::path::PathBuf::from("service.log"));
        init_tracing(Some(log_path));
        let _ = CLI.set(cli);
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .expect("Failed to start Windows service dispatcher");
    }
}

mod hot_reload {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};
    use tracing::warn;

    fn candidate_paths(self_exe: &Path) -> Vec<PathBuf> {
        let mut list = vec![self_exe.to_path_buf()];
        if let Some(dir) = self_exe.parent() {
            list.push(dir.join("remote-console-mcp.new.exe"));
            if let Some(target_dir) = dir.parent() {
                if let Some(repo_dir) = target_dir.parent() {
                    list.push(repo_dir.join("target_new").join("release").join("remote-console-mcp.exe"));
                }
            }
        }
        list
    }

    fn newest_candidate(self_exe: &Path) -> Option<(PathBuf, SystemTime, u64)> {
        let mut best: Option<(PathBuf, SystemTime, u64)> = None;
        for p in candidate_paths(self_exe) {
            if let Ok(meta) = std::fs::metadata(&p) {
                if meta.is_file() && meta.len() > 0 {
                    if let Ok(mtime) = meta.modified() {
                        let replace = match &best {
                            None => true,
                            Some((_, bm, _)) => mtime > *bm,
                        };
                        if replace {
                            best = Some((p, mtime, meta.len()));
                        }
                    }
                }
            }
        }
        best
    }

    fn cleanup_live_exes(dir: &Path, keep: Option<&Path>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with("remote-console-mcp.live.") && name.ends_with(".exe") {
                        if keep.map_or(true, |k| k != p.as_path()) {
                            let _ = std::fs::remove_file(&p);
                        }
                    }
                }
            }
        }
    }

    fn spawn_worker(
        live_exe: &Path,
        cli: &Cli,
        snapshot_path: &Path,
        stop_flag_path: &Path,
    ) -> std::io::Result<tokio::process::Child> {
        let mut cmd = tokio::process::Command::new(live_exe);
        cmd.arg("--worker")
            .arg("--listen")
            .arg(cli.listen.to_string())
            .arg("--path")
            .arg(&cli.path)
            .arg("--allowed-origins")
            .arg(&cli.allowed_origins)
            .env("REMOTE_CONSOLE_SNAPSHOT", snapshot_path)
            .env("REMOTE_CONSOLE_STOP_FLAG", stop_flag_path);
        if let Some(tok) = &cli.auth_token {
            cmd.arg("--auth-token").arg(tok);
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit());
        cmd.spawn()
    }

    pub async fn run_supervisor(cli: Cli, service_stop: Option<CancellationToken>) {
        let self_exe = std::env::current_exe().expect("Failed to locate current_exe");
        let exe_dir = self_exe
            .parent()
            .expect("Executable has no parent directory")
            .to_path_buf();
        cleanup_live_exes(&exe_dir, None);

        let handoff_dir = exe_dir.join("hot_reload_state");
        let _ = std::fs::create_dir_all(&handoff_dir);
        let snapshot_path = handoff_dir.join("snapshot.json");
        let _ = std::fs::remove_file(&snapshot_path);

        let mut seq: u64 = 1;
        let mut stop_flag_path = handoff_dir.join(format!("stop.{}.flag", seq));
        let _ = std::fs::remove_file(&stop_flag_path);

        let (init_src, mut current_mtime, mut current_len) =
            newest_candidate(&self_exe).unwrap_or((self_exe.clone(), SystemTime::UNIX_EPOCH, 0));
        let mut live_exe = exe_dir.join(format!("remote-console-mcp.live.{}.exe", seq));
        if let Err(e) = std::fs::copy(&init_src, &live_exe) {
            warn!(error = %e, "Hot-reload copy failed, falling back to direct serve_http");
            serve_http(cli, service_stop).await;
            return;
        }
        info!(source = %init_src.display(), live = %live_exe.display(), "Starting hot-reloadable worker");
        let mut child = match spawn_worker(&live_exe, &cli, &snapshot_path, &stop_flag_path) {
            Ok(c) => c,
            Err(e) => {
                warn!(error = %e, "Worker spawn failed, falling back to direct serve_http");
                serve_http(cli, service_stop).await;
                return;
            }
        };

        let mut pending: Option<(PathBuf, SystemTime, u64)> = None;
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = async {
                    match &service_stop {
                        Some(stop) => stop.cancelled().await,
                        None => {
                            let _ = tokio::signal::ctrl_c().await;
                        }
                    }
                } => {
                    info!("Supervisor shutting down worker...");
                    let _ = std::fs::write(&stop_flag_path, b"shutdown");
                    if tokio::time::timeout(Duration::from_secs(3), child.wait()).await.is_err() {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                    }
                    let _ = std::fs::remove_file(&stop_flag_path);
                    let _ = std::fs::remove_file(&snapshot_path);
                    cleanup_live_exes(&exe_dir, None);
                    break;
                }
                status = child.wait() => {
                    warn!(?status, "Worker exited unexpectedly; restarting in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let _ = std::fs::remove_file(&stop_flag_path);
                    match spawn_worker(&live_exe, &cli, &snapshot_path, &stop_flag_path) {
                        Ok(c) => child = c,
                        Err(e) => {
                            warn!(error = %e, "Worker respawn failed");
                            break;
                        }
                    }
                }
                _ = interval.tick() => {
                    if let Some((cand_path, cand_mtime, cand_len)) = newest_candidate(&self_exe) {
                        if cand_mtime > current_mtime {
                            match &pending {
                                Some((pp, pm, pl)) if *pp == cand_path && *pm == cand_mtime && *pl == cand_len => {
                                    seq += 1;
                                    let next_live = exe_dir.join(format!("remote-console-mcp.live.{}.exe", seq));
                                    if let Err(e) = std::fs::copy(&cand_path, &next_live) {
                                        warn!(error = %e, path = %cand_path.display(), "Failed to stage new worker binary");
                                        pending = None;
                                        continue;
                                    }
                                    info!(new_source = %cand_path.display(), "Detected newer binary; graceful hot-restarting worker...");
                                    let _ = std::fs::write(&stop_flag_path, b"reload");
                                    if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
                                        warn!("Worker did not exit in 5s during hot-reload; force killing");
                                        let _ = child.kill().await;
                                        let _ = child.wait().await;
                                    }
                                    let _ = std::fs::remove_file(&stop_flag_path);
                                    stop_flag_path = handoff_dir.join(format!("stop.{}.flag", seq));
                                    let _ = std::fs::remove_file(&stop_flag_path);

                                    match spawn_worker(&next_live, &cli, &snapshot_path, &stop_flag_path) {
                                        Ok(new_child) => {
                                            child = new_child;
                                            let old_live = live_exe;
                                            live_exe = next_live;
                                            current_mtime = cand_mtime;
                                            current_len = cand_len;
                                            let _ = std::fs::remove_file(&old_live);
                                            cleanup_live_exes(&exe_dir, Some(&live_exe));
                                            info!(live = %live_exe.display(), "Hot-restart complete");
                                        }
                                        Err(e) => {
                                            warn!(error = %e, "Failed to spawn new worker; keeping old binary");
                                            let _ = std::fs::remove_file(&next_live);
                                        }
                                    }
                                    pending = None;
                                }
                                _ => {
                                    pending = Some((cand_path, cand_mtime, cand_len));
                                }
                            }
                        } else if cand_len != current_len && cand_mtime == current_mtime {
                            pending = Some((cand_path, cand_mtime, cand_len));
                        }
                    }
                }
            }
        }
    }
}
