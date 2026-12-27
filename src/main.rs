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

    let ct = CancellationToken::new();
    let config = StreamableHttpServerConfig::default().with_cancellation_token(ct.clone());
    let sessions_for_service = sessions.clone();
    let profiles_for_service = profiles.clone();
    let sessions_for_shutdown = sessions.clone();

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

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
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
        })
        .await
        .expect("HTTP server error");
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
        rt.block_on(serve_http(cli, Some(stop)));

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
