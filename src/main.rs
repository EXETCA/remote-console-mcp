mod backends;
mod mcp;
mod profiles;
mod session;
mod web;

use std::net::SocketAddr;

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

use crate::mcp::ConsoleMcpServer;
use crate::profiles::ProfileStore;
use crate::session::SessionManager;

#[derive(Parser, Debug)]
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
}

#[derive(Clone)]
struct SecurityConfig {
    allowed_origins: Vec<String>,
    auth_token: Option<String>,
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

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let sessions = SessionManager::new();
    let profiles = ProfileStore::new();

    if cli.stdio {
        info!("Starting remote-console-mcp in stdio mode");
        let server = ConsoleMcpServer::new(sessions, profiles);
        let running = server
            .serve(stdio())
            .await
            .expect("Failed to start stdio MCP server");
        let _ = running.waiting().await;
        return;
    }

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
            let _ = tokio::signal::ctrl_c().await;
            info!("Shutting down remote-console-mcp, flushing session archives...");
            let flushed = sessions_for_shutdown.flush_all_active_archives().await;
            info!(flushed_sessions = flushed, "Session archives flushed");
            ct.cancel();
        })
        .await
        .expect("HTTP server error");
}
