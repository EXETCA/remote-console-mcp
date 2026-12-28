use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde::Deserialize;
use serde_json::json;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use crate::mcp::{append_nl, connect_from_profile, decode_hex};
use crate::profiles::{DeviceProfile, ProfileStore};
use crate::session::SessionManager;

#[derive(Clone)]
pub struct WebState {
    pub sessions: Arc<SessionManager>,
    pub profiles: Arc<ProfileStore>,
}

#[derive(Debug, Deserialize)]
pub struct HumanSendRequest {
    pub data: String,
    pub append_newline: Option<bool>,
    pub newline_style: Option<String>,
    pub is_hex: Option<bool>,
    pub encoding: Option<String>,
    pub wait_ms: Option<u64>,
    pub return_screen: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct HumanReadRequest {
    pub timeout_ms: Option<u64>,
}

pub fn web_router(sessions: Arc<SessionManager>, profiles: Arc<ProfileStore>) -> axum::Router {
    let state = WebState { sessions, profiles };
    axum::Router::new()
        .route("/", get(index_html))
        .route("/ui", get(index_html))
        .route("/api/sessions", get(api_list_sessions))
        .route("/api/sessions/connect", post(api_connect_direct))
        .route("/api/sessions/{id}/history", get(api_session_history))
        .route("/api/sessions/{id}/events", get(api_session_events))
        .route("/api/sessions/{id}/spectator", get(api_session_spectator))
        .route("/api/sessions/{id}/send", post(api_session_send))
        .route("/api/sessions/{id}/read", post(api_session_read))
        .route("/api/sessions/{id}/close", post(api_session_close))
        .route("/api/sessions/{id}/ingest", post(api_session_ingest))
        .route("/api/sessions/{id}/export", get(api_export_session))
        .route("/api/sessions/{id}/fs/list", get(api_fs_list))
        .route("/api/sessions/{id}/fs/file", get(api_fs_read).post(api_fs_write))
        .route("/api/sessions/{id}/tmux", get(api_tmux_list))
        .route("/api/sessions/{id}/tmux/new", post(api_tmux_new))
        .route("/api/sessions/{id}/tmux/capture", get(api_tmux_capture))
        .route("/api/sessions/{id}/tmux/send", post(api_tmux_send))
        .route("/api/sessions/{id}/tmux/kill", post(api_tmux_kill))
        .route("/api/sessions/{id}/tmux/attach", post(api_tmux_attach))
        .route("/api/sessions/{id}/screen", get(api_session_screen))
        .route("/api/sessions/{id}/screen/events", get(api_session_screen_events))
        .route("/api/sessions/{id}/terminal/ws", get(api_terminal_ws))
        .route("/vendor/xterm.min.css", get(vendor_xterm_css))
        .route("/vendor/xterm.min.js", get(vendor_xterm_js))
        .route("/vendor/addon-fit.min.js", get(vendor_addon_fit_js))
        .route("/api/archives", get(api_list_archives))
        .route("/api/archives/search", get(api_search_archives))
        .route("/api/archives/{archive_id}", get(api_read_archive))
        .route("/api/archives/{archive_id}/export", get(api_export_archive))
        .route("/api/profiles", get(api_list_profiles).post(api_save_profile))
        .route("/api/profiles/import-ssh", post(api_import_ssh_profiles))
        .route("/api/profiles/{name}", delete(api_delete_profile))
        .route("/api/profiles/{name}/connect", post(api_connect_profile))
        .route("/api/ssh-config", get(api_list_ssh_config))
        .route("/api/serial-ports", get(api_list_serial_ports))
        .route("/api/watchers", get(api_list_watchers).post(api_add_watcher))
        .route("/api/watchers/{id}", delete(api_delete_watcher))
        .route("/api/alerts", get(api_list_alerts))
        .with_state(state)
}

async fn index_html() -> Html<&'static str> {
    Html(include_str!("ui.html"))
}

async fn vendor_xterm_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("vendor/xterm.min.css"),
    )
        .into_response()
}

async fn vendor_xterm_js() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        include_str!("vendor/xterm.min.js"),
    )
        .into_response()
}

async fn vendor_addon_fit_js() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        include_str!("vendor/addon-fit.min.js"),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct TerminalWsQuery {
    cols: Option<u32>,
    rows: Option<u32>,
}

async fn api_terminal_ws(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Query(q): Query<TerminalWsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let cols = q.cols.unwrap_or(120).clamp(20, 500);
    let rows = q.rows.unwrap_or(36).clamp(5, 200);
    ws.on_upgrade(move |socket| handle_terminal_ws(st, id, cols, rows, socket))
}

fn parse_ws_resize(text: &str) -> Option<(u32, u32)> {
    if !text.starts_with("{\"type\":\"resize\"") {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let cols = v.get("cols")?.as_u64()? as u32;
    let rows = v.get("rows")?.as_u64()? as u32;
    Some((cols.clamp(20, 500), rows.clamp(5, 200)))
}

async fn handle_terminal_ws(
    st: WebState,
    id: String,
    cols: u32,
    rows: u32,
    mut socket: WebSocket,
) {
    // 1. If this is a TMUX session, open a dedicated PTY channel (`tmux attach-session`)
    if let Ok(mut pty) = st.sessions.open_tmux_pty_stream(&id, cols, rows).await {
        loop {
            tokio::select! {
                maybe_out = pty.output_rx.recv() => {
                    match maybe_out {
                        Some(bytes) => {
                            if socket.send(Message::Binary(bytes.into())).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                maybe_ws = socket.recv() => {
                    match maybe_ws {
                        Some(Ok(Message::Binary(b))) => {
                            if pty.input_tx.send(b.to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Text(t))) => {
                            if let Some((c, r)) = parse_ws_resize(t.as_str()) {
                                let _ = pty.resize_tx.send((c, r)).await;
                            } else if pty.input_tx.send(t.as_bytes().to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                        _ => {}
                    }
                }
            }
        }
        let _ = pty.close_tx.send(());
        return;
    }

    // 2. Otherwise (raw SSH / Serial / Telnet), attach to the original session's spectator stream + send()
    let sess_arc = match st.sessions.get(&id).await {
        Ok(s) => s,
        Err(e) => {
            let _ = socket
                .send(Message::Text(format!("\r\n[Session error: {}]\r\n", e).into()))
                .await;
            return;
        }
    };
    let (snapshot, mut rx) = match st.sessions.subscribe_spectator(&id).await {
        Ok(res) => res,
        Err(e) => {
            let _ = socket
                .send(Message::Text(format!("\r\n[Spectator error: {}]\r\n", e).into()))
                .await;
            return;
        }
    };
    if !snapshot.is_empty()
        && socket
            .send(Message::Binary(snapshot.into_bytes().into()))
            .await
            .is_err()
    {
        return;
    }

    let mut line_buf = String::new();
    loop {
        tokio::select! {
            recv_res = rx.recv() => {
                match recv_res {
                    Ok(chunk) => {
                        if !chunk.is_empty()
                            && socket
                                .send(Message::Binary(chunk.into_bytes().into()))
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            maybe_ws = socket.recv() => {
                match maybe_ws {
                    Some(Ok(Message::Binary(b))) => {
                        let bytes = b.to_vec();
                        let mut guard = sess_arc.lock().await;
                        if guard.send(&bytes).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(t))) => {
                        let s = t.as_str();
                        if parse_ws_resize(s).is_some() {
                            continue;
                        }
                        let bytes = s.as_bytes().to_vec();
                        {
                            let mut guard = sess_arc.lock().await;
                            if guard.send(&bytes).await.is_err() {
                                break;
                            }
                        }
                        for ch in s.chars() {
                            if ch == '\r' || ch == '\n' {
                                let cmd_line = std::mem::take(&mut line_buf);
                                if !cmd_line.trim().is_empty() {
                                    st.sessions
                                        .record_event_raw(
                                            &id,
                                            "human",
                                            "in",
                                            "human_send",
                                            cmd_line.clone(),
                                            cmd_line.len(),
                                            Some(cmd_line.as_bytes()),
                                        )
                                        .await;
                                }
                            } else if ch == '\x7f' || ch == '\x08' {
                                line_buf.pop();
                            } else if !ch.is_control() {
                                line_buf.push(ch);
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }
}

async fn api_list_sessions(State(st): State<WebState>) -> Json<serde_json::Value> {
    let active = st.sessions.list().await;
    let closed = st.sessions.list_closed().await;
    Json(json!({
        "active": active,
        "closed": closed
    }))
}

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    pub after_id: Option<u64>,
    pub limit: Option<usize>,
}

async fn api_session_history(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Query(q): Query<HistoryQuery>,
) -> Response {
    match st.sessions.get_history_since(&id, q.after_id, q.limit).await {
        Ok(hist) => Json(hist).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_session_events(
    State(st): State<WebState>,
    Path(id): Path<String>,
) -> Response {
    let rx = match st.sessions.subscribe(&id).await {
        Ok(rx) => rx,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };

    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(ev) => {
            let data = serde_json::to_string(&ev).unwrap_or_default();
            Some(Ok::<Event, Infallible>(
                Event::default().event("session_event").data(data),
            ))
        }
        Err(_) => None,
    });

    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
        )
        .into_response()
}

async fn api_session_spectator(
    State(st): State<WebState>,
    Path(id): Path<String>,
) -> Response {
    let (snapshot, rx) = match st.sessions.subscribe_spectator(&id).await {
        Ok(res) => res,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };

    let init_stream = tokio_stream::once(Ok::<Event, Infallible>(
        Event::default()
            .event("spectator_init")
            .data(json!({ "text": snapshot }).to_string()),
    ));
    let live_stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(chunk) => Some(Ok::<Event, Infallible>(
            Event::default()
                .event("spectator_chunk")
                .data(json!({ "text": chunk }).to_string()),
        )),
        Err(_) => None,
    });

    Sse::new(tokio_stream::StreamExt::chain(init_stream, live_stream))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
        )
        .into_response()
}

async fn api_session_send(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Json(req): Json<HumanSendRequest>,
) -> Response {
    let sessions = &st.sessions;
    let sess_arc = match sessions.get(&id).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };

    let is_hex = req.is_hex.unwrap_or(false);
    let (bytes, display) = if is_hex {
        match decode_hex(&req.data) {
            Ok(b) => (b, format!("[HEX] {}", req.data.trim())),
            Err(e) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
            }
        }
    } else {
        let mut b = encode_text_with_label(&req.data, req.encoding.as_deref());
        if req.append_newline.unwrap_or(true) {
            append_nl(&mut b, req.newline_style.as_deref());
        }
        (b, req.data)
    };

    let len = bytes.len();
    sessions
        .record_event_raw(&id, "human", "in", "human_send", display, len, Some(&bytes))
        .await;

    let mut guard = sess_arc.lock().await;
    if let Err(e) = guard.send(&bytes).await {
        drop(guard);
        sessions
            .record_event(&id, "human", "info", "error", &e, 0)
            .await;
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response();
    }

    let wait_ms = req
        .wait_ms
        .unwrap_or(if req.return_screen.unwrap_or(false) { 0 } else { 400 });
    let mut output = String::new();
    if wait_ms > 0 {
        let res = guard.read(wait_ms).await;
        drop(guard);
        match res {
            Ok(out_bytes) => {
                output = String::from_utf8_lossy(&out_bytes).into_owned();
                if !output.is_empty() {
                    sessions
                        .record_event_raw(
                            &id,
                            "human",
                            "out",
                            "human_read",
                            output.clone(),
                            out_bytes.len(),
                            Some(&out_bytes),
                        )
                        .await;
                }
            }
            Err(e) => {
                sessions
                    .record_event(&id, "human", "info", "error", &e, 0)
                    .await;
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e })))
                    .into_response();
            }
        }
    } else {
        drop(guard);
    }

    let mut screen_opt: Option<String> = None;
    if req.return_screen.unwrap_or(false) {
        tokio::time::sleep(Duration::from_millis(35)).await;
        let mut g = sess_arc.lock().await;
        if let Ok(Some(s)) = g.snapshot_screen().await {
            screen_opt = Some(s);
        }
    }

    let mut body = json!({
        "session_id": id,
        "bytes_sent": len,
        "output": output
    });
    if let Some(screen) = screen_opt {
        body["screen"] = json!(screen);
    }
    Json(body).into_response()
}

async fn api_session_read(
    State(st): State<WebState>,
    Path(id): Path<String>,
    req: Option<Json<HumanReadRequest>>,
) -> Response {
    let sessions = &st.sessions;
    let sess_arc = match sessions.get(&id).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };

    let timeout_ms = req.and_then(|r| r.timeout_ms).unwrap_or(200);
    let mut guard = sess_arc.lock().await;
    match guard.read(timeout_ms).await {
        Ok(bytes) => {
            drop(guard);
            let output = String::from_utf8_lossy(&bytes).into_owned();
            if !output.is_empty() {
                sessions
                    .record_event_raw(
                        &id,
                        "human",
                        "out",
                        "human_read",
                        output.clone(),
                        bytes.len(),
                        Some(&bytes),
                    )
                    .await;
            }
            Json(json!({
                "session_id": id,
                "output": output
            }))
            .into_response()
        }
        Err(e) => {
            drop(guard);
            sessions
                .record_event(&id, "human", "info", "error", &e, 0)
                .await;
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_session_close(
    State(st): State<WebState>,
    Path(id): Path<String>,
) -> Response {
    match st.sessions.remove_and_close_with_actor(&id, "human").await {
        Ok(()) => Json(json!({
            "session_id": id,
            "status": "closed"
        }))
        .into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct ArchiveReadQuery {
    pub offset: Option<usize>,
    pub limit: Option<usize>,
    pub actor: Option<String>,
}

async fn api_list_archives(State(st): State<WebState>) -> Json<serde_json::Value> {
    let archives = st.sessions.list_archives(None).await;
    Json(json!({ "archives": archives }))
}

async fn api_read_archive(
    State(st): State<WebState>,
    Path(archive_id): Path<String>,
    Query(q): Query<ArchiveReadQuery>,
) -> Response {
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    match st
        .sessions
        .read_archive_in_memory(&archive_id, offset, limit, q.actor.as_deref())
        .await
    {
        Ok((meta, events, total_matching)) => Json(json!({
            "archive": meta,
            "offset": offset,
            "limit": limit,
            "total_matching": total_matching,
            "events": events
        }))
        .into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct ArchiveSearchQuery {
    pub q: String,
    pub archive_id: Option<String>,
    pub session_id: Option<String>,
    pub context: Option<usize>,
    pub limit: Option<usize>,
    pub regex: Option<bool>,
}

async fn api_search_archives(
    State(st): State<WebState>,
    Query(q): Query<ArchiveSearchQuery>,
) -> Response {
    match st
        .sessions
        .search_archives_in_memory(
            &q.q,
            q.archive_id.as_deref(),
            q.session_id.as_deref(),
            q.context.unwrap_or(2),
            q.limit.unwrap_or(20),
            q.regex.unwrap_or(false),
        )
        .await
    {
        Ok(hits) => Json(json!({
            "query": q.q,
            "hit_count": hits.len(),
            "hits": hits
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct IngestJsonRequest {
    pub data: String,
    pub is_hex: Option<bool>,
    pub source: Option<String>,
    pub auto_create: Option<bool>,
}

async fn api_session_ingest(
    State(st): State<WebState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let sessions = &st.sessions;
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("application/json"));

    let (bytes, source, auto_create) = if is_json {
        let req: IngestJsonRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("Invalid JSON: {}", e) })),
                )
                    .into_response();
            }
        };
        let bytes = if req.is_hex.unwrap_or(false) {
            match decode_hex(&req.data) {
                Ok(b) => b,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
                }
            }
        } else {
            req.data.into_bytes()
        };
        (bytes, req.source, req.auto_create.unwrap_or(true))
    } else {
        let src = headers
            .get("x-ingest-source")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        (body.to_vec(), src, true)
    };

    match sessions
        .push_ingest_data(&id, &bytes, source.as_deref(), auto_create)
        .await
    {
        Ok(len) => Json(json!({
            "session_id": id,
            "bytes_ingested": len,
            "status": "ok"
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_export_session(State(st): State<WebState>, Path(id): Path<String>) -> Response {
    match st.sessions.export_session_log(&id).await {
        Ok(text) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{}.log\"", id),
                ),
            ],
            text,
        )
            .into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_export_archive(
    State(st): State<WebState>,
    Path(archive_id): Path<String>,
) -> Response {
    match st.sessions.export_archive_log(&archive_id).await {
        Ok(text) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{}.log\"", archive_id),
                ),
            ],
            text,
        )
            .into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_profiles(State(st): State<WebState>) -> Json<serde_json::Value> {
    let list = st.profiles.list().await;
    Json(json!({ "profiles": list }))
}

async fn api_save_profile(
    State(st): State<WebState>,
    Json(profile): Json<DeviceProfile>,
) -> Response {
    match st.profiles.upsert(profile).await {
        Ok(saved) => Json(json!({ "profile": saved })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_profile(State(st): State<WebState>, Path(name): Path<String>) -> Response {
    match st.profiles.delete(&name).await {
        Ok(()) => Json(json!({ "status": "deleted" })).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct DirectConnectRequest {
    pub session_type: String,
    pub session_name: Option<String>,
    pub save_profile_name: Option<String>,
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

async fn api_connect_direct(
    State(st): State<WebState>,
    Json(req): Json<DirectConnectRequest>,
) -> Response {
    let profile_name = req
        .save_profile_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let profile = DeviceProfile {
        name: profile_name.clone().unwrap_or_else(|| "direct-login".to_string()),
        session_type: req.session_type,
        description: req.description,
        host: req.host,
        port: req.port,
        user: req.user,
        password: req.password,
        private_key_path: req.private_key_path,
        path: req.path,
        baud: req.baud,
        data_bits: req.data_bits,
        parity: req.parity,
        stop_bits: req.stop_bits,
        flow_control: req.flow_control,
        command: req.command,
        args: req.args,
        cwd: req.cwd,
        source_label: req.source_label,
    };

    if profile_name.is_some() {
        if let Err(e) = st.profiles.upsert(profile.clone()).await {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }

    match connect_from_profile(&st.sessions, &profile, req.session_name).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct ConnectProfileRequest {
    pub session_name: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SshConfigHost {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub private_key_path: Option<String>,
}

fn user_home_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
}

fn expand_tilde(raw: &str, home: Option<&std::path::Path>) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some(h) = home {
        if trimmed == "~" {
            return h.to_string_lossy().to_string();
        }
        if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
            return h.join(rest).to_string_lossy().to_string();
        }
    }
    trimmed.to_string()
}

fn find_ssh_config_path() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("MCP_SSH_CONFIG_PATH") {
        let pb = std::path::PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Some(h) = user_home_dir() {
        let pb = h.join(".ssh").join("config");
        if pb.is_file() {
            return Some(pb);
        }
    }
    // Windows Service (LocalSystem) fallback: scan C:\Users\<user>\.ssh\config
    if let Ok(entries) = std::fs::read_dir(r"C:\Users") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if matches!(s.as_ref(), "Public" | "Default" | "Default User" | "All Users") {
                continue;
            }
            let pb = entry.path().join(".ssh").join("config");
            if pb.is_file() {
                return Some(pb);
            }
        }
    }
    None
}

fn parse_ssh_config_hosts() -> (Option<String>, Vec<SshConfigHost>) {
    let Some(cfg_path) = find_ssh_config_path() else {
        return (None, Vec::new());
    };
    let home = cfg_path
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
        .or_else(user_home_dir);
    let path_str = Some(cfg_path.to_string_lossy().to_string());
    let Ok(content) = std::fs::read_to_string(&cfg_path) else {
        return (path_str, Vec::new());
    };

    #[derive(Default)]
    struct Block {
        aliases: Vec<String>,
        hostname: Option<String>,
        port: Option<u16>,
        user: Option<String>,
        identity_file: Option<String>,
    }

    let mut blocks: Vec<Block> = Vec::new();
    let mut cur: Option<Block> = None;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = parts.next().unwrap_or("").trim().trim_start_matches('=').trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }

        if key == "host" {
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            let aliases = val
                .split_whitespace()
                .map(|s| s.to_string())
                .collect::<Vec<_>>();
            cur = Some(Block {
                aliases,
                ..Default::default()
            });
        } else if let Some(b) = cur.as_mut() {
            match key.as_str() {
                "hostname" => b.hostname = Some(val.trim_matches('"').to_string()),
                "port" => b.port = val.parse::<u16>().ok(),
                "user" => b.user = Some(val.trim_matches('"').to_string()),
                "identityfile" => {
                    if b.identity_file.is_none() {
                        b.identity_file = Some(expand_tilde(val, home.as_deref()));
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(b) = cur.take() {
        blocks.push(b);
    }

    let mut out = Vec::new();
    for b in blocks {
        for alias in &b.aliases {
            if alias.contains('*') || alias.contains('?') || alias.starts_with('!') {
                continue;
            }
            out.push(SshConfigHost {
                name: alias.clone(),
                host: b.hostname.clone().unwrap_or_else(|| alias.clone()),
                port: b.port.unwrap_or(22),
                user: b.user.clone(),
                private_key_path: b.identity_file.clone(),
            });
        }
    }
    (path_str, out)
}

async fn api_list_serial_ports() -> Json<serde_json::Value> {
    let mut items = Vec::new();
    if let Ok(available) = serialport::available_ports() {
        for p in available {
            let desc = match p.port_type {
                serialport::SerialPortType::UsbPort(info) => {
                    let prod = info.product.unwrap_or_default();
                    let mfg = info.manufacturer.unwrap_or_default();
                    let label_part = [mfg, prod]
                        .into_iter()
                        .filter(|s| !s.trim().is_empty())
                        .collect::<Vec<_>>()
                        .join(" ");
                    if label_part.is_empty() {
                        format!("{} (USB {:04x}:{:04x})", p.port_name, info.vid, info.pid)
                    } else {
                        format!("{} ({})", p.port_name, label_part)
                    }
                }
                serialport::SerialPortType::BluetoothPort => {
                    format!("{} (Bluetooth)", p.port_name)
                }
                serialport::SerialPortType::PciPort => format!("{} (PCI)", p.port_name),
                serialport::SerialPortType::Unknown => p.port_name.clone(),
            };
            items.push(json!({ "port": p.port_name, "label": desc }));
        }
    }
    if items.is_empty() {
        for port in crate::backends::serial::list_serial_ports() {
            items.push(json!({ "port": port, "label": port }));
        }
    }
    Json(json!({ "ports": items }))
}

async fn api_list_ssh_config() -> Json<serde_json::Value> {
    let (path, hosts) = parse_ssh_config_hosts();
    Json(json!({
        "path": path,
        "hosts": hosts,
    }))
}

async fn api_import_ssh_profiles(State(st): State<WebState>) -> Response {
    let (path, hosts) = parse_ssh_config_hosts();
    let mut imported = 0usize;
    let mut names = Vec::new();
    for h in hosts {
        let existing_pw = st.profiles.get(&h.name).await.and_then(|p| p.password);
        let profile = DeviceProfile {
            name: h.name.clone(),
            session_type: "ssh".to_string(),
            description: Some("Imported from .ssh/config".to_string()),
            host: Some(h.host),
            port: Some(h.port),
            user: h.user,
            password: existing_pw,
            private_key_path: h.private_key_path,
            path: None,
            baud: None,
            data_bits: None,
            parity: None,
            stop_bits: None,
            flow_control: None,
            command: None,
            args: None,
            cwd: None,
            source_label: None,
        };
        if let Err(e) = st.profiles.upsert(profile).await {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
        imported += 1;
        names.push(h.name);
    }
    Json(json!({
        "path": path,
        "imported": imported,
        "names": names,
    }))
    .into_response()
}

async fn api_connect_profile(
    State(st): State<WebState>,
    Path(name): Path<String>,
    req: Option<Json<ConnectProfileRequest>>,
) -> Response {
    let Some(profile) = st.profiles.get(&name).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Unknown profile: '{}'", name) })),
        )
            .into_response();
    };
    let sname = req.and_then(|r| r.session_name.clone());
    match connect_from_profile(&st.sessions, &profile, sname).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct WatcherAddRequest {
    pub pattern: String,
    pub is_regex: Option<bool>,
    pub auto_flush: Option<bool>,
    pub session_id: Option<String>,
}

async fn api_list_watchers(State(st): State<WebState>) -> Json<serde_json::Value> {
    let watchers = st.sessions.list_watchers().await;
    Json(json!({ "watchers": watchers }))
}

async fn api_add_watcher(
    State(st): State<WebState>,
    Json(req): Json<WatcherAddRequest>,
) -> Response {
    match st
        .sessions
        .add_watcher(
            req.pattern,
            req.is_regex.unwrap_or(false),
            req.auto_flush.unwrap_or(false),
            req.session_id,
        )
        .await
    {
        Ok(rule) => Json(json!({ "watcher": rule })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_watcher(State(st): State<WebState>, Path(id): Path<String>) -> Response {
    match st.sessions.remove_watcher(&id).await {
        Ok(()) => Json(json!({ "status": "deleted" })).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_alerts(State(st): State<WebState>) -> Json<serde_json::Value> {
    let alerts = st.sessions.list_alerts(50).await;
    Json(json!({ "alerts": alerts }))
}

#[derive(Debug, Deserialize)]
pub struct FsPathQuery {
    pub path: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct FsWriteRequest {
    pub path: String,
    pub content: String,
}

async fn api_fs_list(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Query(q): Query<FsPathQuery>,
) -> Response {
    let sess_arc = match st.sessions.get(&id).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let path = q.path.unwrap_or_default();
    let mut guard = sess_arc.lock().await;
    match guard.fs_list(&path).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_fs_read(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Query(q): Query<FsPathQuery>,
) -> Response {
    let Some(path) = q.path.filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Missing 'path' query parameter" })),
        )
            .into_response();
    };
    let sess_arc = match st.sessions.get(&id).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let mut guard = sess_arc.lock().await;
    match guard.download_file(&path).await {
        Ok(bytes) => {
            let total_size = bytes.len();
            let truncated = total_size > 512 * 1024;
            let slice = if truncated {
                &bytes[..512 * 1024]
            } else {
                &bytes[..]
            };
            let is_binary = slice.contains(&0);
            let content = if is_binary {
                "[Binary file preview omitted]".to_string()
            } else {
                String::from_utf8_lossy(slice).into_owned()
            };
            Json(json!({
                "path": path,
                "size": total_size,
                "truncated": truncated,
                "is_binary": is_binary,
                "content": content
            }))
            .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_fs_write(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Json(req): Json<FsWriteRequest>,
) -> Response {
    let sess_arc = match st.sessions.get(&id).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let data = req.content.into_bytes();
    let mut guard = sess_arc.lock().await;
    match guard.upload_file(&req.path, &data).await {
        Ok(len) => {
            drop(guard);
            st.sessions
                .record_event(
                    &id,
                    "human",
                    "info",
                    "fs_write",
                    format!("Saved remote file '{}' ({} bytes)", req.path, len),
                    len,
                )
                .await;
            Json(json!({
                "path": req.path,
                "bytes_written": len,
                "status": "ok"
            }))
            .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

fn encode_text_with_label(text: &str, label: Option<&str>) -> Vec<u8> {
    let Some(label) = label else {
        return text.as_bytes().to_vec();
    };
    let enc = encoding_rs::Encoding::for_label(label.trim().as_bytes())
        .unwrap_or(encoding_rs::UTF_8);
    if enc == encoding_rs::UTF_8 {
        return text.as_bytes().to_vec();
    }
    let (cow, _, _) = enc.encode(text);
    cow.into_owned()
}

fn validate_tmux_target_web(s: &str) -> Result<String, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Invalid tmux target".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.' | '%'))
    {
        return Err("tmux target contains unsupported characters".to_string());
    }
    Ok(trimmed.to_string())
}

fn strip_ansi_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    for nc in chars.by_ref() {
                        if nc == '\x07' {
                            break;
                        }
                    }
                }
                Some('(' | ')' | '*' | '+') => {
                    chars.next();
                    let _ = chars.next();
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

async fn run_tmux_cmd_web(st: &WebState, id: &str, cmd: &str, marker: Option<&str>, timeout_ms: u64) -> Result<String, String> {
    let sess_arc = st.sessions.get(id).await?;
    let mut guard = sess_arc.lock().await;
    guard.send(cmd.as_bytes()).await?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    let mut acc = String::new();
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        let step = rem.min(std::time::Duration::from_millis(200)).as_millis() as u64;
        if let Ok(bytes) = guard.read(step.max(50)).await {
            if !bytes.is_empty() {
                acc.push_str(&String::from_utf8_lossy(&bytes));
                if let Some(m) = marker {
                    let clean = strip_ansi_simple(&acc);
                    if clean.lines().any(|l| {
                        let t = l.trim();
                        (t == m || t.ends_with(m)) && !t.contains("printf")
                    }) {
                        break;
                    }
                }
            }
        }
        if marker.is_none() && !acc.is_empty() && tokio::time::Instant::now() + std::time::Duration::from_millis(150) >= deadline {
            break;
        }
    }
    Ok(strip_ansi_simple(&acc))
}

async fn api_tmux_list(State(st): State<WebState>, Path(id): Path<String>) -> Response {
    let owned = st.sessions.list_owned_tmux_sessions(&id).await;
    let cmd = concat!(
        "if command -v tmux >/dev/null 2>&1; then ",
        "printf '__TMUX_AVAIL__|1\\n'; ",
        "tmux ls -F \"__TS__|#{session_name}|#{session_windows}|#{session_attached}\" 2>/dev/null || true; ",
        "tmux list-panes -a -F \"__TP__|#{session_name}|#{window_index}|#{window_name}|#{pane_index}|#{pane_id}|#{pane_active}|#{pane_current_command}|#{alternate_on}\" 2>/dev/null || true; ",
        "else printf '__TMUX_AVAIL__|0\\n'; fi; ",
        "printf '__TMUX_DONE__\\n'\n"
    );
    match run_tmux_cmd_web(&st, &id, cmd, Some("__TMUX_DONE__"), 2500).await {
        Ok(raw) => {
            let mut tmux_available = false;
            let mut saw_avail_marker = false;
            let mut sessions = Vec::new();
            let mut windows = Vec::new();
            let mut panes = Vec::new();
            for line in raw.lines() {
                let l = line.trim();
                if l.contains("#{session_name}") || l.contains("tmux ls") || l.contains("tmux list-panes") || l.contains("printf ") || l.contains("command -v") {
                    continue;
                }
                if let Some(av) = l.strip_prefix("__TMUX_AVAIL__|") {
                    saw_avail_marker = true;
                    tmux_available = av.trim() == "1";
                } else if let Some(rest) = l.strip_prefix("__TS__|") {
                    let p: Vec<&str> = rest.split('|').collect();
                    if p.len() >= 3 && !p[0].is_empty() && !p[0].starts_with("_mcp_v_") {
                        let name = p[0].to_string();
                        if !sessions.iter().any(|s: &serde_json::Value| s["name"] == name) {
                            sessions.push(json!({
                                "name": name,
                                "windows": p[1].parse::<u32>().unwrap_or(1),
                                "attached": p[2] != "0",
                                "owned": owned.contains(&name),
                            }));
                        }
                    }
                } else if let Some(rest) = l.strip_prefix("__TP__|") {
                    let p: Vec<&str> = rest.split('|').collect();
                    if p.len() >= 7 && !p[0].is_empty() && !p[0].starts_with("_mcp_v_") {
                        let sess_name = p[0];
                        let win_idx = p[1];
                        let win_name = p[2];
                        let pane_idx = p[3];
                        let pane_id = p[4];
                        let active = p[5] == "1";
                        let command = p[6];
                        let alternate_on = p.get(7).copied() == Some("1");
                        let win_target = format!("{}:{}", sess_name, win_idx);
                        let pane_target = format!("{}:{}.{}", sess_name, win_idx, pane_idx);
                        if !windows.iter().any(|w: &serde_json::Value| w["target"] == win_target) {
                            windows.push(json!({
                                "session": sess_name,
                                "index": win_idx,
                                "name": win_name,
                                "active": active,
                                "command": command,
                                "alternate_on": alternate_on,
                                "target": win_target,
                            }));
                        }
                        if !panes.iter().any(|pn: &serde_json::Value| pn["pane_id"] == pane_id) {
                            panes.push(json!({
                                "session": sess_name,
                                "window_index": win_idx,
                                "window_name": win_name,
                                "pane_index": pane_idx,
                                "pane_id": pane_id,
                                "active": active,
                                "command": command,
                                "alternate_on": alternate_on,
                                "target": pane_target,
                            }));
                        }
                    }
                }
            }
            if sessions.is_empty() && !windows.is_empty() {
                let mut seen = std::collections::HashSet::new();
                for w in &windows {
                    if let Some(sname) = w["session"].as_str() {
                        if seen.insert(sname.to_string()) {
                            let cnt = windows.iter().filter(|x| x["session"] == sname).count() as u32;
                            sessions.push(json!({
                                "name": sname,
                                "windows": cnt,
                                "attached": false,
                                "owned": owned.contains(&sname.to_string()),
                            }));
                        }
                    }
                }
            }
            if !saw_avail_marker && (!sessions.is_empty() || !windows.is_empty() || !panes.is_empty()) {
                tmux_available = true;
            }
            Json(json!({ "tmux_available": tmux_available, "sessions": sessions, "windows": windows, "panes": panes })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct WebTmuxNewReq {
    tmux_session: Option<String>,
    pane_name: String,
    command: Option<String>,
}

async fn api_tmux_new(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Json(req): Json<WebTmuxNewReq>,
) -> Response {
    let sess_name = match validate_tmux_target_web(req.tmux_session.as_deref().unwrap_or("mcp")) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let pane_name = match validate_tmux_target_web(&req.pane_name) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let init_cmd = req
        .command
        .as_deref()
        .map(|c| format!(" '{}'", c.replace('\'', "'\\''")))
        .unwrap_or_default();
    let cmd = format!(
        "if tmux has-session -t {s} 2>/dev/null; then tmux new-window -d -t {s} -n {w}{c}; else tmux new-session -d -s {s} -n {w}{c}; fi; printf '__TMUX_READY__\\n'\n",
        s = sess_name,
        w = pane_name,
        c = init_cmd
    );
    match run_tmux_cmd_web(&st, &id, &cmd, Some("__TMUX_READY__"), 1500).await {
        Ok(_) => {
            st.sessions.track_tmux_session(&id, &sess_name).await;
            Json(json!({ "status": "ok", "target": format!("{}:{}", sess_name, pane_name) })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct WebTmuxCaptureQuery {
    target: String,
    lines: Option<u32>,
}

async fn api_tmux_capture(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Query(q): Query<WebTmuxCaptureQuery>,
) -> Response {
    let target = match validate_tmux_target_web(&q.target) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let lines = q.lines.unwrap_or(120).clamp(10, 500);
    let cmd = format!(
        "printf '__CAP_BEGIN__\\n'; tmux capture-pane -t {} -J -p -S -{} 2>/dev/null || true; printf '__CAP_END__\\n'\n",
        target, lines
    );
    match run_tmux_cmd_web(&st, &id, &cmd, Some("__CAP_END__"), 2000).await {
        Ok(raw) => {
            let mut out = String::new();
            let mut in_cap = false;
            for line in raw.lines() {
                let t = line.trim();
                if t.contains("capture-pane") || t.contains("printf") {
                    continue;
                }
                if t == "__CAP_BEGIN__" || t.ends_with("__CAP_BEGIN__") {
                    in_cap = true;
                    continue;
                }
                if t == "__CAP_END__" || t.ends_with("__CAP_END__") {
                    break;
                }
                if in_cap {
                    out.push_str(line);
                    out.push('\n');
                }
            }
            let trimmed = out.trim_end_matches('\n').to_string();
            Json(json!({ "target": target, "output": trimmed })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct WebTmuxSendReq {
    target: String,
    command: String,
}

async fn api_tmux_send(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Json(req): Json<WebTmuxSendReq>,
) -> Response {
    let target = match validate_tmux_target_web(&req.target) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let escaped = req.command.replace('\'', "'\\''");
    let cmd = format!("tmux send-keys -t {} '{}' C-m\n", target, escaped);
    match run_tmux_cmd_web(&st, &id, &cmd, None, 350).await {
        Ok(_) => Json(json!({ "status": "ok", "target": target })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct WebTmuxKillReq {
    target: String,
    kind: Option<String>,
}

async fn api_tmux_kill(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Json(req): Json<WebTmuxKillReq>,
) -> Response {
    let target = match validate_tmux_target_web(&req.target) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let is_session = req.kind.as_deref() == Some("session") || !target.contains(':');
    let cmd = if is_session {
        st.sessions.untrack_tmux_session(&id, &target).await;
        format!("tmux kill-session -t {} 2>/dev/null || true\n", target)
    } else {
        format!("tmux kill-window -t {} 2>/dev/null || true\n", target)
    };
    match run_tmux_cmd_web(&st, &id, &cmd, None, 350).await {
        Ok(_) => Json(json!({ "status": "killed", "target": target })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct WebTmuxAttachReq {
    target: String,
    custom_session_id: Option<String>,
}

async fn api_tmux_attach(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Json(req): Json<WebTmuxAttachReq>,
) -> Response {
    let target = match validate_tmux_target_web(&req.target) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    match st
        .sessions
        .attach_tmux_session(&id, &target, req.custom_session_id)
        .await
    {
        Ok((new_id, mode, display_target)) => Json(json!({
            "session_id": new_id,
            "parent_session_id": id,
            "tmux_target": target,
            "target": display_target,
            "mode": mode,
            "status": "connected"
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_session_screen(State(st): State<WebState>, Path(id): Path<String>) -> Response {
    let sess_arc = match st.sessions.get(&id).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let mut guard = sess_arc.lock().await;
    match guard.snapshot_screen().await {
        Ok(Some(screen)) => Json(json!({ "supported": true, "screen": screen })).into_response(),
        Ok(None) => Json(json!({ "supported": false })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_session_screen_events(
    State(st): State<WebState>,
    Path(id): Path<String>,
) -> Response {
    let sess_arc = match st.sessions.get(&id).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(16);
    tokio::spawn(async move {
        let mut last_screen: Option<String> = None;
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let snap = {
                let mut guard = sess_arc.lock().await;
                guard.snapshot_screen().await
            };
            match snap {
                Ok(Some(screen)) => {
                    if last_screen.as_deref() != Some(screen.as_str()) {
                        last_screen = Some(screen.clone());
                        let ev = Event::default()
                            .event("screen")
                            .data(json!({ "supported": true, "screen": screen }).to_string());
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(None) => {
                    let ev = Event::default()
                        .event("screen")
                        .data(json!({ "supported": false }).to_string());
                    let _ = tx.send(Ok(ev)).await;
                    break;
                }
                Err(_) => break,
            }
        }
    });

    Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
        )
        .into_response()
}
