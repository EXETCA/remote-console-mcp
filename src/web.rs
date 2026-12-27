use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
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
        .route("/api/sessions/{id}/send", post(api_session_send))
        .route("/api/sessions/{id}/read", post(api_session_read))
        .route("/api/sessions/{id}/close", post(api_session_close))
        .route("/api/sessions/{id}/ingest", post(api_session_ingest))
        .route("/api/sessions/{id}/export", get(api_export_session))
        .route("/api/sessions/{id}/fs/list", get(api_fs_list))
        .route("/api/sessions/{id}/fs/file", get(api_fs_read).post(api_fs_write))
        .route("/api/archives", get(api_list_archives))
        .route("/api/archives/search", get(api_search_archives))
        .route("/api/archives/{archive_id}", get(api_read_archive))
        .route("/api/archives/{archive_id}/export", get(api_export_archive))
        .route("/api/profiles", get(api_list_profiles).post(api_save_profile))
        .route("/api/profiles/{name}", delete(api_delete_profile))
        .route("/api/profiles/{name}/connect", post(api_connect_profile))
        .route("/api/watchers", get(api_list_watchers).post(api_add_watcher))
        .route("/api/watchers/{id}", delete(api_delete_watcher))
        .route("/api/alerts", get(api_list_alerts))
        .with_state(state)
}

async fn index_html() -> Html<&'static str> {
    Html(include_str!("ui.html"))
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

    let wait_ms = req.wait_ms.unwrap_or(400);
    let mut output = String::new();
    if wait_ms > 0 {
        match guard.read(wait_ms).await {
            Ok(out_bytes) => {
                drop(guard);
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
                drop(guard);
                sessions
                    .record_event(&id, "human", "info", "error", &e, 0)
                    .await;
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response();
            }
        }
    }

    Json(json!({
        "session_id": id,
        "bytes_sent": len,
        "output": output
    }))
    .into_response()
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
