//! IaC-ready `axum` REST API v1, SSE event stream, scoped bearer auth, and Prometheus metrics.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::path::PathBuf;

use axum::extract::{Path, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::error::UpbeatError;
use crate::mcp::McpBackend;
use crate::model::{
    ApiScope, Event, Incident, IncidentNote, MonitorSpec, MonitorSummary, NotificationChannel,
    ProbeResult, ProbeStatus, RollupBucket,
};
use crate::scheduler::SchedulerHandle;
use crate::storage::Storage;
use crate::ui::{render_status_page, render_svg_badge};
use crate::writer::StorageWriter;

/// Shared state for the `axum` HTTP/SSE/MCP server.
#[derive(Debug, Clone)]
pub struct ApiState {
    /// Path to the SQLite database file used for read queries and SSE backlog replay.
    pub db_path: PathBuf,
    /// Single-writer handle for mutations.
    pub writer: StorageWriter,
    /// Dynamic scheduler handle for monitor lifecycle and on-demand checks.
    pub scheduler: SchedulerHandle,
    /// Optional token -> scope lookup table. When empty, bearer auth is disabled.
    pub tokens: HashMap<String, ApiScope>,
}

impl ApiState {
    /// Creates a new [`ApiState`].
    #[must_use]
    pub fn new(
        db_path: PathBuf,
        writer: StorageWriter,
        scheduler: SchedulerHandle,
        tokens: HashMap<String, ApiScope>,
    ) -> Self {
        Self {
            db_path,
            writer,
            scheduler,
            tokens,
        }
    }
}

/// Builds the complete `axum::Router` for health, Prometheus metrics, REST API v1, and SSE.
pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/", get(status_page))
        .route("/status", get(status_page))
        .route("/badge/{id}", get(badge_svg))
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/api/v1/overview", get(get_overview))
        .route("/api/v1/monitors", get(list_monitors).post(create_monitor))
        .route(
            "/api/v1/monitors/{id}",
            get(get_monitor).put(update_monitor).delete(delete_monitor),
        )
        .route("/api/v1/monitors/{id}/check", post(trigger_monitor_check))
        .route("/api/v1/monitors/{id}/silence", post(silence_monitor))
        .route("/api/v1/monitors/{id}/rollups", get(list_monitor_rollups))
        .route("/api/v1/push/{token}", get(push_ping).post(push_ping))
        .route(
            "/api/v1/notification-channels",
            get(list_channels).post(create_channel),
        )
        .route(
            "/api/v1/notification-channels/{id}",
            get(get_channel).put(update_channel).delete(delete_channel),
        )
        .route("/api/v1/incidents", get(list_incidents))
        .route("/api/v1/incidents/{id}", get(get_incident))
        .route("/api/v1/incidents/{id}/ack", post(ack_incident))
        .route("/api/v1/incidents/{id}/notes", post(add_incident_note))
        .route("/api/v1/events", get(list_events))
        .route("/api/v1/events/stream", get(stream_events))
        .route("/mcp", post(handle_mcp))
        .with_state(state)
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }
}

impl From<UpbeatError> for ApiError {
    fn from(err: UpbeatError) -> Self {
        let status = match &err {
            UpbeatError::NotFound(_) => StatusCode::NOT_FOUND,
            UpbeatError::InvalidTarget(_) | UpbeatError::Config(_) | UpbeatError::Json(_) => {
                StatusCode::BAD_REQUEST
            }
            UpbeatError::Http(_)
            | UpbeatError::Storage(_)
            | UpbeatError::Io(_)
            | UpbeatError::ChannelClosed => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self {
            status,
            message: err.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

fn authorize(
    state: &ApiState,
    headers: &HeaderMap,
    required: ApiScope,
) -> std::result::Result<ApiScope, ApiError> {
    if state.tokens.is_empty() {
        return Ok(ApiScope::Admin);
    }
    let Some(raw_auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing Authorization bearer token",
        ));
    };
    let Some(token) = raw_auth.strip_prefix("Bearer ").map(str::trim) else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "expected `Authorization: Bearer <token>`",
        ));
    };
    let Some(scope) = state.tokens.get(token).copied() else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid bearer token",
        ));
    };
    if !scope.allows(required) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!("token scope insufficient for `{required:?}`"),
        ));
    }
    Ok(scope)
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn metrics(State(state): State<ApiState>) -> std::result::Result<Response, ApiError> {
    let store = Storage::open(&state.db_path)?;
    let monitors = store.list_monitors()?;
    let open_incidents = store.list_incidents(false)?;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# HELP upbeat_monitors_total Total configured monitors\n# TYPE upbeat_monitors_total gauge\nupbeat_monitors_total {}",
        monitors.len()
    );
    let _ = writeln!(
        out,
        "# HELP upbeat_incidents_open Currently active (open or acknowledged) incidents\n# TYPE upbeat_incidents_open gauge\nupbeat_incidents_open {}",
        open_incidents.len()
    );
    let _ = writeln!(
        out,
        "# HELP upbeat_monitor_up Latest probe state (1 = up, 0 = degraded/down)\n# TYPE upbeat_monitor_up gauge"
    );
    let _ = writeln!(
        out,
        "# HELP upbeat_monitor_latency_ms Latest probe latency in milliseconds\n# TYPE upbeat_monitor_latency_ms gauge"
    );
    let _ = writeln!(
        out,
        "# HELP upbeat_monitor_tls_expires_days Remaining days until TLS certificate expiry\n# TYPE upbeat_monitor_tls_expires_days gauge"
    );

    for m in &monitors {
        let summary = store.monitor_summary(&m.id, 24)?;
        let label = escape_prom_label(&summary.monitor_id);
        if let Some(status) = summary.latest_status {
            let up_val = i32::from(status == ProbeStatus::Up);
            let _ = writeln!(out, "upbeat_monitor_up{{monitor_id=\"{label}\"}} {up_val}");
        }
        if let Some(lat) = summary.latest_latency_ms {
            let _ = writeln!(
                out,
                "upbeat_monitor_latency_ms{{monitor_id=\"{label}\"}} {lat}"
            );
        }
        if let Some(days) = summary.latest_tls_expires_in_days {
            let _ = writeln!(
                out,
                "upbeat_monitor_tls_expires_days{{monitor_id=\"{label}\"}} {days}"
            );
        }
    }

    let mut resp = (StatusCode::OK, out).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(resp)
}

fn escape_prom_label(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[derive(Debug, Deserialize)]
struct OverviewQuery {
    #[serde(default = "default_window_hours")]
    window_hours: u32,
}

const fn default_window_hours() -> u32 {
    24
}

#[derive(Debug, Serialize)]
struct OverviewResponse {
    monitor_count: usize,
    open_incidents: usize,
    monitors: Vec<MonitorSummary>,
}

async fn get_overview(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<OverviewQuery>,
) -> std::result::Result<Json<OverviewResponse>, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;
    let store = Storage::open(&state.db_path)?;
    let monitors = store.list_monitors()?;
    let open_incidents = store.list_incidents(false)?;
    let mut summaries = Vec::with_capacity(monitors.len());
    for m in &monitors {
        summaries.push(store.monitor_summary(&m.id, query.window_hours)?);
    }
    Ok(Json(OverviewResponse {
        monitor_count: summaries.len(),
        open_incidents: open_incidents.len(),
        monitors: summaries,
    }))
}

async fn list_monitors(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<Vec<MonitorSpec>>, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;
    let store = Storage::open(&state.db_path)?;
    Ok(Json(store.list_monitors()?))
}

async fn get_monitor(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<MonitorSpec>, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;
    let store = Storage::open(&state.db_path)?;
    let spec = store
        .get_monitor(&id)?
        .ok_or_else(|| ApiError::not_found(format!("monitor `{id}` not found")))?;
    Ok(Json(spec))
}

async fn create_monitor(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(mut spec): Json<MonitorSpec>,
) -> std::result::Result<(StatusCode, Json<MonitorSpec>), ApiError> {
    authorize(&state, &headers, ApiScope::Admin)?;
    normalize_monitor_spec(&mut spec)?;
    state.scheduler.upsert_monitor(spec.clone()).await?;
    Ok((StatusCode::CREATED, Json(spec)))
}

async fn update_monitor(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut spec): Json<MonitorSpec>,
) -> std::result::Result<Json<MonitorSpec>, ApiError> {
    authorize(&state, &headers, ApiScope::Admin)?;
    if spec.id.trim() != id {
        return Err(ApiError::bad_request(format!(
            "path monitor id `{id}` does not match body id `{}`",
            spec.id
        )));
    }
    normalize_monitor_spec(&mut spec)?;
    state.scheduler.upsert_monitor(spec.clone()).await?;
    Ok(Json(spec))
}

async fn delete_monitor(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<StatusCode, ApiError> {
    authorize(&state, &headers, ApiScope::Admin)?;
    if state.scheduler.remove_monitor(&id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found(format!("monitor `{id}` not found")))
    }
}

async fn trigger_monitor_check(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<ProbeResult>, ApiError> {
    authorize(&state, &headers, ApiScope::Responder)?;
    let res = state.scheduler.trigger_check(&id).await?;
    Ok(Json(res))
}

#[derive(Debug, Deserialize)]
struct SilenceRequest {
    duration_secs: i64,
}

async fn silence_monitor(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<SilenceRequest>,
) -> std::result::Result<Json<Event>, ApiError> {
    authorize(&state, &headers, ApiScope::Responder)?;
    let until = Utc::now() + ChronoDuration::seconds(body.duration_secs.max(1));
    let event = state.writer.silence_monitor(&id, until).await?;
    Ok(Json(event))
}

async fn list_channels(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<Vec<NotificationChannel>>, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;
    let store = Storage::open(&state.db_path)?;
    Ok(Json(store.list_notification_channels()?))
}

async fn get_channel(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<NotificationChannel>, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;
    let store = Storage::open(&state.db_path)?;
    let ch = store
        .get_notification_channel(&id)?
        .ok_or_else(|| ApiError::not_found(format!("notification channel `{id}` not found")))?;
    Ok(Json(ch))
}

async fn create_channel(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(mut channel): Json<NotificationChannel>,
) -> std::result::Result<(StatusCode, Json<NotificationChannel>), ApiError> {
    authorize(&state, &headers, ApiScope::Admin)?;
    normalize_channel(&mut channel)?;
    state
        .writer
        .upsert_notification_channel(channel.clone())
        .await?;
    Ok((StatusCode::CREATED, Json(channel)))
}

async fn update_channel(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut channel): Json<NotificationChannel>,
) -> std::result::Result<Json<NotificationChannel>, ApiError> {
    authorize(&state, &headers, ApiScope::Admin)?;
    if channel.id.trim() != id {
        return Err(ApiError::bad_request(format!(
            "path channel id `{id}` does not match body id `{}`",
            channel.id
        )));
    }
    normalize_channel(&mut channel)?;
    state
        .writer
        .upsert_notification_channel(channel.clone())
        .await?;
    Ok(Json(channel))
}

async fn delete_channel(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<StatusCode, ApiError> {
    authorize(&state, &headers, ApiScope::Admin)?;
    if state.writer.delete_notification_channel(&id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found(format!(
            "notification channel `{id}` not found"
        )))
    }
}

#[derive(Debug, Deserialize)]
struct IncidentsQuery {
    #[serde(default)]
    all: bool,
}

#[derive(Debug, Serialize)]
struct IncidentDetailResponse {
    incident: Incident,
    notes: Vec<IncidentNote>,
}

async fn list_incidents(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<IncidentsQuery>,
) -> std::result::Result<Json<Vec<Incident>>, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;
    let store = Storage::open(&state.db_path)?;
    Ok(Json(store.list_incidents(query.all)?))
}

async fn get_incident(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> std::result::Result<Json<IncidentDetailResponse>, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;
    let store = Storage::open(&state.db_path)?;
    let incident = store
        .get_incident(id)?
        .ok_or_else(|| ApiError::not_found(format!("incident `{id}` not found")))?;
    let notes = store.list_incident_notes(id)?;
    Ok(Json(IncidentDetailResponse { incident, notes }))
}

#[derive(Debug, Serialize)]
struct AckResponse {
    incident: Incident,
    event: Event,
}

async fn ack_incident(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> std::result::Result<Json<AckResponse>, ApiError> {
    authorize(&state, &headers, ApiScope::Responder)?;
    let (incident, event) = state.writer.ack_incident(id).await?;
    Ok(Json(AckResponse { incident, event }))
}

#[derive(Debug, Deserialize)]
struct AddNoteRequest {
    author: String,
    body: String,
}

#[derive(Debug, Serialize)]
struct NoteResponse {
    note: IncidentNote,
    event: Event,
}

async fn add_incident_note(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<AddNoteRequest>,
) -> std::result::Result<(StatusCode, Json<NoteResponse>), ApiError> {
    authorize(&state, &headers, ApiScope::Responder)?;
    if req.body.trim().is_empty() {
        return Err(ApiError::bad_request("note `body` cannot be empty"));
    }
    let author = if req.author.trim().is_empty() {
        "api"
    } else {
        req.author.trim()
    };
    let (note, event) = state
        .writer
        .add_incident_note(id, author, req.body.trim())
        .await?;
    Ok((StatusCode::CREATED, Json(NoteResponse { note, event })))
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    #[serde(default)]
    since: i64,
    #[serde(default = "default_events_limit")]
    limit: usize,
}

const fn default_events_limit() -> usize {
    50
}

async fn list_events(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> std::result::Result<Json<Vec<Event>>, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;
    let store = Storage::open(&state.db_path)?;
    Ok(Json(
        store.list_events_since(query.since, query.limit.clamp(1, 500))?,
    ))
}

#[derive(Debug, Deserialize)]
struct StreamQuery {
    #[serde(default)]
    since: Option<i64>,
}

async fn stream_events(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> std::result::Result<Response, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;

    let cursor = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .or(query.since)
        .unwrap_or(0);

    // Subscribe BEFORE querying backlog so no event is lost between snapshot and stream.
    let mut rx = state.scheduler.subscribe_events();
    let missed = Storage::open(&state.db_path)?.list_events_since(cursor, 500)?;

    let (tx, sse_rx) = mpsc::channel::<std::result::Result<SseEvent, Infallible>>(256);
    let db_path = state.db_path.clone();

    tokio::spawn(async move {
        let mut last_seq = cursor;
        for ev in missed {
            if let Ok(sse_ev) = to_sse_event(&ev) {
                last_seq = ev.seq_id;
                if tx.send(Ok(sse_ev)).await.is_err() {
                    return;
                }
            }
        }

        loop {
            tokio::select! {
                _ = tx.closed() => break,
                recv = rx.recv() => match recv {
                    Ok(ev) => {
                        if ev.seq_id <= last_seq {
                            continue;
                        }
                        if let Ok(sse_ev) = to_sse_event(&ev) {
                            last_seq = ev.seq_id;
                            if tx.send(Ok(sse_ev)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        if let Ok(store) = Storage::open(&db_path)
                            && let Ok(backlog) = store.list_events_since(last_seq, 500)
                        {
                            for ev in backlog {
                                if ev.seq_id > last_seq
                                    && let Ok(sse_ev) = to_sse_event(&ev)
                                {
                                    last_seq = ev.seq_id;
                                    if tx.send(Ok(sse_ev)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(sse_rx))
        .keep_alive(KeepAlive::default())
        .into_response())
}

fn to_sse_event(ev: &Event) -> std::result::Result<SseEvent, axum::Error> {
    SseEvent::default()
        .id(ev.seq_id.to_string())
        .event(ev.kind.as_str())
        .json_data(ev)
}

async fn handle_mcp(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<serde_json::Value>,
) -> std::result::Result<Response, ApiError> {
    let scope = authorize(&state, &headers, ApiScope::ReadOnly)?;
    let backend = McpBackend::Local {
        db_path: state.db_path,
        writer: Some(state.writer),
        scheduler: Some(state.scheduler),
    };
    match backend.handle_jsonrpc(req, scope).await {
        Some(resp) => Ok((StatusCode::OK, Json(resp)).into_response()),
        None => Ok(StatusCode::ACCEPTED.into_response()),
    }
}

async fn status_page() -> Html<&'static str> {
    Html(render_status_page())
}

async fn badge_svg(
    State(state): State<ApiState>,
    Path(raw_id): Path<String>,
) -> std::result::Result<Response, ApiError> {
    let id = raw_id.strip_suffix(".svg").unwrap_or(&raw_id);
    let store = Storage::open(&state.db_path)?;
    let summary = store.monitor_summary(id, 24)?;
    let svg = render_svg_badge(
        &summary.name,
        summary.latest_status,
        summary.uptime_pct,
    );
    let mut resp = (StatusCode::OK, svg).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct RollupsQuery {
    #[serde(default = "default_granularity")]
    granularity: String,
    #[serde(default = "default_rollups_limit")]
    limit: usize,
}

fn default_granularity() -> String {
    "hourly".to_owned()
}

const fn default_rollups_limit() -> usize {
    90
}

async fn list_monitor_rollups(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<RollupsQuery>,
) -> std::result::Result<Json<Vec<RollupBucket>>, ApiError> {
    authorize(&state, &headers, ApiScope::ReadOnly)?;
    let daily = match query.granularity.trim().to_ascii_lowercase().as_str() {
        "hourly" => false,
        "daily" => true,
        other => {
            return Err(ApiError::bad_request(format!(
                "invalid granularity `{other}` (expected hourly or daily)"
            )));
        }
    };
    let store = Storage::open(&state.db_path)?;
    if store.get_monitor(&id)?.is_none() {
        return Err(ApiError::not_found(format!("monitor `{id}` not found")));
    }
    Ok(Json(store.list_rollups(&id, daily, query.limit.clamp(1, 365))?))
}

#[derive(Debug, Deserialize)]
struct PushQuery {
    #[serde(default)]
    payload: Option<String>,
}

async fn push_ping(
    State(state): State<ApiState>,
    Path(token): Path<String>,
    Query(query): Query<PushQuery>,
    body: String,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let payload = if !body.trim().is_empty() {
        Some(body)
    } else {
        query.payload
    };
    let (monitor_id, result, events) = state.writer.record_push_ping(&token, payload).await?;
    Ok(Json(json!({
        "monitor_id": monitor_id,
        "status": result.status,
        "checked_at": result.checked_at,
        "events": events,
    })))
}

fn normalize_monitor_spec(spec: &mut MonitorSpec) -> std::result::Result<(), ApiError> {
    spec.id = spec.id.trim().to_owned();
    if spec.id.is_empty() {
        return Err(ApiError::bad_request("monitor `id` cannot be empty"));
    }
    spec.name = spec.name.trim().to_owned();
    if spec.name.is_empty() {
        spec.name = spec.id.clone();
    }
    spec.interval_secs = spec.interval_secs.max(1);
    spec.retry_interval_secs = spec.retry_interval_secs.map(|s| s.max(1));
    spec.timeout_ms = spec.timeout_ms.max(1);
    spec.confirm_failures = spec.confirm_failures.max(1);
    spec.confirm_recoveries = spec.confirm_recoveries.max(1);
    Ok(())
}

fn normalize_channel(channel: &mut NotificationChannel) -> std::result::Result<(), ApiError> {
    channel.id = channel.id.trim().to_owned();
    if channel.id.is_empty() {
        return Err(ApiError::bad_request(
            "notification channel `id` cannot be empty",
        ));
    }
    channel.name = channel.name.trim().to_owned();
    if channel.name.is_empty() {
        channel.name = channel.id.clone();
    }
    Ok(())
}
