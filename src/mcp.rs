//! Agent-native Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio and Streamable HTTP.

use std::path::PathBuf;

use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Result, UpbeatError};
use crate::model::ApiScope;
use crate::scheduler::SchedulerHandle;
use crate::storage::Storage;
use crate::writer::StorageWriter;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Execution backend for [`McpBackend::handle_jsonrpc`] and [`run_stdio`].
#[derive(Debug, Clone)]
pub enum McpBackend {
    /// Serves requests directly from local SQLite (and optional live daemon writer/scheduler).
    Local {
        /// Path to the SQLite database file.
        db_path: PathBuf,
        /// Optional live single-writer handle (used when embedded in `upbeat daemon`).
        writer: Option<StorageWriter>,
        /// Optional live scheduler handle (enables `trigger_check`).
        scheduler: Option<SchedulerHandle>,
    },
    /// Proxies JSON-RPC requests to a remote `upbeat daemon` `/mcp` endpoint.
    Remote {
        /// Base URL of the remote `upbeat` HTTP server (e.g. `http://127.0.0.1:8080`).
        endpoint: String,
        /// Optional bearer API token.
        api_token: Option<String>,
        /// HTTP client used for forwarding.
        client: reqwest::Client,
    },
}

impl McpBackend {
    /// Creates a [`McpBackend::Remote`] pointing to `endpoint` with optional `api_token`.
    pub fn remote(endpoint: impl Into<String>, api_token: Option<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("upbeat-mcp/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self::Remote {
            endpoint: endpoint.into().trim_end_matches('/').to_owned(),
            api_token,
            client,
        })
    }

    /// Processes a single JSON-RPC 2.0 message, returning `None` for notifications.
    pub async fn handle_jsonrpc(&self, req: Value, caller_scope: ApiScope) -> Option<Value> {
        match self {
            Self::Remote {
                endpoint,
                api_token,
                client,
            } => {
                let id = req.get("id").cloned();
                let url = format!("{endpoint}/mcp");
                let mut builder = client
                    .post(url)
                    .header("Content-Type", "application/json")
                    .body(serde_json::to_vec(&req).unwrap_or_default());
                if let Some(tok) = api_token {
                    builder = builder.bearer_auth(tok);
                }
                match builder.send().await {
                    Ok(resp) => {
                        if id.is_none() || resp.status() == reqwest::StatusCode::ACCEPTED {
                            return None;
                        }
                        match resp.bytes().await {
                            Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                                Ok(val) => Some(val),
                                Err(err) => Some(rpc_error(
                                    id,
                                    -32603,
                                    format!("invalid JSON from remote MCP: {err}"),
                                )),
                            },
                            Err(err) => {
                                Some(rpc_error(id, -32603, format!("remote MCP error: {err}")))
                            }
                        }
                    }
                    Err(err) => id.map(|req_id| {
                        rpc_error(Some(req_id), -32603, format!("remote MCP failed: {err}"))
                    }),
                }
            }
            Self::Local {
                db_path,
                writer,
                scheduler,
            } => {
                let id = req.get("id").cloned();
                let Some(method) = req.get("method").and_then(Value::as_str) else {
                    return Some(rpc_error(id, -32600, "missing JSON-RPC `method`"));
                };

                if method == "notifications/initialized" && id.is_none() {
                    return None;
                }

                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

                let result = match method {
                    "initialize" => Ok(json!({
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": {},
                            "resources": {}
                        },
                        "serverInfo": {
                            "name": "upbeat",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    })),
                    "ping" => Ok(json!({})),
                    "tools/list" => Ok(json!({ "tools": tool_definitions() })),
                    "resources/list" => Ok(json!({ "resources": resource_definitions() })),
                    "resources/read" => {
                        if !caller_scope.allows(ApiScope::ReadOnly) {
                            Err((-32003, "insufficient token scope".to_owned()))
                        } else {
                            let uri = params
                                .get("uri")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            read_resource(db_path, uri)
                        }
                    }
                    "tools/call" => {
                        let name = params
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                        call_tool(db_path, writer, scheduler, caller_scope, name, &args).await
                    }
                    _ => Err((-32601, format!("method `{method}` not found"))),
                };

                let req_id = id?;
                Some(match result {
                    Ok(res) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": res,
                    }),
                    Err((code, msg)) => rpc_error(Some(req_id), code, msg),
                })
            }
        }
    }
}

/// Runs an MCP newline-delimited JSON-RPC 2.0 server over `reader` and `writer`.
pub async fn run_stdio<R, W>(backend: McpBackend, mut reader: R, mut writer: W) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => backend.handle_jsonrpc(req, ApiScope::Admin).await,
            Err(err) => Some(rpc_error(None, -32700, format!("parse error: {err}"))),
        };

        if let Some(resp) = response {
            let encoded = serde_json::to_string(&resp)?;
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

fn rpc_error(id: Option<Value>, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "get_overview",
            "description": "Get health overview, uptime %, p95 latency, and active incidents for all monitors",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "window_hours": { "type": "integer", "minimum": 1, "default": 24 }
                }
            }
        },
        {
            "name": "list_monitors",
            "description": "List all configured monitors",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "list_incidents",
            "description": "List active (or all) incidents",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_resolved": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "inspect_incident",
            "description": "Inspect full incident diagnostics and timeline notes",
            "inputSchema": {
                "type": "object",
                "required": ["incident_id"],
                "properties": {
                    "incident_id": { "type": "integer" }
                }
            }
        },
        {
            "name": "ack_incident",
            "description": "Acknowledge an open incident",
            "inputSchema": {
                "type": "object",
                "required": ["incident_id"],
                "properties": {
                    "incident_id": { "type": "integer" }
                }
            }
        },
        {
            "name": "add_incident_note",
            "description": "Append a structured timeline note to an incident",
            "inputSchema": {
                "type": "object",
                "required": ["incident_id", "body"],
                "properties": {
                    "incident_id": { "type": "integer" },
                    "author": { "type": "string", "default": "agent" },
                    "body": { "type": "string" }
                }
            }
        },
        {
            "name": "trigger_check",
            "description": "Immediately execute an on-demand probe for an active monitor",
            "inputSchema": {
                "type": "object",
                "required": ["monitor_id"],
                "properties": {
                    "monitor_id": { "type": "string" }
                }
            }
        },
        {
            "name": "silence_monitor",
            "description": "Place a monitor into maintenance silence for duration_secs",
            "inputSchema": {
                "type": "object",
                "required": ["monitor_id", "duration_secs"],
                "properties": {
                    "monitor_id": { "type": "string" },
                    "duration_secs": { "type": "integer", "minimum": 1 }
                }
            }
        }
    ])
}

fn resource_definitions() -> Value {
    json!([
        {
            "uri": "upbeat://overview",
            "name": "Monitor Overview",
            "description": "Aggregated 24h uptime, latency, and active incidents",
            "mimeType": "application/json"
        },
        {
            "uri": "upbeat://incidents/active",
            "name": "Active Incidents",
            "description": "All currently open or acknowledged incidents",
            "mimeType": "application/json"
        },
        {
            "uri": "upbeat://monitors",
            "name": "Monitors",
            "description": "Configured monitor specifications",
            "mimeType": "application/json"
        }
    ])
}

fn read_resource(db_path: &PathBuf, uri: &str) -> std::result::Result<Value, (i64, String)> {
    let store = Storage::open(db_path).map_err(|e| (-32603, e.to_string()))?;
    let payload = match uri {
        "upbeat://overview" => build_overview_json(&store, 24).map_err(|e| (-32603, e.to_string()))?,
        "upbeat://incidents/active" => {
            let incs = store.list_incidents(false).map_err(|e| (-32603, e.to_string()))?;
            json!(incs)
        }
        "upbeat://monitors" => {
            let mons = store.list_monitors().map_err(|e| (-32603, e.to_string()))?;
            json!(mons)
        }
        _ => return Err((-32002, format!("unknown resource `{uri}`"))),
    };

    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": text,
        }]
    }))
}

async fn call_tool(
    db_path: &PathBuf,
    writer: &Option<StorageWriter>,
    scheduler: &Option<SchedulerHandle>,
    caller_scope: ApiScope,
    name: &str,
    args: &Value,
) -> std::result::Result<Value, (i64, String)> {
    let required_scope = match name {
        "get_overview" | "list_monitors" | "list_incidents" | "inspect_incident" => {
            ApiScope::ReadOnly
        }
        "ack_incident" | "add_incident_note" | "trigger_check" | "silence_monitor" => {
            ApiScope::Responder
        }
        _ => return Err((-32602, format!("unknown tool `{name}`"))),
    };

    if !caller_scope.allows(required_scope) {
        return Err((-32003, format!("insufficient token scope for `{name}`")));
    }

    let outcome: std::result::Result<Value, UpbeatError> = match name {
        "get_overview" => {
            let window = args
                .get("window_hours")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(24);
            let store = Storage::open(db_path);
            match store {
                Ok(s) => build_overview_json(&s, window),
                Err(e) => Err(e),
            }
        }
        "list_monitors" => match Storage::open(db_path) {
            Ok(s) => s.list_monitors().map(|v| json!(v)),
            Err(e) => Err(e),
        },
        "list_incidents" => {
            let include_resolved = args
                .get("include_resolved")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match Storage::open(db_path) {
                Ok(s) => s.list_incidents(include_resolved).map(|v| json!(v)),
                Err(e) => Err(e),
            }
        }
        "inspect_incident" => {
            let Some(incident_id) = args.get("incident_id").and_then(Value::as_i64) else {
                return Ok(tool_error("missing integer `incident_id`"));
            };
            match Storage::open(db_path) {
                Ok(s) => match s.get_incident(incident_id) {
                    Ok(Some(inc)) => s
                        .list_incident_notes(incident_id)
                        .map(|notes| json!({ "incident": inc, "notes": notes })),
                    Ok(None) => Err(UpbeatError::NotFound(format!(
                        "incident {incident_id} not found"
                    ))),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            }
        }
        "ack_incident" => {
            let Some(incident_id) = args.get("incident_id").and_then(Value::as_i64) else {
                return Ok(tool_error("missing integer `incident_id`"));
            };
            if let Some(w) = writer {
                w.ack_incident(incident_id)
                    .await
                    .map(|(incident, event)| json!({ "incident": incident, "event": event }))
            } else {
                Storage::open(db_path).and_then(|mut s| {
                    s.ack_incident(incident_id)
                        .map(|(incident, event)| json!({ "incident": incident, "event": event }))
                })
            }
        }
        "add_incident_note" => {
            let Some(incident_id) = args.get("incident_id").and_then(Value::as_i64) else {
                return Ok(tool_error("missing integer `incident_id`"));
            };
            let body = args
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            if body.is_empty() {
                return Ok(tool_error("`body` cannot be empty"));
            }
            let author = args
                .get("author")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("agent");

            if let Some(w) = writer {
                w.add_incident_note(incident_id, author, body)
                    .await
                    .map(|(note, event)| json!({ "note": note, "event": event }))
            } else {
                Storage::open(db_path).and_then(|mut s| {
                    s.add_incident_note(incident_id, author, body)
                        .map(|(note, event)| json!({ "note": note, "event": event }))
                })
            }
        }
        "trigger_check" => {
            let Some(monitor_id) = args.get("monitor_id").and_then(Value::as_str) else {
                return Ok(tool_error("missing string `monitor_id`"));
            };
            if let Some(sched) = scheduler {
                sched.trigger_check(monitor_id).await.map(|r| json!(r))
            } else {
                Err(UpbeatError::NotFound(
                    "trigger_check requires a running daemon scheduler".to_owned(),
                ))
            }
        }
        "silence_monitor" => {
            let Some(monitor_id) = args.get("monitor_id").and_then(Value::as_str) else {
                return Ok(tool_error("missing string `monitor_id`"));
            };
            let Some(duration_secs) = args.get("duration_secs").and_then(Value::as_i64) else {
                return Ok(tool_error("missing integer `duration_secs`"));
            };
            let until = Utc::now() + ChronoDuration::seconds(duration_secs.max(1));
            if let Some(w) = writer {
                w.silence_monitor(monitor_id, until)
                    .await
                    .map(|ev| json!(ev))
            } else {
                Storage::open(db_path).and_then(|mut s| {
                    s.silence_monitor(monitor_id, until).map(|ev| json!(ev))
                })
            }
        }
        _ => unreachable!(),
    };

    Ok(match outcome {
        Ok(val) => {
            let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
            json!({
                "content": [{ "type": "text", "text": text }]
            })
        }
        Err(err) => tool_error(&err.to_string()),
    })
}

fn tool_error(msg: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true
    })
}

fn build_overview_json(store: &Storage, window_hours: u32) -> Result<Value> {
    let monitors = store.list_monitors()?;
    let open_incidents = store.list_incidents(false)?;
    let mut summaries = Vec::with_capacity(monitors.len());
    for m in &monitors {
        summaries.push(store.monitor_summary(&m.id, window_hours)?);
    }
    Ok(json!({
        "monitor_count": summaries.len(),
        "open_incidents": open_incidents.len(),
        "monitors": summaries,
    }))
}
