use std::collections::{BTreeSet, HashMap};
use std::io::Cursor;
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use upbeat::{
    ApiScope, ApiState, ErrorClass, McpBackend, MonitorSpec, MonitorTarget, ProbeResult,
    ProbeStatus, Prober, Scheduler, SchedulerConfig, Storage, StorageWriter, Transition,
    build_router, run_stdio,
};

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "upbeat_mcp_test_{label}_{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
    }
}

fn seed_db(path: &PathBuf, target_url: &str) {
    let mut store = Storage::open(path).unwrap();
    let spec = MonitorSpec {
        id: "mcp-web".to_owned(),
        name: "MCP Web".to_owned(),
        group: Some("prod".to_owned()),
        tags: BTreeSet::new(),
        target: MonitorTarget::parse(target_url, 200).unwrap(),
        interval_secs: 60,
        retry_interval_secs: None,
        timeout_ms: 2000,
        degraded_latency_ms: None,
        confirm_failures: 1,
        confirm_recoveries: 1,
        paused: false,
    };
    store.upsert_monitor(&spec).unwrap();
    let down = ProbeResult {
        monitor_id: "mcp-web".to_owned(),
        region: "local".to_owned(),
        status: ProbeStatus::Down,
        latency_ms: 25,
        http_status: Some(503),
        error_class: Some(ErrorClass::HttpStatus),
        error: Some("503".to_owned()),
        response_headers: None,
        response_body_snippet: None,
        tls_expires_in_days: None,
        checked_at: Utc::now(),
    };
    store
        .record_check(
            &down,
            &Transition::Opened {
                failure_count: 1,
                last_error: Some("503".to_owned()),
            },
        )
        .unwrap();
}

#[tokio::test]
async fn mcp_stdio_full_protocol_tools_and_resources() {
    let temp_db = TempDb::new("stdio");
    seed_db(&temp_db.path, "https://example.com");

    let input_lines = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"resources/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"upbeat://overview"}}).to_string(),
        json!({"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"upbeat://incidents/active"}}).to_string(),
        json!({"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"upbeat://monitors"}}).to_string(),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"list_incidents","arguments":{"include_resolved":false}}}).to_string(),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"inspect_incident","arguments":{"incident_id":1}}}).to_string(),
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ack_incident","arguments":{"incident_id":1}}}).to_string(),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"add_incident_note","arguments":{"incident_id":1,"author":"claude","body":"investigating"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"silence_monitor","arguments":{"monitor_id":"mcp-web","duration_secs":120}}}).to_string(),
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"get_overview","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"list_monitors","arguments":{}}}).to_string(),
        "{invalid-json".to_owned(),
    ]
    .join("\n")
        + "\n";

    let reader = BufReader::new(Cursor::new(input_lines.into_bytes()));
    let mut out = Vec::<u8>::new();
    let backend = McpBackend::Local {
        db_path: temp_db.path.clone(),
        writer: None,
        scheduler: None,
    };

    run_stdio(backend, reader, &mut out).await.unwrap();

    let out_str = String::from_utf8(out).unwrap();
    let responses: Vec<Value> = out_str
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();

    // 15 responses (notification produces none)
    assert_eq!(responses.len(), 15);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(responses[2]["result"]["tools"].as_array().unwrap().len(), 8);
    assert_eq!(
        responses[3]["result"]["resources"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(
        responses[9]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("acknowledged")
    );
    assert!(
        responses[10]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("investigating")
    );
    assert_eq!(responses[14]["error"]["code"], -32700);
}

#[tokio::test]
async fn mcp_streamable_http_scopes_and_remote_bridge() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let temp_db = TempDb::new("http");
    let target_url = format!("http://{target_addr}/health");
    seed_db(&temp_db.path, &target_url);

    let store = Storage::open(&temp_db.path).unwrap();
    let writer = StorageWriter::spawn(store, 1, 20);
    let prober = Prober::new().unwrap();
    let scheduler = Scheduler::spawn(
        prober,
        writer.clone(),
        SchedulerConfig {
            region: "local".to_owned(),
            max_concurrency: 2,
            enable_jitter: false,
            connectivity_check_targets: Vec::new(),
        },
    );

    // Load seeded monitor into scheduler so trigger_check works
    let existing = Storage::open(&temp_db.path)
        .unwrap()
        .get_monitor("mcp-web")
        .unwrap()
        .unwrap();
    scheduler.upsert_monitor(existing).await.unwrap();

    let tokens = HashMap::from([
        ("tok-read".to_owned(), ApiScope::ReadOnly),
        ("tok-resp".to_owned(), ApiScope::Responder),
    ]);
    let state = ApiState::new(temp_db.path.clone(), writer, scheduler.clone(), tokens);
    let app = build_router(state);

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(api_listener, app).await.unwrap();
    });

    let base = format!("http://{api_addr}");
    let client = reqwest::Client::new();

    // ReadOnly token can read overview, but cannot ack_incident (-32003)
    let read_resp = client
        .post(format!("{base}/mcp"))
        .bearer_auth("tok-read")
        .header("Content-Type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "get_overview", "arguments": {} }
            }))
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(read_resp.status(), 200);
    let read_val: Value = serde_json::from_slice(&read_resp.bytes().await.unwrap()).unwrap();
    assert!(read_val["result"]["content"].is_array());

    let denied_resp = client
        .post(format!("{base}/mcp"))
        .bearer_auth("tok-read")
        .header("Content-Type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "ack_incident", "arguments": { "incident_id": 1 } }
            }))
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    let denied_val: Value = serde_json::from_slice(&denied_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(denied_val["error"]["code"], -32003);

    // Notification returns 202 Accepted
    let notif_resp = client
        .post(format!("{base}/mcp"))
        .bearer_auth("tok-read")
        .header("Content-Type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(notif_resp.status(), 202);

    // Remote stdio bridge with Responder token executes trigger_check against live daemon
    let bridge = McpBackend::remote(base, Some("tok-resp".to_owned())).unwrap();
    let bridge_in = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": { "name": "trigger_check", "arguments": { "monitor_id": "mcp-web" } }
    })
    .to_string()
        + "\n";
    let mut bridge_out = Vec::new();
    run_stdio(
        bridge,
        BufReader::new(Cursor::new(bridge_in.into_bytes())),
        &mut bridge_out,
    )
    .await
    .unwrap();

    let bridge_val: Value =
        serde_json::from_slice(String::from_utf8(bridge_out).unwrap().trim().as_bytes()).unwrap();
    let text = bridge_val["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(text.contains("\"status\": \"up\""));

    // Wait briefly for resolution to commit
    tokio::time::sleep(Duration::from_millis(40)).await;

    server.abort();
    scheduler.shutdown().await.unwrap();
    target_srv.abort();
}
