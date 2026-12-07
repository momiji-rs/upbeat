use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::Duration;

use chrono::Utc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use upbeat::{ErrorClass, MonitorSpec, MonitorTarget, ProbeResult, ProbeStatus, Storage, Transition};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_upbeat")
}

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "upbeat_cli_test_{label}_{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        Self { path }
    }

    fn str_path(&self) -> &str {
        self.path.to_str().unwrap()
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

async fn run_cli_async(args: &[&str]) -> Output {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    tokio::task::spawn_blocking(move || Command::new(bin()).args(&owned).output().unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn cli_check_up_down_degraded_and_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // 1. 200 OK (human)
        // 2. 200 OK (--json)
        // 3. 503 Down (human)
        // 4. 503 Down (--json)
        // 5. Slow 200 Degraded (human, exit 2)
        for (delay_ms, status_line) in [
            (0, "HTTP/1.1 200 OK"),
            (0, "HTTP/1.1 200 OK"),
            (0, "HTTP/1.1 503 Service Unavailable"),
            (0, "HTTP/1.1 503 Service Unavailable"),
            (35, "HTTP/1.1 200 OK"),
        ] {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let resp = format!("{status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let url = format!("http://{addr}/health");

    // 1. Human UP -> exit 0
    let out1 = run_cli_async(&["check", &url, "--body-contains", "ok"]).await;
    assert_eq!(out1.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out1.stdout).contains("[UP]"));

    // 2. JSON UP -> exit 0
    let out2 = run_cli_async(&["--json", "check", &url]).await;
    assert_eq!(out2.status.code(), Some(0));
    let parsed2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(parsed2["status"], "up");

    // 3. Human DOWN -> exit 1
    let out3 = run_cli_async(&["check", &url]).await;
    assert_eq!(out3.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out3.stdout).contains("[DOWN]"));

    // 4. JSON DOWN -> exit 1
    let out4 = run_cli_async(&["--json", "check", &url]).await;
    assert_eq!(out4.status.code(), Some(1));
    let parsed4: serde_json::Value = serde_json::from_slice(&out4.stdout).unwrap();
    assert_eq!(parsed4["status"], "down");

    // 5. Degraded -> exit 2
    let out5 = run_cli_async(&["check", &url, "--degraded-ms", "10"]).await;
    assert_eq!(out5.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out5.stdout).contains("[DEGRADED]"));

    server.await.unwrap();

    // Invalid target errors (human & JSON)
    let bad_human = run_cli_async(&["check", "ftp://invalid"]).await;
    assert_eq!(bad_human.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_human.stderr).contains("error:"));

    let bad_json = run_cli_async(&["--json", "check", "ftp://invalid"]).await;
    assert_eq!(bad_json.status.code(), Some(1));
    let err_val: serde_json::Value = serde_json::from_slice(&bad_json.stderr).unwrap();
    assert!(err_val["error"].is_string());
}

#[test]
fn cli_config_check_valid_and_missing() {
    let out_human = run_cli(&["config-check", "--config", "upbeat.example.toml"]);
    assert_eq!(out_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_human.stdout).contains("config OK: 3 monitor(s)"));

    let out_json = run_cli(&["--json", "config-check", "--config", "upbeat.example.toml"]);
    assert_eq!(out_json.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["monitor_count"], 3);

    let bad = run_cli(&["config-check", "--config", "/nonexistent/upbeat.toml"]);
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn cli_db_workflow_monitors_silence_incidents_ack_note_and_events() {
    let empty_db = TempDb::new("empty");
    let db_empty = empty_db.str_path();

    // Empty DB commands should succeed cleanly
    assert_eq!(run_cli(&["monitors", "--db", db_empty]).status.code(), Some(0));
    assert_eq!(run_cli(&["incidents", "--db", db_empty]).status.code(), Some(0));
    assert_eq!(run_cli(&["events", "--db", db_empty]).status.code(), Some(0));

    // Seed an active incident in temp DB
    let temp_db = TempDb::new("workflow");
    let db = temp_db.str_path();
    {
        let mut store = Storage::open(&temp_db.path).unwrap();
        let spec = MonitorSpec {
            id: "api".to_owned(),
            name: "API".to_owned(),
            group: Some("prod".to_owned()),
            tags: BTreeSet::new(),
            target: MonitorTarget::parse("https://example.com", 200).unwrap(),
            interval_secs: 30,
            retry_interval_secs: None,
            timeout_ms: 2000,
            degraded_latency_ms: None,
            confirm_failures: 1,
            confirm_recoveries: 1,
            paused: false,
        };
        store.upsert_monitor(&spec).unwrap();
        let down = ProbeResult {
            monitor_id: "api".to_owned(),
            region: "local".to_owned(),
            status: ProbeStatus::Down,
            latency_ms: 42,
            http_status: Some(502),
            error_class: Some(ErrorClass::HttpStatus),
            error: Some("bad gateway".to_owned()),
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
                    last_error: Some("bad gateway".to_owned()),
                },
            )
            .unwrap();
    }

    // monitors (human & JSON)
    let m_human = run_cli(&["monitors", "--db", db]);
    assert_eq!(m_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&m_human.stdout).contains("api [API]"));

    let m_json = run_cli(&["--json", "monitors", "--db", db]);
    assert_eq!(m_json.status.code(), Some(0));
    let m_val: serde_json::Value = serde_json::from_slice(&m_json.stdout).unwrap();
    assert_eq!(m_val.as_array().unwrap().len(), 1);

    // silence (human & JSON)
    let s_human = run_cli(&["silence", "api", "--for", "60", "--db", db]);
    assert_eq!(s_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&s_human.stdout).contains("silenced monitor `api`"));

    let s_json = run_cli(&["--json", "silence", "api", "--for", "120", "--db", db]);
    assert_eq!(s_json.status.code(), Some(0));
    let s_val: serde_json::Value = serde_json::from_slice(&s_json.stdout).unwrap();
    assert_eq!(s_val["kind"], "monitor_silenced");

    // incidents (human & JSON)
    let i_human = run_cli(&["incidents", "--db", db, "--all"]);
    assert_eq!(i_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&i_human.stdout).contains("#1 [open] monitor=api"));

    let i_json = run_cli(&["--json", "incidents", "--db", db]);
    assert_eq!(i_json.status.code(), Some(0));
    let i_val: serde_json::Value = serde_json::from_slice(&i_json.stdout).unwrap();
    assert_eq!(i_val[0]["id"], 1);

    // ack (succeeds once, second ack fails)
    let ack_ok = run_cli(&["--json", "ack", "1", "--db", db]);
    assert_eq!(ack_ok.status.code(), Some(0));
    let ack_val: serde_json::Value = serde_json::from_slice(&ack_ok.stdout).unwrap();
    assert_eq!(ack_val["incident"]["state"], "acknowledged");

    let ack_dup = run_cli(&["ack", "1", "--db", db]);
    assert_eq!(ack_dup.status.code(), Some(1));

    // note (human & JSON)
    let note_human = run_cli(&[
        "note",
        "1",
        "investigating upstream",
        "--author",
        "agent",
        "--db",
        db,
    ]);
    assert_eq!(note_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&note_human.stdout).contains("added note #1"));

    let note_json = run_cli(&[
        "--json",
        "note",
        "1",
        "restarted service",
        "--author",
        "agent",
        "--db",
        db,
    ]);
    assert_eq!(note_json.status.code(), Some(0));
    let note_val: serde_json::Value = serde_json::from_slice(&note_json.stdout).unwrap();
    assert_eq!(note_val["note"]["id"], 2);

    // events (human & NDJSON)
    let ev_human = run_cli(&["events", "--since", "0", "--limit", "50", "--db", db]);
    assert_eq!(ev_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ev_human.stdout).contains("incident_opened"));

    let ev_json = run_cli(&["--json", "events", "--since", "0", "--limit", "50", "--db", db]);
    assert_eq!(ev_json.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&ev_json.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines.len() >= 6);
    for line in lines {
        let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
        assert!(parsed["seq_id"].is_i64());
    }
}
