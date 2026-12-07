use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use rusqlite::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use upbeat::{
    ErrorClass, EventKind, HttpMethod, IncidentState, MonitorSpec, MonitorStateMachine,
    MonitorTarget, ProbeResult, ProbeStatus, Prober, Storage, StorageWriter, Transition,
    UpbeatConfig,
};

fn sample_result(monitor_id: &str, status: ProbeStatus, error: Option<&str>) -> ProbeResult {
    ProbeResult {
        monitor_id: monitor_id.to_owned(),
        region: "local".to_owned(),
        status,
        latency_ms: 12,
        http_status: if status == ProbeStatus::Down {
            Some(503)
        } else {
            Some(200)
        },
        error_class: if status == ProbeStatus::Down {
            Some(ErrorClass::HttpStatus)
        } else {
            None
        },
        error: error.map(str::to_owned),
        response_headers: if status == ProbeStatus::Down {
            Some(BTreeMap::from([(
                "content-type".to_owned(),
                "text/plain".to_owned(),
            )]))
        } else {
            None
        },
        response_body_snippet: if status == ProbeStatus::Down {
            Some("upstream unavailable".to_owned())
        } else {
            None
        },
        tls_expires_in_days: None,
        checked_at: Utc::now(),
    }
}

fn sample_spec(id: &str) -> MonitorSpec {
    MonitorSpec {
        id: id.to_owned(),
        name: format!("Monitor {id}"),
        group: Some("prod".to_owned()),
        tags: BTreeSet::from(["web".to_owned()]),
        target: MonitorTarget::parse("http://127.0.0.1:8080/health", 200).unwrap(),
        interval_secs: 30,
        retry_interval_secs: Some(5),
        timeout_ms: 2000,
        degraded_latency_ms: Some(500),
        confirm_failures: 2,
        confirm_recoveries: 1,
        paused: false,
    }
}

#[test]
fn parse_valid_and_invalid_targets() {
    assert_eq!(
        MonitorTarget::parse("https://example.com/health", 200).unwrap(),
        MonitorTarget::Http {
            url: "https://example.com/health".to_owned(),
            method: HttpMethod::Get,
            headers: BTreeMap::new(),
            body: None,
            expected_status_min: 200,
            expected_status_max: 200,
            follow_redirects: true,
            body_contains: None,
            body_not_contains: None,
            tls_warn_days: None,
        }
    );
    assert_eq!(
        MonitorTarget::parse("tcp://[::1]:8080", 200).unwrap(),
        MonitorTarget::Tcp {
            host: "::1".to_owned(),
            port: 8080,
        }
    );

    assert!(MonitorTarget::parse("", 200).is_err());
    assert!(MonitorTarget::parse("ftp://example.com", 200).is_err());
    assert!(MonitorTarget::parse("http://", 200).is_err());
    assert!(MonitorTarget::parse("tcp://localhost", 200).is_err());
    assert!(MonitorTarget::parse("tcp://localhost:0", 200).is_err());
    assert!(MonitorTarget::parse("tcp://:8080", 200).is_err());
}

#[test]
fn parse_toml_config_and_reject_invalid() {
    let toml = r#"
[daemon]
db = "custom.db"
region = "eu-central"
max_concurrency = 16
connectivity_check_targets = ["tcp://1.1.1.1:443"]

[[monitors]]
id = "web"
group = "prod"
tags = ["b", "a", "a"]
url = "https://example.com"
expected_status_min = 200
expected_status_max = 299
tls_warn_days = 14
body_contains = "Example"

[monitors.headers]
X-Beta = "2"
X-Alpha = "1"

[[monitors]]
id = "db"
tcp = "127.0.0.1:5432"
paused = true
"#;

    let cfg = UpbeatConfig::from_toml_str(toml).unwrap();
    assert_eq!(cfg.daemon.region, "eu-central");
    assert_eq!(cfg.daemon.max_concurrency, 16);
    assert_eq!(cfg.monitors.len(), 2);
    assert_eq!(
        cfg.monitors[0].tags.iter().cloned().collect::<Vec<_>>(),
        vec!["a".to_owned(), "b".to_owned()]
    );
    if let MonitorTarget::Http { headers, .. } = &cfg.monitors[0].target {
        assert_eq!(
            headers.keys().cloned().collect::<Vec<_>>(),
            vec!["X-Alpha".to_owned(), "X-Beta".to_owned()]
        );
    } else {
        panic!("expected http monitor");
    }
    assert!(cfg.monitors[1].paused);

    // Duplicate IDs rejected
    let dup = r#"
[[monitors]]
id = "same"
url = "https://example.com"
[[monitors]]
id = "same"
url = "https://example.org"
"#;
    assert!(UpbeatConfig::from_toml_str(dup).is_err());

    // Missing both url and tcp rejected
    let missing = r#"
[[monitors]]
id = "empty"
"#;
    assert!(UpbeatConfig::from_toml_str(missing).is_err());

    // Invalid status range rejected
    let bad_range = r#"
[[monitors]]
id = "bad"
url = "https://example.com"
expected_status_min = 300
expected_status_max = 200
"#;
    assert!(UpbeatConfig::from_toml_str(bad_range).is_err());
}

#[test]
fn state_machine_anti_flapping_and_recovery_threshold() {
    let mut fsm = MonitorStateMachine::with_thresholds(2, 2);

    let down1 = sample_result("api", ProbeStatus::Down, Some("timeout"));
    assert_eq!(fsm.observe(&down1), Transition::None);
    assert!(fsm.is_pending_confirmation());
    assert!(!fsm.is_incident_open());

    let up = sample_result("api", ProbeStatus::Up, None);
    assert_eq!(fsm.observe(&up), Transition::None);
    assert!(!fsm.is_pending_confirmation());
    assert_eq!(fsm.consecutive_failures(), 0);

    assert_eq!(fsm.observe(&down1), Transition::None);
    let down2 = sample_result("api", ProbeStatus::Down, Some("503"));
    assert_eq!(
        fsm.observe(&down2),
        Transition::Opened {
            failure_count: 2,
            last_error: Some("503".to_owned()),
        }
    );
    assert!(fsm.is_incident_open());

    // 1st UP does not resolve yet because confirm_recoveries = 2
    assert_eq!(fsm.observe(&up), Transition::None);
    assert!(fsm.is_incident_open());

    // Degraded counts as non-Down for recovery confirmation
    let degraded = sample_result("api", ProbeStatus::Degraded, None);
    assert_eq!(
        fsm.observe(&degraded),
        Transition::Resolved {
            recovered_after_failures: 2,
        }
    );
    assert!(!fsm.is_incident_open());
}

#[test]
fn storage_v01_migration_notes_silence_and_cert_expiring() {
    // Seed a legacy v0.1 database file in a temp path via raw Connection, then reopen with Storage.
    let dir = std::env::temp_dir();
    let db_path = dir.join(format!("upbeat_mig_test_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);

    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "CREATE TABLE monitors (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                target_json TEXT NOT NULL,
                interval_secs INTEGER NOT NULL,
                timeout_ms INTEGER NOT NULL,
                confirm_failures INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                monitor_id TEXT NOT NULL,
                status TEXT NOT NULL,
                latency_ms INTEGER NOT NULL,
                http_status INTEGER,
                error TEXT,
                checked_at TEXT NOT NULL
            );
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                monitor_id TEXT NOT NULL,
                state TEXT NOT NULL,
                opened_at TEXT NOT NULL,
                resolved_at TEXT,
                failure_count INTEGER NOT NULL,
                last_error TEXT
            );
            CREATE TABLE events (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                monitor_id TEXT NOT NULL,
                incident_id INTEGER,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );",
        )
        .unwrap();
    }

    let mut store = Storage::open(&db_path).unwrap();
    let spec = sample_spec("web");
    store.upsert_monitor(&spec).unwrap();
    assert_eq!(store.list_monitors().unwrap().len(), 1);

    // Silence & expiry check
    let until = Utc::now() + ChronoDuration::minutes(10);
    let silence_ev = store.silence_monitor("web", until).unwrap();
    assert_eq!(silence_ev.kind, EventKind::MonitorSilenced);
    assert!(store.silenced_until("web").unwrap().is_some());

    // Batch check with CertExpiring + IncidentOpened + Diagnostics + Notes
    let mut r_cert = sample_result("web", ProbeStatus::Down, Some("bad gateway"));
    r_cert.tls_expires_in_days = Some(5);
    let events = store
        .record_check_batch(&[(
            r_cert,
            Transition::Opened {
                failure_count: 2,
                last_error: Some("bad gateway".to_owned()),
            },
            Some(14),
        )])
        .unwrap();

    assert!(events.iter().any(|e| e.kind == EventKind::CheckFailed));
    assert!(events.iter().any(|e| e.kind == EventKind::CertExpiring));
    assert!(events.iter().any(|e| e.kind == EventKind::IncidentOpened));

    let inc = store.active_incident("web").unwrap().unwrap();
    assert_eq!(inc.state, IncidentState::Open);
    assert_eq!(inc.error_class, Some(ErrorClass::HttpStatus));
    assert_eq!(
        inc.diagnostics.as_ref().unwrap()["response_body_snippet"],
        "upstream unavailable"
    );

    let (note, note_ev) = store
        .add_incident_note(inc.id, "agent-1", "checking upstream pods")
        .unwrap();
    assert_eq!(note.author, "agent-1");
    assert_eq!(note_ev.kind, EventKind::IncidentNoteAdded);
    assert_eq!(store.list_incident_notes(inc.id).unwrap().len(), 1);

    let (acked, ack_ev) = store.ack_incident(inc.id).unwrap();
    assert_eq!(acked.state, IncidentState::Acknowledged);
    assert_eq!(ack_ev.kind, EventKind::IncidentAcknowledged);

    drop(store);
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}

#[tokio::test]
async fn prober_advanced_http_assertions_and_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // 1. Custom header + 201 status + body_contains match
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("x-probe: upbeat") || req.contains("X-Probe: upbeat"));
            let resp = "HTTP/1.1 201 Created\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhealthy-ok";
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        // 2. body_contains mismatch -> BodyAssertion
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 200 OK\r\nX-Debug: true\r\nContent-Length: 11\r\nConnection: close\r\n\r\nwrong-page!";
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        // 3. body_not_contains hit -> BodyAssertion
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nmaintenance-mode!";
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        // 4. 302 with follow_redirects = false expecting 200..299 -> HttpStatus failure
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        // 5. Slow response exceeding degraded_latency_ms -> Degraded
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(40)).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let prober = Prober::new().unwrap();

    // 1. Pass with custom header & status range 200..=299
    let t1 = MonitorTarget::Http {
        url: format!("http://{addr}/ok"),
        method: HttpMethod::Post,
        headers: BTreeMap::from([("X-Probe".to_owned(), "upbeat".to_owned())]),
        body: Some("ping".to_owned()),
        expected_status_min: 200,
        expected_status_max: 299,
        follow_redirects: true,
        body_contains: Some("healthy-ok".to_owned()),
        body_not_contains: None,
        tls_warn_days: None,
    };
    let r1 = prober.check("m1", &t1, Duration::from_secs(2)).await;
    assert_eq!(r1.status, ProbeStatus::Up);
    assert_eq!(r1.http_status, Some(201));

    // 2. Fail body_contains
    let t2 = MonitorTarget::Http {
        url: format!("http://{addr}/body"),
        method: HttpMethod::Get,
        headers: BTreeMap::new(),
        body: None,
        expected_status_min: 200,
        expected_status_max: 299,
        follow_redirects: true,
        body_contains: Some("expected".to_owned()),
        body_not_contains: None,
        tls_warn_days: None,
    };
    let r2 = prober.check("m2", &t2, Duration::from_secs(2)).await;
    assert_eq!(r2.status, ProbeStatus::Down);
    assert_eq!(r2.error_class, Some(ErrorClass::BodyAssertion));
    assert_eq!(r2.response_body_snippet.as_deref(), Some("wrong-page!"));

    // 3. Fail body_not_contains
    let t3 = MonitorTarget::Http {
        url: format!("http://{addr}/forbid"),
        method: HttpMethod::Get,
        headers: BTreeMap::new(),
        body: None,
        expected_status_min: 200,
        expected_status_max: 299,
        follow_redirects: true,
        body_contains: None,
        body_not_contains: Some("maintenance-mode".to_owned()),
        tls_warn_days: None,
    };
    let r3 = prober.check("m3", &t3, Duration::from_secs(2)).await;
    assert_eq!(r3.status, ProbeStatus::Down);
    assert_eq!(r3.error_class, Some(ErrorClass::BodyAssertion));

    // 4. Redirect not followed
    let t4 = MonitorTarget::Http {
        url: format!("http://{addr}/redir"),
        method: HttpMethod::Get,
        headers: BTreeMap::new(),
        body: None,
        expected_status_min: 200,
        expected_status_max: 299,
        follow_redirects: false,
        body_contains: None,
        body_not_contains: None,
        tls_warn_days: None,
    };
    let r4 = prober.check("m4", &t4, Duration::from_secs(2)).await;
    assert_eq!(r4.status, ProbeStatus::Down);
    assert_eq!(r4.http_status, Some(302));
    assert_eq!(r4.error_class, Some(ErrorClass::HttpStatus));

    // 5. Degraded latency
    let t5 = MonitorTarget::parse(&format!("http://{addr}/slow"), 200).unwrap();
    let r5 = prober
        .check_with_region("m5", "eu-central", &t5, Duration::from_secs(2), Some(15))
        .await;
    assert_eq!(r5.status, ProbeStatus::Degraded);
    assert_eq!(r5.region, "eu-central");

    server.await.unwrap();
}

#[test]
fn model_conversions_display_and_tls_warn_days() {
    for (raw, expected) in [
        ("GET", HttpMethod::Get),
        ("head", HttpMethod::Head),
        ("Post", HttpMethod::Post),
        ("PUT", HttpMethod::Put),
        ("delete", HttpMethod::Delete),
        ("PATCH", HttpMethod::Patch),
    ] {
        let parsed = HttpMethod::from_str(raw).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(parsed.to_string(), parsed.as_reqwest().as_str());
    }
    assert!(HttpMethod::from_str("TRACE").is_err());

    let http_target = MonitorTarget::Http {
        url: "https://example.com".to_owned(),
        method: HttpMethod::Get,
        headers: BTreeMap::new(),
        body: None,
        expected_status_min: 200,
        expected_status_max: 299,
        follow_redirects: true,
        body_contains: None,
        body_not_contains: None,
        tls_warn_days: Some(14),
    };
    assert_eq!(http_target.to_string(), "https://example.com");
    assert_eq!(http_target.tls_warn_days(), Some(14));

    let tcp_v4 = MonitorTarget::Tcp {
        host: "127.0.0.1".to_owned(),
        port: 5432,
    };
    assert_eq!(tcp_v4.to_string(), "tcp://127.0.0.1:5432");
    assert_eq!(tcp_v4.tls_warn_days(), None);

    let tcp_v6 = MonitorTarget::Tcp {
        host: "::1".to_owned(),
        port: 8080,
    };
    assert_eq!(tcp_v6.to_string(), "tcp://[::1]:8080");

    assert_eq!(ProbeStatus::Up.to_string(), "up");
    assert_eq!(ProbeStatus::Degraded.to_string(), "degraded");
    assert_eq!(ProbeStatus::Down.to_string(), "down");

    for (raw, expected) in [
        ("timeout", ErrorClass::Timeout),
        ("dns", ErrorClass::Dns),
        ("connect", ErrorClass::Connect),
        ("tls", ErrorClass::Tls),
        ("http_status", ErrorClass::HttpStatus),
        ("body_assertion", ErrorClass::BodyAssertion),
        ("other", ErrorClass::Other),
    ] {
        let parsed = ErrorClass::from_str(raw).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(parsed.to_string(), raw);
    }
    assert!(ErrorClass::from_str("nope").is_err());

    for (raw, expected) in [
        ("open", IncidentState::Open),
        ("acknowledged", IncidentState::Acknowledged),
        ("resolved", IncidentState::Resolved),
    ] {
        let parsed = IncidentState::from_str(raw).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(parsed.to_string(), raw);
    }
    assert!(IncidentState::from_str("closed").is_err());

    for (raw, expected) in [
        ("check_passed", EventKind::CheckPassed),
        ("check_degraded", EventKind::CheckDegraded),
        ("check_failed", EventKind::CheckFailed),
        ("incident_opened", EventKind::IncidentOpened),
        ("incident_acknowledged", EventKind::IncidentAcknowledged),
        ("incident_note_added", EventKind::IncidentNoteAdded),
        ("incident_resolved", EventKind::IncidentResolved),
        ("cert_expiring", EventKind::CertExpiring),
        ("monitor_silenced", EventKind::MonitorSilenced),
        ("connectivity_guard_tripped", EventKind::ConnectivityGuardTripped),
    ] {
        let parsed = EventKind::from_str(raw).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(parsed.to_string(), raw);
    }
    assert!(EventKind::from_str("unknown").is_err());
}

#[test]
fn config_from_file_and_edge_validations() {
    let example = UpbeatConfig::from_file("upbeat.example.toml").unwrap();
    assert_eq!(example.monitors.len(), 3);
    assert_eq!(example.daemon.region, "eu-central");

    // Defaults, clamping, exact expected_status, tcp:// prefix, blank region
    let minimal = r#"
[daemon]
region = "   "
max_concurrency = 0
write_batch_size = 0
write_flush_ms = 1

[[monitors]]
id = "exact"
url = "http://localhost:8080"
expected_status = 204

[[monitors]]
id = "tcp-prefixed"
tcp = "tcp://127.0.0.1:5432"
"#;
    let parsed = UpbeatConfig::from_toml_str(minimal).unwrap();
    assert_eq!(parsed.daemon.region, "local");
    assert_eq!(parsed.daemon.max_concurrency, 1);
    assert_eq!(parsed.daemon.write_batch_size, 1);
    assert_eq!(parsed.daemon.write_flush_ms, 10);
    if let MonitorTarget::Http {
        expected_status_min,
        expected_status_max,
        ..
    } = &parsed.monitors[0].target
    {
        assert_eq!((*expected_status_min, *expected_status_max), (204, 204));
    } else {
        panic!("expected http");
    }

    // Invalid cases
    for bad in [
        "[[monitors]]\nid = \"   \"\nurl = \"https://example.com\"",
        "[[monitors]]\nid = \"both\"\nurl = \"https://a.com\"\ntcp = \"127.0.0.1:80\"",
        "[[monitors]]\nid = \"bad-url\"\nurl = \"tcp://127.0.0.1:80\"",
        "[daemon]\nconnectivity_check_targets = [\"invalid\"]",
    ] {
        assert!(UpbeatConfig::from_toml_str(bad).is_err());
    }

    assert!(UpbeatConfig::from_file("/nonexistent/upbeat.toml").is_err());
}

#[test]
fn state_machine_reconstruction_still_open_and_interrupted_recovery() {
    // confirm_failures=0 clamps to 1
    let mut clamped = MonitorStateMachine::new(0);
    assert_eq!(clamped.confirm_failures(), 1);
    let down = sample_result("s", ProbeStatus::Down, Some("err"));
    assert!(matches!(clamped.observe(&down), Transition::Opened { .. }));

    // Reconstruct from state and observe StillOpen + interrupted recovery
    let mut fsm = MonitorStateMachine::from_full_state(2, 2, 2, true);
    assert!(fsm.is_incident_open());
    assert_eq!(
        fsm.observe(&down),
        Transition::StillOpen {
            failure_count: 3,
            last_error: Some("err".to_owned()),
        }
    );

    let up = sample_result("s", ProbeStatus::Up, None);
    // 1st UP resets consecutive_failures, recovery counter = 1 (still open)
    assert_eq!(fsm.observe(&up), Transition::None);
    assert!(fsm.is_incident_open());

    // Down interrupts recovery and resets recovery counter
    assert!(matches!(fsm.observe(&down), Transition::StillOpen { .. }));

    // 2 consecutive UPs resolve incident
    assert_eq!(fsm.observe(&up), Transition::None);
    assert_eq!(
        fsm.observe(&up),
        Transition::Resolved {
            recovered_after_failures: 1,
        }
    );
    assert!(!fsm.is_incident_open());

    // Compatibility constructor
    let compat = MonitorStateMachine::from_state(2, 1, false);
    assert!(!compat.is_incident_open());
    assert_eq!(compat.consecutive_failures(), 1);
}

#[tokio::test]
async fn prober_tcp_degraded_and_connect_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (_sock, _) = listener.accept().await.unwrap();
    });

    let prober = Prober::new().unwrap();
    let tcp_target = MonitorTarget::Tcp {
        host: open_addr.ip().to_string(),
        port: open_addr.port(),
    };
    // threshold 0ms so TCP connect >= 0ms or check Up/Degraded
    let tcp_up = prober.check("tcp", &tcp_target, Duration::from_secs(2)).await;
    assert_eq!(tcp_up.status, ProbeStatus::Up);
    srv.await.unwrap();

    // Closed port -> ErrorClass::Connect for both TCP and HTTP
    let tcp_refused = prober
        .check("tcp-closed", &tcp_target, Duration::from_secs(2))
        .await;
    assert_eq!(tcp_refused.status, ProbeStatus::Down);
    assert_eq!(tcp_refused.error_class, Some(ErrorClass::Connect));

    let http_closed = MonitorTarget::parse(&format!("http://{open_addr}/"), 200).unwrap();
    let http_err = prober
        .check("http-closed", &http_closed, Duration::from_secs(2))
        .await;
    assert_eq!(http_err.status, ProbeStatus::Down);
    assert_eq!(http_err.error_class, Some(ErrorClass::Connect));
}

#[test]
fn storage_edge_cases_and_resolution() {
    let mut store = Storage::open_in_memory().unwrap();
    assert!(store.record_check_batch(&[]).unwrap().is_empty());

    let spec = sample_spec("edge");
    store.upsert_monitor(&spec).unwrap();

    // Missing monitor/incident errors
    assert!(store.silence_monitor("missing", Utc::now()).is_err());
    assert!(store.add_incident_note(999, "cli", "hi").is_err());

    // Guard event
    let guard_ev = store
        .record_connectivity_guard_tripped("edge", &["conn refused".to_owned()])
        .unwrap();
    assert_eq!(guard_ev.kind, EventKind::ConnectivityGuardTripped);

    // Open -> Resolve -> list_incidents(false) vs true
    let down = sample_result("edge", ProbeStatus::Down, Some("boom"));
    store
        .record_check(
            &down,
            &Transition::Opened {
                failure_count: 2,
                last_error: Some("boom".to_owned()),
            },
        )
        .unwrap();
    assert_eq!(store.list_incidents(false).unwrap().len(), 1);

    let up = sample_result("edge", ProbeStatus::Up, None);
    let resolved_events = store
        .record_check(
            &up,
            &Transition::Resolved {
                recovered_after_failures: 2,
            },
        )
        .unwrap();
    assert!(
        resolved_events
            .iter()
            .any(|e| e.kind == EventKind::IncidentResolved)
    );
    assert!(store.list_incidents(false).unwrap().is_empty());
    assert_eq!(store.list_incidents(true).unwrap().len(), 1);

    let all_events = store.list_events_since(0, 100).unwrap();
    assert!(all_events.len() >= 4);

    // Delete monitor
    assert!(store.delete_monitor("edge").unwrap());
    assert!(!store.delete_monitor("edge").unwrap());
}

#[tokio::test]
async fn storage_writer_batch_flush_and_commands() {
    let store = Storage::open_in_memory().unwrap();
    let writer = StorageWriter::spawn(store, 5, 25);
    let mut rx = writer.subscribe_events();

    let spec = sample_spec("w1");
    writer.upsert_monitor(spec).await.unwrap();
    assert!(writer.active_incident("w1").await.unwrap().is_none());
    assert!(writer.silenced_until("w1").await.unwrap().is_none());

    let down = sample_result("w1", ProbeStatus::Down, Some("fail"));
    let events = writer
        .record_check(
            down,
            Transition::Opened {
                failure_count: 2,
                last_error: Some("fail".to_owned()),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(events.len(), 2);

    // Verify broadcast received both events
    let e1 = rx.recv().await.unwrap();
    let e2 = rx.recv().await.unwrap();
    assert_eq!(e1.kind, EventKind::CheckFailed);
    assert_eq!(e2.kind, EventKind::IncidentOpened);

    assert!(writer.active_incident("w1").await.unwrap().is_some());

    let until = Utc::now() + ChronoDuration::minutes(5);
    let sev = writer.silence_monitor("w1", until).await.unwrap();
    assert_eq!(sev.kind, EventKind::MonitorSilenced);
    assert!(writer.silenced_until("w1").await.unwrap().is_some());

    writer.flush().await.unwrap();
    assert!(writer.delete_monitor("w1").await.unwrap());
    writer.shutdown().await.unwrap();
}
