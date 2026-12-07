use std::time::Duration;

use chrono::Utc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use upbeat::{
    EventKind, IncidentState, MonitorSpec, MonitorStateMachine, MonitorTarget, ProbeResult,
    ProbeStatus, Prober, Storage, Transition,
};

fn sample_result(monitor_id: &str, status: ProbeStatus, error: Option<&str>) -> ProbeResult {
    ProbeResult {
        monitor_id: monitor_id.to_owned(),
        status,
        latency_ms: 12,
        http_status: if status == ProbeStatus::Up {
            Some(200)
        } else {
            Some(503)
        },
        error: error.map(str::to_owned),
        checked_at: Utc::now(),
    }
}

fn sample_spec(id: &str) -> MonitorSpec {
    MonitorSpec {
        id: id.to_owned(),
        name: format!("Monitor {id}"),
        target: MonitorTarget::Http {
            url: "http://127.0.0.1:8080/health".to_owned(),
            expected_status: 200,
        },
        interval_secs: 30,
        timeout_ms: 2000,
        confirm_failures: 2,
    }
}

#[test]
fn parse_valid_and_invalid_targets() {
    assert_eq!(
        MonitorTarget::parse("https://example.com/health", 200).unwrap(),
        MonitorTarget::Http {
            url: "https://example.com/health".to_owned(),
            expected_status: 200,
        }
    );
    assert_eq!(
        MonitorTarget::parse("http://localhost:3000", 204).unwrap(),
        MonitorTarget::Http {
            url: "http://localhost:3000".to_owned(),
            expected_status: 204,
        }
    );
    assert_eq!(
        MonitorTarget::parse("tcp://127.0.0.1:5432", 200).unwrap(),
        MonitorTarget::Tcp {
            host: "127.0.0.1".to_owned(),
            port: 5432,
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
fn state_machine_anti_flapping_and_lifecycle() {
    let mut fsm = MonitorStateMachine::new(2);

    // Single transient failure is absorbed (no incident opened)
    let down1 = sample_result("api", ProbeStatus::Down, Some("timeout"));
    assert_eq!(fsm.observe(&down1), Transition::None);
    assert!(!fsm.is_incident_open());
    assert_eq!(fsm.consecutive_failures(), 1);

    // Recovery resets failure counter
    let up = sample_result("api", ProbeStatus::Up, None);
    assert_eq!(fsm.observe(&up), Transition::None);
    assert_eq!(fsm.consecutive_failures(), 0);

    // Two consecutive failures open an incident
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

    // Third failure updates active incident
    let down3 = sample_result("api", ProbeStatus::Down, Some("conn refused"));
    assert_eq!(
        fsm.observe(&down3),
        Transition::StillOpen {
            failure_count: 3,
            last_error: Some("conn refused".to_owned()),
        }
    );

    // Recovery resolves active incident and resets counter
    assert_eq!(
        fsm.observe(&up),
        Transition::Resolved {
            recovered_after_failures: 3,
        }
    );
    assert!(!fsm.is_incident_open());
    assert_eq!(fsm.consecutive_failures(), 0);
}

#[test]
fn storage_incident_lifecycle_and_event_cursor() {
    let mut store = Storage::open_in_memory().unwrap();
    let spec = sample_spec("web");
    store.upsert_monitor(&spec).unwrap();

    let mut fsm = MonitorStateMachine::new(spec.confirm_failures);

    // 1st failure: CheckFailed only
    let r1 = sample_result("web", ProbeStatus::Down, Some("err 1"));
    let t1 = fsm.observe(&r1);
    let ev1 = store.record_check(&r1, &t1).unwrap();
    assert_eq!(ev1.len(), 1);
    assert_eq!(ev1[0].kind, EventKind::CheckFailed);
    assert!(store.active_incident("web").unwrap().is_none());

    // 2nd failure: CheckFailed + IncidentOpened
    let r2 = sample_result("web", ProbeStatus::Down, Some("err 2"));
    let t2 = fsm.observe(&r2);
    let ev2 = store.record_check(&r2, &t2).unwrap();
    assert_eq!(ev2.len(), 2);
    assert_eq!(ev2[0].kind, EventKind::CheckFailed);
    assert_eq!(ev2[1].kind, EventKind::IncidentOpened);

    let active = store.active_incident("web").unwrap().unwrap();
    assert_eq!(active.state, IncidentState::Open);
    assert_eq!(active.failure_count, 2);

    // Acknowledge incident
    let (acked, ack_event) = store.ack_incident(active.id).unwrap();
    assert_eq!(acked.state, IncidentState::Acknowledged);
    assert_eq!(ack_event.kind, EventKind::IncidentAcknowledged);

    // Cannot ack an already-acknowledged incident
    assert!(store.ack_incident(active.id).is_err());

    // 3rd failure updates failure_count on acknowledged incident
    let r3 = sample_result("web", ProbeStatus::Down, Some("err 3"));
    let t3 = fsm.observe(&r3);
    store.record_check(&r3, &t3).unwrap();
    let still_active = store.active_incident("web").unwrap().unwrap();
    assert_eq!(still_active.failure_count, 3);
    assert_eq!(still_active.last_error.as_deref(), Some("err 3"));

    // Recovery resolves incident
    let r4 = sample_result("web", ProbeStatus::Up, None);
    let t4 = fsm.observe(&r4);
    let ev4 = store.record_check(&r4, &t4).unwrap();
    assert_eq!(ev4.len(), 2);
    assert_eq!(ev4[0].kind, EventKind::CheckPassed);
    assert_eq!(ev4[1].kind, EventKind::IncidentResolved);

    assert!(store.active_incident("web").unwrap().is_none());
    assert!(store.list_incidents(false).unwrap().is_empty());
    let all_incidents = store.list_incidents(true).unwrap();
    assert_eq!(all_incidents.len(), 1);
    assert_eq!(all_incidents[0].state, IncidentState::Resolved);
    assert!(all_incidents[0].resolved_at.is_some());

    // Cursor replay strictly after seq_id 2
    let tail = store.list_events_since(2, 50).unwrap();
    assert!(!tail.is_empty());
    assert!(tail.iter().all(|e| e.seq_id > 2));
    assert_eq!(tail.last().unwrap().kind, EventKind::IncidentResolved);
}

#[tokio::test]
async fn prober_http_and_tcp_local_listeners() {
    // Spawn local HTTP responder
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        for status_line in ["HTTP/1.1 200 OK", "HTTP/1.1 503 Service Unavailable"] {
            let (mut socket, _) = http_listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = socket.read(&mut buf).await;
            let response = format!("{status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });

    let prober = Prober::new().unwrap();
    let target = MonitorTarget::Http {
        url: format!("http://{http_addr}/health"),
        expected_status: 200,
    };

    let up_res = prober
        .check("local-http", &target, Duration::from_secs(2))
        .await;
    assert_eq!(up_res.status, ProbeStatus::Up);
    assert_eq!(up_res.http_status, Some(200));
    assert!(up_res.error.is_none());

    let down_res = prober
        .check("local-http", &target, Duration::from_secs(2))
        .await;
    assert_eq!(down_res.status, ProbeStatus::Down);
    assert_eq!(down_res.http_status, Some(503));
    assert!(down_res.error.is_some());

    http_task.await.unwrap();

    // Spawn local TCP listener (then drop for refused port test)
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(async move {
        let (_socket, _) = tcp_listener.accept().await.unwrap();
    });

    let tcp_target = MonitorTarget::Tcp {
        host: tcp_addr.ip().to_string(),
        port: tcp_addr.port(),
    };
    let tcp_up = prober
        .check("local-tcp", &tcp_target, Duration::from_secs(2))
        .await;
    assert_eq!(tcp_up.status, ProbeStatus::Up);
    tcp_task.await.unwrap();

    // Closed port should report Down
    let tcp_down = prober
        .check("local-tcp", &tcp_target, Duration::from_secs(2))
        .await;
    assert_eq!(tcp_down.status, ProbeStatus::Down);
    assert!(tcp_down.error.is_some());
}
