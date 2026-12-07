use std::collections::BTreeSet;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use upbeat::{
    EventKind, MonitorSpec, MonitorTarget, ProbeStatus, Prober, Scheduler, SchedulerConfig,
    Storage, StorageWriter,
};

#[tokio::test]
async fn multi_monitor_scheduler_dynamic_upsert_trigger_and_remove() {
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let srv1 = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener1.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn(async move {
        while let Ok((sock, _)) = listener2.accept().await {
            drop(sock);
        }
    });

    let store = Storage::open_in_memory().unwrap();
    let writer = StorageWriter::spawn(store, 10, 50);
    let prober = Prober::new().unwrap();
    let handle = Scheduler::spawn(
        prober,
        writer,
        SchedulerConfig {
            region: "test-region".to_owned(),
            max_concurrency: 4,
            enable_jitter: false,
            connectivity_check_targets: Vec::new(),
        },
    );

    let mut rx = handle.subscribe_events();

    let spec1 = MonitorSpec {
        id: "site-http".to_owned(),
        name: "Site HTTP".to_owned(),
        group: None,
        tags: BTreeSet::new(),
        target: MonitorTarget::parse(&format!("http://{addr1}/health"), 200).unwrap(),
        interval_secs: 60,
        retry_interval_secs: None,
        timeout_ms: 2000,
        degraded_latency_ms: None,
        confirm_failures: 2,
        confirm_recoveries: 1,
        paused: false,
    };

    let spec2 = MonitorSpec {
        id: "site-tcp".to_owned(),
        name: "Site TCP".to_owned(),
        group: None,
        tags: BTreeSet::new(),
        target: MonitorTarget::Tcp {
            host: addr2.ip().to_string(),
            port: addr2.port(),
        },
        interval_secs: 60,
        retry_interval_secs: None,
        timeout_ms: 2000,
        degraded_latency_ms: None,
        confirm_failures: 2,
        confirm_recoveries: 1,
        paused: false,
    };

    handle.upsert_monitor(spec1).await.unwrap();
    handle.upsert_monitor(spec2).await.unwrap();

    // Wait for initial CheckPassed events from both monitors
    let mut seen_http = false;
    let mut seen_tcp = false;
    let deadline = tokio::time::sleep(Duration::from_secs(3));
    tokio::pin!(deadline);

    while !(seen_http && seen_tcp) {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for initial scheduled checks"),
            ev = rx.recv() => {
                if let Ok(event) = ev && event.kind == EventKind::CheckPassed {
                    if event.monitor_id == "site-http" {
                        seen_http = true;
                    } else if event.monitor_id == "site-tcp" {
                        seen_tcp = true;
                    }
                }
            }
        }
    }

    // Immediate trigger_check works on demand
    let triggered = handle.trigger_check("site-http").await.unwrap();
    assert_eq!(triggered.status, ProbeStatus::Up);
    assert_eq!(triggered.region, "test-region");

    // Dynamic remove_monitor stops and deletes monitor
    assert!(handle.remove_monitor("site-tcp").await.unwrap());
    assert!(handle.trigger_check("site-tcp").await.is_err());

    handle.shutdown().await.unwrap();
    srv1.abort();
    srv2.abort();
}

#[tokio::test]
async fn connectivity_guard_suppresses_incident_when_baseline_unreachable() {
    // Bind two closed ports: one for the failing target, one for the unreachable baseline.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    drop(target_listener);

    let baseline_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let baseline_addr = baseline_listener.local_addr().unwrap();
    drop(baseline_listener);

    let store = Storage::open_in_memory().unwrap();
    let writer = StorageWriter::spawn(store, 1, 20);
    let prober = Prober::new().unwrap();
    let handle = Scheduler::spawn(
        prober,
        writer,
        SchedulerConfig {
            region: "local".to_owned(),
            max_concurrency: 2,
            enable_jitter: false,
            connectivity_check_targets: vec![MonitorTarget::Tcp {
                host: baseline_addr.ip().to_string(),
                port: baseline_addr.port(),
            }],
        },
    );

    let mut rx = handle.subscribe_events();

    let spec = MonitorSpec {
        id: "guarded-target".to_owned(),
        name: "Guarded Target".to_owned(),
        group: None,
        tags: BTreeSet::new(),
        target: MonitorTarget::Tcp {
            host: target_addr.ip().to_string(),
            port: target_addr.port(),
        },
        interval_secs: 60,
        retry_interval_secs: None,
        timeout_ms: 500,
        degraded_latency_ms: None,
        confirm_failures: 1,
        confirm_recoveries: 1,
        paused: false,
    };

    handle.upsert_monitor(spec).await.unwrap();

    let mut guard_tripped = false;
    let mut incident_opened = false;
    let deadline = tokio::time::sleep(Duration::from_secs(3));
    tokio::pin!(deadline);

    while !guard_tripped {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for connectivity_guard_tripped"),
            ev = rx.recv() => {
                if let Ok(event) = ev {
                    if event.kind == EventKind::IncidentOpened {
                        incident_opened = true;
                    }
                    if event.kind == EventKind::ConnectivityGuardTripped {
                        guard_tripped = true;
                    }
                }
            }
        }
    }

    assert!(!incident_opened);
    handle.shutdown().await.unwrap();
}
