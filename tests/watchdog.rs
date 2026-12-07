use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use upbeat::{
    MonitorSpec, MonitorTarget, ProbeResult, ProbeStatus, RetentionConfig, RetentionWorker,
    Storage, StorageWriter, Transition, WatchdogClient, WatchdogConfig, WatchdogSender,
};

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "upbeat_watchdog_test_{label}_{}.db",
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

#[tokio::test]
async fn watchdog_client_sends_signed_snapshot_and_sender_stops_on_cancel() {
    let temp_db = TempDb::new("wd");
    {
        let mut store = Storage::open(&temp_db.path).unwrap();
        let spec = MonitorSpec {
            id: "wd-mon".to_owned(),
            name: "Watchdog Mon".to_owned(),
            group: None,
            tags: BTreeSet::new(),
            target: MonitorTarget::parse("https://example.com", 200).unwrap(),
            interval_secs: 30,
            retry_interval_secs: None,
            timeout_ms: 2000,
            degraded_latency_ms: None,
            confirm_failures: 2,
            confirm_recoveries: 1,
            paused: false,
        };
        store.upsert_monitor(&spec).unwrap();
        let ok = ProbeResult {
            monitor_id: "wd-mon".to_owned(),
            region: "eu-central".to_owned(),
            status: ProbeStatus::Up,
            latency_ms: 15,
            http_status: Some(200),
            error_class: None,
            error: None,
            response_headers: None,
            response_body_snippet: None,
            tls_expires_in_days: Some(45),
            checked_at: Utc::now(),
        };
        store.record_check(&ok, &Transition::None).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured_srv = Arc::clone(&captured);

    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            captured_srv
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let cfg = WatchdogConfig {
        url: format!("http://{addr}"),
        secret: "wd-secret-key".to_owned(),
        interval_secs: 5,
    };

    let client = WatchdogClient::new(temp_db.path.clone(), "eu-central", cfg.clone()).unwrap();
    client.send_once().await.unwrap();

    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        let low = reqs[0].to_ascii_lowercase();
        assert!(low.contains("post /heartbeat "));
        assert!(low.contains("authorization: bearer wd-secret-key"));
        assert!(low.contains("x-upbeat-signature-256: sha256="));
        assert!(reqs[0].contains("\"monitor_count\":1"));
        assert!(reqs[0].contains("\"region\":\"eu-central\""));
    }

    let token = CancellationToken::new();
    let handle = WatchdogSender::spawn(temp_db.path.clone(), "eu-central", cfg, token.clone()).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(captured.lock().unwrap().len() >= 2);
    token.cancel();
    handle.await.unwrap();

    // Retention worker executes cleanly on tick and exits on cancel
    let store = Storage::open(&temp_db.path).unwrap();
    let writer = StorageWriter::spawn(store, 1, 20);
    let ret_token = CancellationToken::new();
    let ret_handle = RetentionWorker::spawn(
        writer.clone(),
        RetentionConfig {
            raw_days: 14,
            rollup_interval_secs: 1,
        },
        ret_token.clone(),
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    ret_token.cancel();
    ret_handle.await.unwrap();
    writer.shutdown().await.unwrap();
    srv.abort();
}
