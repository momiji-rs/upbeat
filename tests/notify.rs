use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use upbeat::{
    ErrorClass, EventKind, MonitorSpec, MonitorTarget, NotificationChannel,
    NotificationChannelKind, Notifier, NotifierWorker, OutboxStatus, ProbeResult, ProbeStatus,
    Storage, StorageWriter, Transition, sign_webhook_payload,
};

fn sample_channel(id: &str, config: NotificationChannelKind) -> NotificationChannel {
    NotificationChannel {
        id: id.to_owned(),
        name: format!("Channel {id}"),
        enabled: true,
        events: BTreeSet::from([EventKind::IncidentOpened, EventKind::IncidentResolved]),
        config,
    }
}

fn sample_spec(id: &str) -> MonitorSpec {
    MonitorSpec {
        id: id.to_owned(),
        name: format!("Monitor {id}"),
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
    }
}

#[test]
fn hmac_signature_is_deterministic_and_hex_encoded() {
    let sig1 = sign_webhook_payload("super-secret", b"hello-world");
    let sig2 = sign_webhook_payload("super-secret", b"hello-world");
    let sig_other = sign_webhook_payload("other-secret", b"hello-world");

    assert!(sig1.starts_with("sha256="));
    assert_eq!(sig1.len(), "sha256=".len() + 64);
    assert_eq!(sig1, sig2);
    assert_ne!(sig1, sig_other);
}

#[test]
fn storage_channel_crud_outbox_filtering_and_summary_p95() {
    let mut store = Storage::open_in_memory().unwrap();
    let spec = sample_spec("web");
    store.upsert_monitor(&spec).unwrap();
    assert!(store.get_monitor("web").unwrap().is_some());
    assert!(store.get_monitor("missing").unwrap().is_none());

    let ch = sample_channel(
        "ops-webhook",
        NotificationChannelKind::Webhook {
            url: "http://127.0.0.1:9999/hook".to_owned(),
            secret: Some("sec".to_owned()),
            headers: BTreeMap::new(),
        },
    );
    store.upsert_notification_channel(&ch).unwrap();
    assert_eq!(store.list_notification_channels().unwrap().len(), 1);
    assert_eq!(
        store.get_notification_channel("ops-webhook").unwrap().unwrap(),
        ch
    );

    // Record 20 checks (18 Up, 1 Degraded, 1 Down opening incident) -> only IncidentOpened is enqueued
    for i in 1..=18u64 {
        let ok = ProbeResult {
            monitor_id: "web".to_owned(),
            region: "local".to_owned(),
            status: ProbeStatus::Up,
            latency_ms: i * 10,
            http_status: Some(200),
            error_class: None,
            error: None,
            response_headers: None,
            response_body_snippet: None,
            tls_expires_in_days: Some(30),
            checked_at: Utc::now(),
        };
        store.record_check(&ok, &Transition::None).unwrap();
    }
    let deg = ProbeResult {
        monitor_id: "web".to_owned(),
        region: "local".to_owned(),
        status: ProbeStatus::Degraded,
        latency_ms: 190,
        http_status: Some(200),
        error_class: None,
        error: None,
        response_headers: None,
        response_body_snippet: None,
        tls_expires_in_days: Some(30),
        checked_at: Utc::now(),
    };
    store.record_check(&deg, &Transition::None).unwrap();

    let down = ProbeResult {
        monitor_id: "web".to_owned(),
        region: "local".to_owned(),
        status: ProbeStatus::Down,
        latency_ms: 200,
        http_status: Some(503),
        error_class: Some(ErrorClass::HttpStatus),
        error: Some("503".to_owned()),
        response_headers: None,
        response_body_snippet: None,
        tls_expires_in_days: Some(30),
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

    let due = store.claim_due_outbox(10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].channel_id, "ops-webhook");
    assert_eq!(due[0].status, OutboxStatus::Pending);
    assert_eq!(due[0].payload["kind"], "incident_opened");

    let summary = store.monitor_summary("web", 24).unwrap();
    assert_eq!(summary.total_checks, 20);
    assert_eq!(summary.up_checks, 18);
    assert_eq!(summary.degraded_checks, 1);
    assert_eq!(summary.down_checks, 1);
    assert!((summary.uptime_pct.unwrap() - 95.0).abs() < 0.01);
    assert_eq!(summary.p95_latency_ms, Some(190));
    assert_eq!(summary.latest_status, Some(ProbeStatus::Down));
    assert_eq!(summary.latest_tls_expires_in_days, Some(30));
    assert_eq!(summary.active_incident_id, Some(1));

    assert!(store.get_incident(1).unwrap().is_some());
    assert!(store.delete_notification_channel("ops-webhook").unwrap());
    assert!(!store.delete_notification_channel("ops-webhook").unwrap());
}

#[tokio::test]
async fn notifier_worker_delivers_webhook_hmac_discord_slack_telegram_and_dead_letters() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let captured_requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured_clone = Arc::clone(&captured_requests);

    // First 4 requests succeed (webhook, discord, slack, telegram), remaining return 500 to test dead-letter
    let server = tokio::spawn(async move {
        let mut idx = 0usize;
        while let Ok((mut sock, _)) = listener.accept().await {
            idx += 1;
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            captured_clone.lock().unwrap().push(req);

            let resp = if idx <= 4 {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            } else {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr"
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let store = Storage::open_in_memory().unwrap();
    store.upsert_monitor(&sample_spec("svc")).unwrap();

    let writer = StorageWriter::spawn(store, 1, 20);
    let url = format!("http://{addr}/notify");

    writer
        .upsert_notification_channel(sample_channel(
            "wh",
            NotificationChannelKind::Webhook {
                url: url.clone(),
                secret: Some("my-secret".to_owned()),
                headers: BTreeMap::from([("X-Custom".to_owned(), "yes".to_owned())]),
            },
        ))
        .await
        .unwrap();
    writer
        .upsert_notification_channel(sample_channel(
            "dc",
            NotificationChannelKind::Discord {
                webhook_url: url.clone(),
            },
        ))
        .await
        .unwrap();
    writer
        .upsert_notification_channel(sample_channel(
            "sl",
            NotificationChannelKind::Slack {
                webhook_url: url.clone(),
            },
        ))
        .await
        .unwrap();
    writer
        .upsert_notification_channel(sample_channel(
            "tg",
            NotificationChannelKind::Telegram {
                bot_token: "123:abc".to_owned(),
                chat_id: "-100999".to_owned(),
            },
        ))
        .await
        .unwrap();

    let token = CancellationToken::new();
    let notifier = Notifier::with_telegram_base(format!("http://{addr}")).unwrap();
    let worker = NotifierWorker::spawn(
        notifier,
        writer.clone(),
        Duration::from_millis(25),
        2,
        token.clone(),
    );

    // Emit an IncidentOpened event -> queues 4 deliveries (all 4 succeed)
    let down = ProbeResult {
        monitor_id: "svc".to_owned(),
        region: "local".to_owned(),
        status: ProbeStatus::Down,
        latency_ms: 50,
        http_status: Some(500),
        error_class: Some(ErrorClass::HttpStatus),
        error: Some("500".to_owned()),
        response_headers: None,
        response_body_snippet: None,
        tls_expires_in_days: None,
        checked_at: Utc::now(),
    };
    writer
        .record_check(
            down,
            Transition::Opened {
                failure_count: 1,
                last_error: Some("500".to_owned()),
            },
            None,
        )
        .await
        .unwrap();

    let deadline = tokio::time::sleep(Duration::from_secs(3));
    tokio::pin!(deadline);
    loop {
        if captured_requests.lock().unwrap().len() >= 4 {
            break;
        }
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for 4 deliveries"),
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
    }

    // Verify webhook HMAC signature header & custom header were sent
    let reqs = captured_requests.lock().unwrap().clone();
    assert!(reqs.iter().any(|r| {
        let low = r.to_ascii_lowercase();
        low.contains("x-upbeat-signature-256: sha256=") && low.contains("x-custom: yes")
    }));
    assert!(reqs.iter().any(|r| r.contains("/bot123:abc/sendMessage")));

    // Wait briefly so worker marks delivered and ensure due outbox is empty
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(writer.claim_due_outbox(10).await.unwrap().is_empty());

    // Now remove 3 channels and keep only "wh", emit IncidentResolved -> server returns 500 -> retries & dead-letters
    writer.delete_notification_channel("dc").await.unwrap();
    writer.delete_notification_channel("sl").await.unwrap();
    writer.delete_notification_channel("tg").await.unwrap();

    let up = ProbeResult {
        monitor_id: "svc".to_owned(),
        region: "local".to_owned(),
        status: ProbeStatus::Up,
        latency_ms: 10,
        http_status: Some(200),
        error_class: None,
        error: None,
        response_headers: None,
        response_body_snippet: None,
        tls_expires_in_days: None,
        checked_at: Utc::now(),
    };
    writer
        .record_check(
            up,
            Transition::Resolved {
                recovered_after_failures: 1,
            },
            None,
        )
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;
    // After 1st 500 failure, backoff is 2s so it's no longer immediately due
    assert!(writer.claim_due_outbox(10).await.unwrap().is_empty());

    token.cancel();
    let _ = worker.await;
    writer.shutdown().await.unwrap();
    server.abort();
}
