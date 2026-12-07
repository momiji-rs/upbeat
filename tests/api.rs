use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use upbeat::{
    ApiScope, ApiState, MonitorSpec, MonitorTarget, NotificationChannel, NotificationChannelKind,
    Prober, Scheduler, SchedulerConfig, Storage, StorageWriter, build_router,
    default_notification_events,
};

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "upbeat_api_test_{label}_{}.db",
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

async fn read_json<T: DeserializeOwned>(resp: reqwest::Response) -> T {
    let bytes = resp.bytes().await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn post_json<T: Serialize>(
    client: &reqwest::Client,
    url: String,
    token: &str,
    body: &T,
) -> reqwest::RequestBuilder {
    client
        .post(url)
        .bearer_auth(token)
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(body).unwrap())
}

fn put_json<T: Serialize>(
    client: &reqwest::Client,
    url: String,
    token: &str,
    body: &T,
) -> reqwest::RequestBuilder {
    client
        .put(url)
        .bearer_auth(token)
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(body).unwrap())
}

#[tokio::test]
async fn api_iac_crud_auth_metrics_incidents_and_sse_replay() {
    let healthy = Arc::new(AtomicBool::new(false));
    let healthy_srv = Arc::clone(&healthy);

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let status_line = if healthy_srv.load(Ordering::SeqCst) {
                "HTTP/1.1 200 OK"
            } else {
                "HTTP/1.1 503 Service Unavailable"
            };
            let resp = format!("{status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let temp_db = TempDb::new("main");
    let store = Storage::open(&temp_db.path).unwrap();
    let writer = StorageWriter::spawn(store, 1, 20);
    let prober = Prober::new().unwrap();
    let scheduler = Scheduler::spawn(
        prober,
        writer.clone(),
        SchedulerConfig {
            region: "eu-central".to_owned(),
            max_concurrency: 4,
            enable_jitter: false,
            connectivity_check_targets: Vec::new(),
        },
    );

    let tokens = HashMap::from([
        ("tok-read".to_owned(), ApiScope::ReadOnly),
        ("tok-resp".to_owned(), ApiScope::Responder),
        ("tok-admin".to_owned(), ApiScope::Admin),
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

    // 1. Public /healthz
    let hz = client
        .get(format!("{base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(hz.status(), 200);
    let hz_json: serde_json::Value = read_json(hz).await;
    assert_eq!(hz_json["status"], "ok");

    // 2. Auth enforcement (401 missing, 403 insufficient scope)
    let unauth = client
        .get(format!("{base}/api/v1/monitors"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    let spec = MonitorSpec {
        id: "api-svc".to_owned(),
        name: "API Service".to_owned(),
        group: Some("prod".to_owned()),
        tags: BTreeSet::from(["api".to_owned()]),
        target: MonitorTarget::parse(&format!("http://{target_addr}/health"), 200).unwrap(),
        interval_secs: 60,
        retry_interval_secs: None,
        timeout_ms: 2000,
        degraded_latency_ms: None,
        confirm_failures: 1,
        confirm_recoveries: 1,
        paused: false,
    };

    let forbidden = post_json(&client, format!("{base}/api/v1/monitors"), "tok-resp", &spec)
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), 403);

    // 3. IaC Monitor CRUD round-trip (POST -> GET -> PUT -> equality)
    let created = post_json(&client, format!("{base}/api/v1/monitors"), "tok-admin", &spec)
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);
    let created_spec: MonitorSpec = read_json(created).await;
    assert_eq!(created_spec, spec);

    let fetched = client
        .get(format!("{base}/api/v1/monitors/api-svc"))
        .bearer_auth("tok-read")
        .send()
        .await
        .unwrap();
    assert_eq!(fetched.status(), 200);
    assert_eq!(read_json::<MonitorSpec>(fetched).await, spec);

    let mut updated_spec = spec.clone();
    updated_spec.name = "API Service Renamed".to_owned();
    let updated = put_json(
        &client,
        format!("{base}/api/v1/monitors/api-svc"),
        "tok-admin",
        &updated_spec,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(updated.status(), 200);
    assert_eq!(read_json::<MonitorSpec>(updated).await, updated_spec);

    // 4. Notification Channel CRUD round-trip
    let channel = NotificationChannel {
        id: "ops-wh".to_owned(),
        name: "Ops Webhook".to_owned(),
        enabled: true,
        events: default_notification_events(),
        config: NotificationChannelKind::Webhook {
            url: "http://127.0.0.1:9999/hook".to_owned(),
            secret: Some("sec".to_owned()),
            headers: BTreeMap::new(),
        },
    };
    let ch_create = post_json(
        &client,
        format!("{base}/api/v1/notification-channels"),
        "tok-admin",
        &channel,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(ch_create.status(), 201);
    let ch_resp = client
        .get(format!("{base}/api/v1/notification-channels"))
        .bearer_auth("tok-read")
        .send()
        .await
        .unwrap();
    let ch_list: Vec<NotificationChannel> = read_json(ch_resp).await;
    assert_eq!(ch_list, vec![channel.clone()]);

    // 5. Wait for initial failure -> IncidentOpened in /api/v1/incidents
    let deadline = tokio::time::sleep(Duration::from_secs(3));
    tokio::pin!(deadline);
    let incident_id: i64 = loop {
        let resp = client
            .get(format!("{base}/api/v1/incidents"))
            .bearer_auth("tok-read")
            .send()
            .await
            .unwrap();
        let incs: Vec<serde_json::Value> = read_json(resp).await;
        if !incs.is_empty() {
            break incs[0]["id"].as_i64().unwrap();
        }
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for incident"),
            _ = tokio::time::sleep(Duration::from_millis(25)) => {}
        }
    };

    // 6. Responder ack + add note + overview + /metrics
    let ack = client
        .post(format!("{base}/api/v1/incidents/{incident_id}/ack"))
        .bearer_auth("tok-resp")
        .send()
        .await
        .unwrap();
    assert_eq!(ack.status(), 200);

    let note = post_json(
        &client,
        format!("{base}/api/v1/incidents/{incident_id}/notes"),
        "tok-resp",
        &serde_json::json!({ "author": "agent", "body": "restarting pod" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(note.status(), 201);

    let detail_resp = client
        .get(format!("{base}/api/v1/incidents/{incident_id}"))
        .bearer_auth("tok-read")
        .send()
        .await
        .unwrap();
    let detail: serde_json::Value = read_json(detail_resp).await;
    assert_eq!(detail["incident"]["state"], "acknowledged");
    assert_eq!(detail["notes"].as_array().unwrap().len(), 1);

    let overview_resp = client
        .get(format!("{base}/api/v1/overview?window_hours=24"))
        .bearer_auth("tok-read")
        .send()
        .await
        .unwrap();
    let overview: serde_json::Value = read_json(overview_resp).await;
    assert_eq!(overview["monitor_count"], 1);
    assert_eq!(overview["open_incidents"], 1);

    let metrics_text = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("upbeat_monitors_total 1"));
    assert!(metrics_text.contains("upbeat_incidents_open 1"));

    // 7. SSE stream with Last-Event-ID=1 replays missed events and streams live trigger_check recovery
    let mut sse_resp = client
        .get(format!("{base}/api/v1/events/stream"))
        .bearer_auth("tok-read")
        .header("Last-Event-ID", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);

    // Trigger immediate 200 OK check -> resolves incident -> live SSE receives incident_resolved
    healthy.store(true, Ordering::SeqCst);
    let trig = client
        .post(format!("{base}/api/v1/monitors/api-svc/check"))
        .bearer_auth("tok-resp")
        .send()
        .await
        .unwrap();
    assert_eq!(trig.status(), 200);

    let mut sse_acc = String::new();
    let sse_deadline = tokio::time::sleep(Duration::from_secs(3));
    tokio::pin!(sse_deadline);
    while !sse_acc.contains("incident_resolved") {
        tokio::select! {
            _ = &mut sse_deadline => panic!("timed out waiting for SSE incident_resolved; got: {sse_acc}"),
            chunk = sse_resp.chunk() => {
                if let Ok(Some(bytes)) = chunk {
                    sse_acc.push_str(&String::from_utf8_lossy(&bytes));
                }
            }
        }
    }
    assert!(sse_acc.contains("incident_acknowledged"));
    assert!(sse_acc.contains("incident_resolved"));

    // 8. Silence & Delete Monitor + Channel
    let sil = post_json(
        &client,
        format!("{base}/api/v1/monitors/api-svc/silence"),
        "tok-resp",
        &serde_json::json!({ "duration_secs": 30 }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(sil.status(), 200);

    let del_m = client
        .delete(format!("{base}/api/v1/monitors/api-svc"))
        .bearer_auth("tok-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(del_m.status(), 204);

    let del_c = client
        .delete(format!("{base}/api/v1/notification-channels/ops-wh"))
        .bearer_auth("tok-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(del_c.status(), 204);

    // 9. Embedded Status Page, SVG badge, Push endpoint & Rollups API
    let status_html = client
        .get(format!("{base}/status"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(status_html.contains("upbeat Status"));

    let push_spec = MonitorSpec {
        id: "cron-push".to_owned(),
        name: "Cron Push".to_owned(),
        group: None,
        tags: BTreeSet::new(),
        target: MonitorTarget::Push {
            token: "push-secret-123".to_owned(),
            grace_secs: 60,
        },
        interval_secs: 60,
        retry_interval_secs: None,
        timeout_ms: 1000,
        degraded_latency_ms: None,
        confirm_failures: 1,
        confirm_recoveries: 1,
        paused: false,
    };
    let p_create = post_json(
        &client,
        format!("{base}/api/v1/monitors"),
        "tok-admin",
        &push_spec,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(p_create.status(), 201);

    let bad_push = client
        .get(format!("{base}/api/v1/push/wrong-token"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_push.status(), 404);

    let ok_push = client
        .post(format!("{base}/api/v1/push/push-secret-123"))
        .body("finished")
        .send()
        .await
        .unwrap();
    assert_eq!(ok_push.status(), 200);
    let push_json: serde_json::Value = read_json(ok_push).await;
    assert_eq!(push_json["monitor_id"], "cron-push");
    assert_eq!(push_json["status"], "up");

    let badge = client
        .get(format!("{base}/badge/cron-push.svg"))
        .send()
        .await
        .unwrap();
    assert_eq!(badge.status(), 200);
    let svg = badge.text().await.unwrap();
    assert!(svg.contains("<svg") && svg.contains("Cron Push") && svg.contains("up"));

    let rollups_resp = client
        .get(format!("{base}/api/v1/monitors/cron-push/rollups?granularity=hourly"))
        .bearer_auth("tok-read")
        .send()
        .await
        .unwrap();
    assert_eq!(rollups_resp.status(), 200);

    server.abort();
    scheduler.shutdown().await.unwrap();
    target_srv.abort();
}
