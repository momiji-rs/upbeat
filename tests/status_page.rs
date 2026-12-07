use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use upbeat::{
    ApiScope, ApiState, EmailProviderKind, HttpMethod, IncidentPostmortem, MaintenanceStatus,
    MaintenanceWindow, MonitorSpec, MonitorStateMachine, MonitorTarget, Notifier, NotifierWorker,
    ProbeResult, ProbeStatus, RemediationItem, Scheduler, SchedulerConfig, StatusPageConfig,
    StatusPageEmailConfig, StatusPageTemplate, Storage, StorageWriter, UpbeatConfig, build_router,
    sign_webhook_payload,
};

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn db(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "upbeat_status_page_{label}_{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        Self { path }
    }

    fn custom_html(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "upbeat_custom_{label}_{}.html",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
    }
}

fn http_monitor(id: &str, name: &str, group: Option<&str>) -> MonitorSpec {
    MonitorSpec {
        id: id.to_owned(),
        name: name.to_owned(),
        group: group.map(str::to_owned),
        tags: BTreeSet::new(),
        target: MonitorTarget::Http {
            url: "https://internal-secret.example.local/health?secret=xyz".to_owned(),
            expected_status_min: 200,
            expected_status_max: 299,
            method: HttpMethod::Get,
            headers: BTreeMap::from([("X-Internal-Secret".to_owned(), "super-secret".to_owned())]),
            body: None,
            follow_redirects: true,
            body_contains: None,
            body_not_contains: None,
            tls_warn_days: None,
        },
        interval_secs: 30,
        retry_interval_secs: None,
        timeout_ms: 2000,
        degraded_latency_ms: None,
        confirm_failures: 1,
        confirm_recoveries: 1,
        paused: false,
    }
}

async fn post_json<T: Serialize>(
    client: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
    body: &T,
) -> reqwest::Response {
    let mut req = client
        .post(url)
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(body).unwrap());
    if let Some(tok) = bearer {
        req = req.bearer_auth(tok);
    }
    req.send().await.unwrap()
}

async fn put_json<T: Serialize>(
    client: &reqwest::Client,
    url: &str,
    bearer: &str,
    body: &T,
) -> reqwest::Response {
    client
        .put(url)
        .bearer_auth(bearer)
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(body).unwrap())
        .send()
        .await
        .unwrap()
}

async fn decode_json<T: DeserializeOwned>(resp: reqwest::Response) -> T {
    let text = resp.text().await.unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn status_page_toml_config_parses_all_templates_and_validates() {
    for tpl in ["editorial", "telemetry", "bento", "matrix"] {
        let toml = format!(
            r#"
            [status_page]
            enabled = true
            template = "{tpl}"
            title = "Loopwise Status"
            domain = "status.loopwise.com"
            public_monitors = ["api"]
            [status_page.email]
            provider = "resend"
            api_url = "https://api.resend.com/emails"
            api_key = "re_123"
            from = "Loopwise <status@loopwise.com>"
            "#
        );
        let cfg = UpbeatConfig::from_toml_str(&toml).unwrap();
        assert_eq!(cfg.status_page.template.to_string(), tpl);
        assert_eq!(
            cfg.status_page.email.as_ref().unwrap().provider,
            EmailProviderKind::Resend
        );
    }

    assert!(UpbeatConfig::from_toml_str("[status_page]\ntemplate = \"unknown\"").is_err());
    assert!(
        UpbeatConfig::from_toml_str(
            "[status_page.email]\nfrom = \"\"\napi_url = \"https://api.resend.com/emails\""
        )
        .is_err()
    );
    assert!(
        UpbeatConfig::from_toml_str(
            "[status_page.email]\nfrom = \"a@b.c\"\napi_url = \"ftp://invalid\""
        )
        .is_err()
    );
}

#[tokio::test]
async fn public_status_templates_cache_headers_isolation_and_feeds() {
    let temp_db = TempFileGuard::db("templates");
    let custom_html = TempFileGuard::custom_html("override");
    std::fs::write(
        &custom_html.path,
        "<!doctype html><html><body>Custom: __UPBEAT_TITLE__ __UPBEAT_CONFIG__</body></html>",
    )
    .unwrap();

    let mut store = Storage::open(&temp_db.path).unwrap();
    store
        .upsert_monitor(&http_monitor("api", "Public API", Some("Core")))
        .unwrap();
    store
        .upsert_monitor(&MonitorSpec {
            id: "cron".to_owned(),
            name: "Private Cron".to_owned(),
            group: Some("Internal".to_owned()),
            tags: BTreeSet::new(),
            target: MonitorTarget::Push {
                token: "ultra-secret-push-token".to_owned(),
                grace_secs: 60,
            },
            interval_secs: 60,
            retry_interval_secs: None,
            timeout_ms: 1000,
            degraded_latency_ms: None,
            confirm_failures: 1,
            confirm_recoveries: 1,
            paused: false,
        })
        .unwrap();

    let mut machine = MonitorStateMachine::new(1);
    let fail = ProbeResult {
        monitor_id: "api".to_owned(),
        region: "fsn1".to_owned(),
        status: ProbeStatus::Down,
        latency_ms: 420,
        http_status: Some(503),
        error_class: None,
        error: Some("upstream timeout".to_owned()),
        tls_expires_in_days: None,
        response_headers: None,
        response_body_snippet: None,
        checked_at: Utc::now(),
    };
    let tr = machine.observe(&fail);
    store.record_check(&fail, &tr).unwrap();
    store.compute_rollups().unwrap();

    let status_cfg = StatusPageConfig {
        enabled: true,
        template: StatusPageTemplate::Editorial,
        title: "Loopwise Status".to_owned(),
        domain: Some("status.loopwise.com".to_owned()),
        description: "Platform Health".to_owned(),
        support_url: Some("https://support.loopwise.com".to_owned()),
        logo_url: None,
        custom_html_path: None,
        public_monitors: vec!["api".to_owned()],
        public_groups: vec!["Core".to_owned()],
        email: None,
    };

    let writer = StorageWriter::spawn(store, 10, 50);
    let sched = Scheduler::spawn(
        upbeat::Prober::new().unwrap(),
        writer.clone(),
        SchedulerConfig::default(),
    );

    let tokens = HashMap::from([
        ("ro".to_owned(), ApiScope::ReadOnly),
        ("resp".to_owned(), ApiScope::Responder),
        ("adm".to_owned(), ApiScope::Admin),
    ]);
    let state = ApiState::new(temp_db.path.clone(), writer.clone(), sched.clone(), tokens)
        .with_status_page(status_cfg.clone())
        .with_region("hetzner-fsn1");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let client = reqwest::Client::new();

    // Admin route requires auth while public routes succeed without auth
    let unauth_api = client
        .get(format!("{base}/api/v1/monitors"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_api.status(), 401);

    // Pre-compiled CSS + Cloudflare immutable cache header
    let css_res = client.get(format!("{base}/status.css")).send().await.unwrap();
    assert_eq!(css_res.status(), 200);
    assert!(
        css_res
            .headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    let css_body = css_res.text().await.unwrap();
    assert!(css_body.contains("bg-emerald-500"));

    // All 4 built-in templates render offline HTML with NO Tailwind CDN
    for tpl in ["editorial", "telemetry", "bento", "matrix"] {
        let res = client
            .get(format!("{base}/status?template={tpl}"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        assert!(
            res.headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("s-maxage=300")
        );
        let html = res.text().await.unwrap();
        assert!(html.contains("Loopwise Status"));
        assert!(!html.contains("cdn.tailwindcss.com"));
        assert!(html.contains("/status.css"));
    }

    // Add incident update & postmortem as Responder
    let upd_res = post_json(
        &client,
        &format!("{base}/api/v1/incidents/1/updates"),
        Some("resp"),
        &serde_json::json!({
            "phase": "identified",
            "author": "On-Call SRE",
            "body": "Identified upstream connection pool exhaustion."
        }),
    )
    .await;
    assert_eq!(upd_res.status(), 201);

    let pm_res = put_json(
        &client,
        &format!("{base}/api/v1/incidents/1/postmortem"),
        "resp",
        &serde_json::json!({
            "title": "API Gateway Latency Spike",
            "severity": "major",
            "postmortem": IncidentPostmortem {
                summary: "Elevated 503s for 12m.".to_owned(),
                root_cause: "Connection pool limit reached.".to_owned(),
                impact_summary: Some("4.1% requests failed".to_owned()),
                remediation: vec![RemediationItem {
                    item: "Raise pool limit".to_owned(),
                    owner: "Core".to_owned(),
                    status: "Done".to_owned(),
                }],
            }
        }),
    )
    .await;
    assert_eq!(pm_res.status(), 200);

    // Maintenance CRUD (POST -> GET -> PUT -> verified in feeds -> DELETE)
    let maint = MaintenanceWindow {
        id: "MAINT-1".to_owned(),
        title: "PostgreSQL Minor Upgrade".to_owned(),
        description: "Zero-downtime rolling upgrade".to_owned(),
        status: MaintenanceStatus::Scheduled,
        affected_monitors: vec!["api".to_owned()],
        scheduled_start: Utc::now() + ChronoDuration::hours(24),
        scheduled_end: Utc::now() + ChronoDuration::hours(25),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    let m_res = post_json(
        &client,
        &format!("{base}/api/v1/maintenances"),
        Some("resp"),
        &serde_json::json!({
            "id": maint.id,
            "title": maint.title,
            "description": maint.description,
            "status": maint.status,
            "affected_monitors": maint.affected_monitors,
            "scheduled_start": maint.scheduled_start,
            "scheduled_end": maint.scheduled_end,
        }),
    )
    .await;
    assert_eq!(m_res.status(), 201);

    let list_m: Vec<MaintenanceWindow> = decode_json(
        client
            .get(format!("{base}/api/v1/maintenances"))
            .bearer_auth("ro")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list_m.len(), 1);

    let upd_m = put_json(
        &client,
        &format!("{base}/api/v1/maintenances/MAINT-1"),
        "resp",
        &serde_json::json!({
            "id": "MAINT-1",
            "title": "PostgreSQL Minor Upgrade (Updated)",
            "description": "Updated rolling upgrade window",
            "status": MaintenanceStatus::InProgress,
            "affected_monitors": ["api"],
            "scheduled_start": maint.scheduled_start,
            "scheduled_end": maint.scheduled_end,
        }),
    )
    .await;
    assert_eq!(upd_m.status(), 200);

    // Public snapshot isolates private monitor & secrets, carries Orange Cloud headers
    let snap_res = client
        .get(format!("{base}/public/v1/status.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(snap_res.status(), 200);
    assert!(
        snap_res
            .headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("stale-if-error=86400")
    );
    let snap_text = snap_res.text().await.unwrap();
    assert!(snap_text.contains("Public API"));
    assert!(snap_text.contains("API Gateway Latency Spike"));
    assert!(snap_text.contains("PostgreSQL Minor Upgrade (Updated)"));
    assert!(!snap_text.contains("Private Cron"));
    assert!(!snap_text.contains("ultra-secret-push-token"));
    assert!(!snap_text.contains("internal-secret.example.local"));
    assert!(!snap_text.contains("super-secret"));

    // Incident HTML & JSON detail
    let inc_html = client
        .get(format!("{base}/incidents/1"))
        .send()
        .await
        .unwrap();
    assert_eq!(inc_html.status(), 200);
    let inc_json = client
        .get(format!("{base}/public/v1/incidents/1"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(inc_json.contains("Connection pool limit reached."));

    // RSS & Atom feeds
    let rss = client.get(format!("{base}/rss.xml")).send().await.unwrap();
    assert_eq!(rss.status(), 200);
    let rss_body = rss.text().await.unwrap();
    assert!(rss_body.contains("<rss version=\"2.0\">"));
    assert!(rss_body.contains("API Gateway Latency Spike"));

    let atom = client.get(format!("{base}/atom.xml")).send().await.unwrap();
    assert_eq!(atom.status(), 200);
    let atom_body = atom.text().await.unwrap();
    assert!(atom_body.contains("urn:upbeat:incident:1"));
    assert!(atom_body.contains("urn:upbeat:maintenance:MAINT-1"));

    // Delete maintenance as Admin
    let del_m = client
        .delete(format!("{base}/api/v1/maintenances/MAINT-1"))
        .bearer_auth("adm")
        .send()
        .await
        .unwrap();
    assert_eq!(del_m.status(), 204);

    // Custom HTML path rendering test
    let mut custom_cfg = status_cfg;
    custom_cfg.custom_html_path = Some(custom_html.path.clone());
    let rendered_custom = upbeat::render_status_page_for(&custom_cfg, None);
    assert!(rendered_custom.contains("Custom: Loopwise Status"));

    srv.abort();
    sched.shutdown().await.unwrap();
}

type SignedJsonLog = Arc<Mutex<Vec<(Option<String>, serde_json::Value)>>>;
type SignedBodyLog = Arc<Mutex<Vec<(Option<String>, String)>>>;

#[derive(Clone, Default)]
struct CapturedDeliveries {
    resend: Arc<Mutex<Vec<serde_json::Value>>>,
    email_webhook: SignedJsonLog,
    webhook: SignedBodyLog,
    slack: Arc<Mutex<Vec<serde_json::Value>>>,
    discord: Arc<Mutex<Vec<serde_json::Value>>>,
}

#[tokio::test]
async fn subscriber_double_opt_in_email_and_webhooks_e2e() {
    let captured = CapturedDeliveries::default();
    let cap_clone = captured.clone();

    let mock_router = Router::new()
        .route(
            "/resend",
            post({
                let cap = cap_clone.resend.clone();
                move |Json(body): Json<serde_json::Value>| async move {
                    cap.lock().unwrap().push(body);
                    "ok"
                }
            }),
        )
        .route(
            "/email-hook",
            post({
                let cap = cap_clone.email_webhook.clone();
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                    let sig = headers
                        .get("X-Upbeat-Signature-256")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    cap.lock().unwrap().push((sig, body));
                    "ok"
                }
            }),
        )
        .route(
            "/hook",
            post({
                let cap = cap_clone.webhook.clone();
                move |headers: HeaderMap, body: String| async move {
                    let sig = headers
                        .get("X-Upbeat-Signature-256")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    cap.lock().unwrap().push((sig, body));
                    "ok"
                }
            }),
        )
        .route(
            "/slack",
            post({
                let cap = cap_clone.slack.clone();
                move |Json(body): Json<serde_json::Value>| async move {
                    cap.lock().unwrap().push(body);
                    "ok"
                }
            }),
        )
        .route(
            "/discord",
            post({
                let cap = cap_clone.discord.clone();
                move |Json(body): Json<serde_json::Value>| async move {
                    cap.lock().unwrap().push(body);
                    "ok"
                }
            }),
        );

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_srv = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    let temp_db = TempFileGuard::db("subs");
    let mut store = Storage::open(&temp_db.path).unwrap();
    store
        .upsert_monitor(&http_monitor("api", "Public API", None))
        .unwrap();
    let mut machine = MonitorStateMachine::new(1);
    let fail = ProbeResult {
        monitor_id: "api".to_owned(),
        region: "fsn1".to_owned(),
        status: ProbeStatus::Down,
        latency_ms: 300,
        http_status: Some(500),
        error_class: None,
        error: Some("down".to_owned()),
        tls_expires_in_days: None,
        response_headers: None,
        response_body_snippet: None,
        checked_at: Utc::now(),
    };
    let tr = machine.observe(&fail);
    store.record_check(&fail, &tr).unwrap();

    let email_cfg = StatusPageEmailConfig {
        provider: EmailProviderKind::Resend,
        api_url: format!("http://{mock_addr}/resend"),
        api_key: Some("re_test".to_owned()),
        from: "Loopwise <status@loopwise.com>".to_owned(),
    };
    let status_cfg = StatusPageConfig {
        email: Some(email_cfg.clone()),
        ..StatusPageConfig::default()
    };

    let writer = StorageWriter::spawn(store, 10, 50);
    let sched = Scheduler::spawn(
        upbeat::Prober::new().unwrap(),
        writer.clone(),
        SchedulerConfig::default(),
    );
    let token = CancellationToken::new();
    let worker = NotifierWorker::spawn_with_email(
        Notifier::new().unwrap(),
        writer.clone(),
        Some(email_cfg),
        Duration::from_millis(30),
        3,
        token.clone(),
    );

    let api_state = ApiState::new(
        temp_db.path.clone(),
        writer.clone(),
        sched.clone(),
        HashMap::from([("adm".to_owned(), ApiScope::Admin)]),
    )
    .with_status_page(status_cfg);
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let base = format!("http://{api_addr}");
    let api_srv = tokio::spawn(async move {
        let _ = axum::serve(api_listener, build_router(api_state)).await;
    });

    let client = reqwest::Client::new();

    // Validation rejection on invalid target
    let bad_email = post_json(
        &client,
        &format!("{base}/public/v1/subscribe"),
        None,
        &serde_json::json!({ "kind": "email", "target": "not-an-email" }),
    )
    .await;
    assert_eq!(bad_email.status(), 400);

    // 1. Subscribe Email, Signed Webhook, Slack, and Discord
    let email_sub = post_json(
        &client,
        &format!("{base}/public/v1/subscribe"),
        None,
        &serde_json::json!({ "kind": "email", "target": "alice@example.com" }),
    )
    .await;
    assert_eq!(email_sub.status(), 201);
    assert_eq!(
        email_sub
            .headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    let email_json: serde_json::Value = decode_json(email_sub).await;
    assert_eq!(email_json["confirmed"], false);
    assert!(email_json.get("confirm_token").is_none());

    let wh_sub = post_json(
        &client,
        &format!("{base}/public/v1/subscribe"),
        None,
        &serde_json::json!({
            "kind": "webhook",
            "target": format!("http://{mock_addr}/hook"),
            "secret": "whsec_test"
        }),
    )
    .await;
    assert_eq!(wh_sub.status(), 201);

    let sl_sub = post_json(
        &client,
        &format!("{base}/public/v1/subscribe"),
        None,
        &serde_json::json!({
            "kind": "slack",
            "target": format!("http://{mock_addr}/slack"),
        }),
    )
    .await;
    assert_eq!(sl_sub.status(), 201);

    let dc_sub = post_json(
        &client,
        &format!("{base}/public/v1/subscribe"),
        None,
        &serde_json::json!({
            "kind": "discord",
            "target": format!("http://{mock_addr}/discord"),
        }),
    )
    .await;
    assert_eq!(dc_sub.status(), 201);

    // Wait for confirmation email at mock /resend
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if !captured.resend.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();

    let confirm_text = captured.resend.lock().unwrap()[0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let confirm_url = confirm_text
        .lines()
        .find(|l| l.contains("/public/v1/confirm/"))
        .unwrap()
        .trim()
        .to_owned();

    // Confirm email subscription
    let cfm_res = client.get(&confirm_url).send().await.unwrap();
    assert_eq!(cfm_res.status(), 200);
    assert!(cfm_res.text().await.unwrap().contains("Subscription Confirmed"));

    // Publish an incident update -> notifies confirmed Email, Webhook, Slack, Discord
    let upd_res = post_json(
        &client,
        &format!("{base}/api/v1/incidents/1/updates"),
        Some("adm"),
        &serde_json::json!({
            "phase": "monitoring",
            "author": "SRE",
            "body": "Failover completed."
        }),
    )
    .await;
    assert_eq!(upd_res.status(), 201);

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let e_len = captured.resend.lock().unwrap().len();
            let w_len = captured.webhook.lock().unwrap().len();
            let s_len = captured.slack.lock().unwrap().len();
            let d_len = captured.discord.lock().unwrap().len();
            if e_len >= 2 && w_len >= 1 && s_len >= 1 && d_len >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();

    {
        let wh = captured.webhook.lock().unwrap();
        let (sig, body) = &wh[0];
        let expected_sig = sign_webhook_payload("whsec_test", body.as_bytes());
        assert_eq!(sig.as_deref(), Some(expected_sig.as_str()));
        assert!(body.contains("Failover completed."));
    }

    // Extract unsubscribe link from incident email and unsubscribe
    let incident_email_text = captured.resend.lock().unwrap()[1]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let unsub_raw = incident_email_text
        .split("Unsubscribe: ")
        .nth(1)
        .unwrap()
        .trim();
    let unsub_url = if unsub_raw.starts_with('/') {
        format!("{base}{unsub_raw}")
    } else {
        unsub_raw.to_owned()
    };
    let unsub_res = client.get(&unsub_url).send().await.unwrap();
    assert_eq!(unsub_res.status(), 200);
    assert!(unsub_res.text().await.unwrap().contains("Unsubscribed"));

    // Verify EmailProviderKind::Webhook direct delivery with HMAC signature
    let sub_mem = writer
        .create_subscriber(
            upbeat::SubscriberKind::Email,
            "bob@example.com",
            None,
            vec![],
            None,
            Some("https://status.loopwise.com".to_owned()),
        )
        .await
        .unwrap();
    let items = writer.claim_due_subscriber_outbox(10).await.unwrap();
    let bob_item = items.into_iter().find(|i| i.subscriber_id == sub_mem.id).unwrap();
    let wh_email_cfg = StatusPageEmailConfig {
        provider: EmailProviderKind::Webhook,
        api_url: format!("http://{mock_addr}/email-hook"),
        api_key: Some("email_hmac_secret".to_owned()),
        from: "Status <status@loopwise.com>".to_owned(),
    };
    Notifier::new()
        .unwrap()
        .deliver_subscriber(&sub_mem, &bob_item, Some(&wh_email_cfg))
        .await
        .unwrap();
    {
        let email_wh = captured.email_webhook.lock().unwrap();
        assert_eq!(email_wh.len(), 1);
        assert!(email_wh[0].0.as_ref().unwrap().starts_with("sha256="));
    }

    // Delete remaining subscriber via admin DELETE
    let subs: Vec<serde_json::Value> = decode_json(
        client
            .get(format!("{base}/api/v1/subscribers"))
            .bearer_auth("adm")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(subs.len(), 4);
    let del_sub = client
        .delete(format!("{base}/api/v1/subscribers/{}", sub_mem.id))
        .bearer_auth("adm")
        .send()
        .await
        .unwrap();
    assert_eq!(del_sub.status(), 204);

    token.cancel();
    let _ = worker.await;
    api_srv.abort();
    mock_srv.abort();
    sched.shutdown().await.unwrap();
}

#[tokio::test]
async fn disabled_status_page_returns_404_on_public_routes() {
    let temp_db = TempFileGuard::db("disabled");
    let store = Storage::open(&temp_db.path).unwrap();
    let writer = StorageWriter::spawn(store, 10, 50);
    let sched = Scheduler::spawn(
        upbeat::Prober::new().unwrap(),
        writer.clone(),
        SchedulerConfig::default(),
    );
    let disabled_cfg = StatusPageConfig {
        enabled: false,
        ..StatusPageConfig::default()
    };
    let state = ApiState::new(temp_db.path.clone(), writer.clone(), sched.clone(), HashMap::new())
        .with_status_page(disabled_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let client = reqwest::Client::new();
    for path in ["/", "/status.css", "/public/v1/status.json", "/rss.xml", "/atom.xml"] {
        let res = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(res.status(), 404, "expected 404 for disabled {path}");
    }

    srv.abort();
    sched.shutdown().await.unwrap();
}
