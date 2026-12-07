use std::collections::BTreeSet;

use chrono::{Duration as ChronoDuration, Utc};
use upbeat::{
    ErrorClass, EventKind, MonitorSpec, MonitorTarget, ProbeResult, ProbeStatus, Storage,
    Transition, UpbeatConfig,
};

fn push_spec(id: &str, token: &str) -> MonitorSpec {
    MonitorSpec {
        id: id.to_owned(),
        name: format!("Push {id}"),
        group: Some("cron".to_owned()),
        tags: BTreeSet::new(),
        target: MonitorTarget::Push {
            token: token.to_owned(),
            grace_secs: 60,
        },
        interval_secs: 60,
        retry_interval_secs: None,
        timeout_ms: 1000,
        degraded_latency_ms: None,
        confirm_failures: 1,
        confirm_recoveries: 1,
        paused: false,
    }
}

#[test]
fn push_target_parse_display_and_toml_config() {
    let parsed = MonitorTarget::parse("push://cron-nightly-token", 200).unwrap();
    assert_eq!(parsed.to_string(), "push://cron-nightly-token");
    assert_eq!(parsed.tls_warn_days(), None);
    assert!(MonitorTarget::parse("push://", 200).is_err());

    let toml = r#"
[daemon]
db = "upbeat.db"

[daemon.watchdog]
url = "https://upbeat-edge.example.workers.dev/"
secret = "wd-secret"
interval_secs = 20

[daemon.retention]
raw_days = 7
rollup_interval_secs = 120

[[monitors]]
id = "nightly-backup"
push_token = "tok-backup"
grace_secs = 120
interval_secs = 3600
"#;
    let cfg = UpbeatConfig::from_toml_str(toml).unwrap();
    assert_eq!(
        cfg.daemon.watchdog.as_ref().unwrap().url,
        "https://upbeat-edge.example.workers.dev"
    );
    assert_eq!(cfg.daemon.retention.raw_days, 7);
    assert_eq!(cfg.daemon.retention.rollup_interval_secs, 120);
    assert_eq!(
        cfg.monitors[0].target,
        MonitorTarget::Push {
            token: "tok-backup".to_owned(),
            grace_secs: 120,
        }
    );

    // Invalid watchdog & empty push_token rejected
    assert!(
        UpbeatConfig::from_toml_str("[daemon.watchdog]\nurl=\"\"\nsecret=\"s\"").is_err()
    );
    assert!(
        UpbeatConfig::from_toml_str("[[monitors]]\nid=\"p\"\npush_token=\"  \"").is_err()
    );
    assert!(
        UpbeatConfig::from_toml_str(
            "[[monitors]]\nid=\"dup\"\nurl=\"https://a.com\"\npush_token=\"tok\""
        )
        .is_err()
    );
}

#[test]
fn storage_rollups_and_pruning_preserve_long_term_stats() {
    let mut store = Storage::open_in_memory().unwrap();
    let spec = push_spec("web", "tok-w");
    store.upsert_monitor(&spec).unwrap();

    let now = Utc::now();
    let old_time = now - ChronoDuration::days(20);

    // Insert 20 old checks across 10..=200 ms + 1 recent check
    for i in 1..=20u64 {
        let res = ProbeResult {
            monitor_id: "web".to_owned(),
            region: "local".to_owned(),
            status: if i == 20 {
                ProbeStatus::Down
            } else if i == 19 {
                ProbeStatus::Degraded
            } else {
                ProbeStatus::Up
            },
            latency_ms: i * 10,
            http_status: Some(200),
            error_class: None,
            error: None,
            response_headers: None,
            response_body_snippet: None,
            tls_expires_in_days: None,
            checked_at: old_time + ChronoDuration::seconds(i as i64),
        };
        store.record_check(&res, &Transition::None).unwrap();
    }

    let recent = ProbeResult {
        monitor_id: "web".to_owned(),
        region: "local".to_owned(),
        status: ProbeStatus::Up,
        latency_ms: 15,
        http_status: Some(200),
        error_class: None,
        error: None,
        response_headers: None,
        response_body_snippet: None,
        tls_expires_in_days: None,
        checked_at: now,
    };
    store.record_check(&recent, &Transition::None).unwrap();

    let written = store.compute_rollups().unwrap();
    assert!(written >= 4);

    let hourly = store.list_rollups("web", false, 10).unwrap();
    assert_eq!(hourly.len(), 2);
    // Ordered newest-first: [0] is today (1 check), [1] is 20 days ago (20 checks)
    assert_eq!(hourly[0].total_checks, 1);
    assert_eq!(hourly[1].total_checks, 20);
    assert_eq!(hourly[1].up_checks, 18);
    assert_eq!(hourly[1].degraded_checks, 1);
    assert_eq!(hourly[1].down_checks, 1);
    assert_eq!(hourly[1].p50_latency_ms, 100);
    assert_eq!(hourly[1].p95_latency_ms, 190);
    assert_eq!(hourly[1].p99_latency_ms, 200);
    assert_eq!(hourly[1].max_latency_ms, 200);

    let daily = store.list_rollups("web", true, 10).unwrap();
    assert_eq!(daily.len(), 2);

    // Prune raw checks older than 14 days
    let pruned = store
        .prune_old_checks(now - ChronoDuration::days(14), 100)
        .unwrap();
    assert_eq!(pruned, 20);

    // Rollups remain intact even after old raw checks are pruned
    let daily_after = store.list_rollups("web", true, 10).unwrap();
    assert_eq!(daily_after.len(), 2);
    assert_eq!(daily_after[1].total_checks, 20);
}

#[test]
fn push_ping_records_heartbeat_and_resolves_overdue_incident() {
    let mut store = Storage::open_in_memory().unwrap();
    store.upsert_monitor(&push_spec("cron-job", "secret-cron")).unwrap();

    assert!(store.last_push_ping("cron-job").unwrap().is_none());
    assert!(store.record_push_ping("unknown-token", None).is_err());

    // Simulate overdue failure opening an incident
    let overdue = ProbeResult {
        monitor_id: "cron-job".to_owned(),
        region: "push".to_owned(),
        status: ProbeStatus::Down,
        latency_ms: 0,
        http_status: None,
        error_class: Some(ErrorClass::Timeout),
        error: Some("push heartbeat overdue".to_owned()),
        response_headers: None,
        response_body_snippet: None,
        tls_expires_in_days: None,
        checked_at: Utc::now(),
    };
    store
        .record_check(
            &overdue,
            &Transition::Opened {
                failure_count: 1,
                last_error: Some("push heartbeat overdue".to_owned()),
            },
        )
        .unwrap();
    assert!(store.active_incident("cron-job").unwrap().is_some());

    // Incoming push ping resolves the incident automatically
    let (mon_id, res, events) = store
        .record_push_ping("secret-cron", Some("backup ok"))
        .unwrap();
    assert_eq!(mon_id, "cron-job");
    assert_eq!(res.status, ProbeStatus::Up);
    assert!(events.iter().any(|e| e.kind == EventKind::CheckPassed));
    assert!(events.iter().any(|e| e.kind == EventKind::IncidentResolved));
    assert!(store.active_incident("cron-job").unwrap().is_none());
    assert!(store.last_push_ping("cron-job").unwrap().is_some());
}
