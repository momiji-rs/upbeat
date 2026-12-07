//! SQLite persistence layer using WAL mode, additive migrations, and transactional batching.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Duration as ChronoDuration, Timelike, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::config::StatusPageConfig;
use crate::error::{Result, UpbeatError};
use crate::incident::Transition;
use crate::model::{
    ErrorClass, Event, EventKind, Incident, IncidentNote, IncidentPostmortem, IncidentState,
    IncidentUpdate, IncidentUpdatePhase, MaintenanceStatus, MaintenanceWindow, MonitorSpec,
    MonitorSummary, MonitorTarget, NotificationChannel, NotificationChannelKind, OutboxItem,
    OutboxStatus, ProbeResult, ProbeStatus, PublicIncident, PublicMonitorStatus,
    PublicStatusSnapshot, RollupBucket, Subscriber, SubscriberKind, SubscriberOutboxItem,
};

static TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS monitors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    group_name TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    target_json TEXT NOT NULL,
    interval_secs INTEGER NOT NULL,
    retry_interval_secs INTEGER,
    timeout_ms INTEGER NOT NULL,
    degraded_latency_ms INTEGER,
    confirm_failures INTEGER NOT NULL,
    confirm_recoveries INTEGER NOT NULL DEFAULT 1,
    paused INTEGER NOT NULL DEFAULT 0,
    silenced_until TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    region TEXT NOT NULL DEFAULT 'local',
    status TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    http_status INTEGER,
    error_class TEXT,
    error TEXT,
    tls_expires_in_days INTEGER,
    checked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checks_monitor_time
    ON checks(monitor_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    state TEXT NOT NULL,
    opened_at TEXT NOT NULL,
    resolved_at TEXT,
    failure_count INTEGER NOT NULL,
    error_class TEXT,
    last_error TEXT,
    diagnostics_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_monitor_state
    ON incidents(monitor_id, state);

CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_notes_incident
    ON incident_notes(incident_id, id ASC);

CREATE TABLE IF NOT EXISTS events (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    monitor_id TEXT NOT NULL,
    incident_id INTEGER,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_channels (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    events_json TEXT NOT NULL,
    config_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    event_seq_id INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    next_attempt_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_due
    ON notification_outbox(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS rollups_hourly (
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    bucket_start TEXT NOT NULL,
    total_checks INTEGER NOT NULL,
    up_checks INTEGER NOT NULL,
    degraded_checks INTEGER NOT NULL,
    down_checks INTEGER NOT NULL,
    avg_latency_ms REAL NOT NULL,
    p50_latency_ms INTEGER NOT NULL,
    p95_latency_ms INTEGER NOT NULL,
    p99_latency_ms INTEGER NOT NULL,
    max_latency_ms INTEGER NOT NULL,
    PRIMARY KEY (monitor_id, bucket_start)
);

CREATE TABLE IF NOT EXISTS rollups_daily (
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    bucket_start TEXT NOT NULL,
    total_checks INTEGER NOT NULL,
    up_checks INTEGER NOT NULL,
    degraded_checks INTEGER NOT NULL,
    down_checks INTEGER NOT NULL,
    avg_latency_ms REAL NOT NULL,
    p50_latency_ms INTEGER NOT NULL,
    p95_latency_ms INTEGER NOT NULL,
    p99_latency_ms INTEGER NOT NULL,
    max_latency_ms INTEGER NOT NULL,
    PRIMARY KEY (monitor_id, bucket_start)
);

CREATE TABLE IF NOT EXISTS push_heartbeats (
    monitor_id TEXT PRIMARY KEY REFERENCES monitors(id) ON DELETE CASCADE,
    last_ping_at TEXT NOT NULL,
    last_payload TEXT
);

CREATE TABLE IF NOT EXISTS incident_updates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    phase TEXT NOT NULL,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_updates_incident
    ON incident_updates(incident_id, id DESC);

CREATE TABLE IF NOT EXISTS maintenances (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    affected_monitors_json TEXT NOT NULL DEFAULT '[]',
    scheduled_start TEXT NOT NULL,
    scheduled_end TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subscribers (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    secret TEXT,
    confirmed INTEGER NOT NULL DEFAULT 0,
    confirm_token TEXT NOT NULL UNIQUE,
    unsubscribe_token TEXT NOT NULL UNIQUE,
    monitor_ids_json TEXT NOT NULL DEFAULT '[]',
    incident_id INTEGER REFERENCES incidents(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_subscribers_confirm
    ON subscribers(confirm_token);

CREATE INDEX IF NOT EXISTS idx_subscribers_unsub
    ON subscribers(unsubscribe_token);

CREATE TABLE IF NOT EXISTS subscriber_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subscriber_id TEXT NOT NULL REFERENCES subscribers(id) ON DELETE CASCADE,
    event_kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    next_attempt_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sub_outbox_due
    ON subscriber_outbox(status, next_attempt_at);
"#;

/// SQLite-backed store for monitors, checks, incidents, notes, and append-only events.
#[derive(Debug)]
pub struct Storage {
    conn: Connection,
}

impl Storage {
    /// Opens (or creates) a SQLite database at `path`, enables WAL mode, and runs migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    /// Opens an isolated in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;
        migrate_v02_columns(&conn)?;
        Ok(Self { conn })
    }

    /// Inserts or updates a monitor specification while preserving any active `silenced_until` window.
    pub fn upsert_monitor(&self, spec: &MonitorSpec) -> Result<()> {
        let target_json = serde_json::to_string(&spec.target)?;
        let tags_json = serde_json::to_string(&spec.tags)?;
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO monitors (
                id, name, group_name, tags_json, target_json, interval_secs,
                retry_interval_secs, timeout_ms, degraded_latency_ms,
                confirm_failures, confirm_recoveries, paused, created_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 group_name = excluded.group_name,
                 tags_json = excluded.tags_json,
                 target_json = excluded.target_json,
                 interval_secs = excluded.interval_secs,
                 retry_interval_secs = excluded.retry_interval_secs,
                 timeout_ms = excluded.timeout_ms,
                 degraded_latency_ms = excluded.degraded_latency_ms,
                 confirm_failures = excluded.confirm_failures,
                 confirm_recoveries = excluded.confirm_recoveries,
                 paused = excluded.paused",
            params![
                spec.id,
                spec.name,
                spec.group,
                tags_json,
                target_json,
                i64::try_from(spec.interval_secs).unwrap_or(i64::MAX),
                spec.retry_interval_secs
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                i64::try_from(spec.timeout_ms).unwrap_or(i64::MAX),
                spec.degraded_latency_ms
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                i64::from(spec.confirm_failures),
                i64::from(spec.confirm_recoveries),
                i64::from(spec.paused),
                now,
            ],
        )?;
        Ok(())
    }

    /// Lists all persisted monitors ordered by `id`.
    pub fn list_monitors(&self) -> Result<Vec<MonitorSpec>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, group_name, tags_json, target_json, interval_secs,
                    retry_interval_secs, timeout_ms, degraded_latency_ms,
                    confirm_failures, confirm_recoveries, paused
             FROM monitors ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], row_to_monitor)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Fetches a single monitor by ID, if present.
    pub fn get_monitor(&self, monitor_id: &str) -> Result<Option<MonitorSpec>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, group_name, tags_json, target_json, interval_secs,
                    retry_interval_secs, timeout_ms, degraded_latency_ms,
                    confirm_failures, confirm_recoveries, paused
             FROM monitors WHERE id = ?1",
        )?;
        stmt.query_row(params![monitor_id], row_to_monitor)
            .optional()
            .map_err(UpbeatError::from)
    }

    /// Fetches a single incident by ID, if present.
    pub fn get_incident(&self, incident_id: i64) -> Result<Option<Incident>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, monitor_id, state, opened_at, resolved_at, failure_count,
                    error_class, last_error, diagnostics_json, title, severity, postmortem_json
             FROM incidents WHERE id = ?1",
        )?;
        stmt.query_row(params![incident_id], row_to_incident)
            .optional()
            .map_err(UpbeatError::from)
    }

    /// Computes aggregated health and latency summary for `monitor_id` over the past `window_hours`.
    pub fn monitor_summary(&self, monitor_id: &str, window_hours: u32) -> Result<MonitorSummary> {
        let Some(spec) = self.get_monitor(monitor_id)? else {
            return Err(UpbeatError::NotFound(format!(
                "monitor `{monitor_id}` not found"
            )));
        };

        let hours = i64::from(window_hours.max(1));
        let cutoff = (Utc::now() - ChronoDuration::hours(hours)).to_rfc3339();
        let mut stmt = self.conn.prepare(
            "SELECT status, latency_ms
             FROM checks
             WHERE monitor_id = ?1 AND checked_at >= ?2",
        )?;
        let rows = stmt
            .query_map(params![monitor_id, cutoff], |row| {
                let status: String = row.get(0)?;
                let latency_raw: i64 = row.get(1)?;
                Ok((status, u64::try_from(latency_raw).unwrap_or(0)))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut up_checks = 0u64;
        let mut degraded_checks = 0u64;
        let mut down_checks = 0u64;
        let mut latencies = Vec::with_capacity(rows.len());
        let mut latency_sum: u128 = 0;

        for (status, lat) in rows {
            match status.as_str() {
                "up" => up_checks += 1,
                "degraded" => degraded_checks += 1,
                _ => down_checks += 1,
            }
            latencies.push(lat);
            latency_sum += u128::from(lat);
        }

        let total_checks = up_checks + degraded_checks + down_checks;
        let uptime_pct = if total_checks > 0 {
            Some(((up_checks + degraded_checks) as f64 / total_checks as f64) * 100.0)
        } else {
            None
        };
        let avg_latency_ms = if total_checks > 0 {
            Some(latency_sum as f64 / total_checks as f64)
        } else {
            None
        };
        let p95_latency_ms = if latencies.is_empty() {
            None
        } else {
            latencies.sort_unstable();
            let idx = ((latencies.len() as f64 * 0.95).ceil() as usize)
                .saturating_sub(1)
                .min(latencies.len() - 1);
            Some(latencies[idx])
        };

        let latest: Option<(ProbeStatus, u64, Option<i64>, DateTime<Utc>)> = self
            .conn
            .query_row(
                "SELECT status, latency_ms, tls_expires_in_days, checked_at
                 FROM checks
                 WHERE monitor_id = ?1
                 ORDER BY id DESC LIMIT 1",
                params![monitor_id],
                |row| {
                    let st_str: String = row.get(0)?;
                    let lat_raw: i64 = row.get(1)?;
                    let tls_days: Option<i64> = row.get(2)?;
                    let checked_str: String = row.get(3)?;
                    let status = match st_str.as_str() {
                        "up" => ProbeStatus::Up,
                        "degraded" => ProbeStatus::Degraded,
                        _ => ProbeStatus::Down,
                    };
                    Ok((
                        status,
                        u64::try_from(lat_raw).unwrap_or(0),
                        tls_days,
                        parse_rfc3339(&checked_str, 3)?,
                    ))
                },
            )
            .optional()?;

        let active_incident_id = self.active_incident(monitor_id)?.map(|inc| inc.id);

        Ok(MonitorSummary {
            monitor_id: spec.id,
            name: spec.name,
            group: spec.group,
            paused: spec.paused,
            total_checks,
            up_checks,
            degraded_checks,
            down_checks,
            uptime_pct,
            avg_latency_ms,
            p95_latency_ms,
            latest_status: latest.as_ref().map(|l| l.0),
            latest_latency_ms: latest.as_ref().map(|l| l.1),
            latest_tls_expires_in_days: latest.as_ref().and_then(|l| l.2),
            latest_checked_at: latest.map(|l| l.3),
            active_incident_id,
        })
    }

    /// Deletes a monitor and cascades to its checks and incidents. Returns `true` if a row existed.
    pub fn delete_monitor(&self, monitor_id: &str) -> Result<bool> {
        let affected = self
            .conn
            .execute("DELETE FROM monitors WHERE id = ?1", params![monitor_id])?;
        Ok(affected > 0)
    }

    /// Places `monitor_id` into maintenance silence until `until` and appends [`EventKind::MonitorSilenced`].
    pub fn silence_monitor(&mut self, monitor_id: &str, until: DateTime<Utc>) -> Result<Event> {
        let tx = self.conn.transaction()?;
        let until_str = until.to_rfc3339();
        let updated = tx.execute(
            "UPDATE monitors SET silenced_until = ?1 WHERE id = ?2",
            params![until_str, monitor_id],
        )?;
        if updated == 0 {
            return Err(UpbeatError::NotFound(format!(
                "monitor `{monitor_id}` not found"
            )));
        }
        let event = insert_event(
            &tx,
            EventKind::MonitorSilenced,
            monitor_id,
            None,
            json!({ "silenced_until": until_str }),
            Utc::now(),
        )?;
        enqueue_notifications_in_tx(&tx, std::slice::from_ref(&event))?;
        tx.commit()?;
        Ok(event)
    }

    /// Returns the configured maintenance silence expiry timestamp for `monitor_id`, if any.
    pub fn silenced_until(&self, monitor_id: &str) -> Result<Option<DateTime<Utc>>> {
        let raw: Option<Option<String>> = self
            .conn
            .query_row(
                "SELECT silenced_until FROM monitors WHERE id = ?1",
                params![monitor_id],
                |row| row.get(0),
            )
            .optional()?;
        match raw.flatten() {
            Some(ts) => {
                let dt = parse_rfc3339(&ts, 0)?;
                Ok(Some(dt))
            }
            None => Ok(None),
        }
    }

    /// Returns the currently active (`open` or `acknowledged`) incident for `monitor_id`, if any.
    pub fn active_incident(&self, monitor_id: &str) -> Result<Option<Incident>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, monitor_id, state, opened_at, resolved_at, failure_count,
                    error_class, last_error, diagnostics_json, title, severity, postmortem_json
             FROM incidents
             WHERE monitor_id = ?1 AND state IN ('open', 'acknowledged')
             ORDER BY id DESC
             LIMIT 1",
        )?;
        stmt.query_row(params![monitor_id], row_to_incident)
            .optional()
            .map_err(UpbeatError::from)
    }

    /// Persists a single probe result and its [`Transition`] atomically.
    pub fn record_check(
        &mut self,
        result: &ProbeResult,
        transition: &Transition,
    ) -> Result<Vec<Event>> {
        self.record_check_batch(&[(result.clone(), transition.clone(), None)])
    }

    /// Persists a batch of `(ProbeResult, Transition, tls_warn_days)` tuples in a single
    /// SQLite transaction and returns all emitted [`Event`]s.
    pub fn record_check_batch(
        &mut self,
        items: &[(ProbeResult, Transition, Option<u32>)],
    ) -> Result<Vec<Event>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let tx = self.conn.transaction()?;
        let mut events = Vec::with_capacity(items.len() * 2);

        for (result, transition, tls_warn_days) in items {
            let checked_at_str = result.checked_at.to_rfc3339();
            let error_class_str = result.error_class.map(ErrorClass::as_str);

            tx.execute(
                "INSERT INTO checks (
                    monitor_id, region, status, latency_ms, http_status,
                    error_class, error, tls_expires_in_days, checked_at
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    result.monitor_id,
                    result.region,
                    result.status.as_str(),
                    i64::try_from(result.latency_ms).unwrap_or(i64::MAX),
                    result.http_status.map(i64::from),
                    error_class_str,
                    result.error,
                    result.tls_expires_in_days,
                    checked_at_str,
                ],
            )?;

            let check_kind = match result.status {
                ProbeStatus::Up => EventKind::CheckPassed,
                ProbeStatus::Degraded => EventKind::CheckDegraded,
                ProbeStatus::Down => EventKind::CheckFailed,
            };
            let check_payload = json!({
                "region": result.region,
                "status": result.status,
                "latency_ms": result.latency_ms,
                "http_status": result.http_status,
                "error_class": result.error_class,
                "error": result.error,
                "tls_expires_in_days": result.tls_expires_in_days,
            });
            events.push(insert_event(
                &tx,
                check_kind,
                &result.monitor_id,
                None,
                check_payload,
                result.checked_at,
            )?);

            if let (Some(warn_days), Some(days_left)) = (tls_warn_days, result.tls_expires_in_days)
                && days_left <= i64::from(*warn_days)
            {
                events.push(insert_event(
                    &tx,
                    EventKind::CertExpiring,
                    &result.monitor_id,
                    None,
                    json!({
                        "expires_in_days": days_left,
                        "warn_days": warn_days,
                    }),
                    result.checked_at,
                )?);
            }

            match transition {
                Transition::None => {}
                Transition::Opened {
                    failure_count,
                    last_error,
                } => {
                    let diagnostics = build_diagnostics(result);
                    let diagnostics_json = serde_json::to_string(&diagnostics)?;
                    tx.execute(
                        "INSERT INTO incidents (
                            monitor_id, state, opened_at, resolved_at, failure_count,
                            error_class, last_error, diagnostics_json
                         )
                         VALUES (?1, 'open', ?2, NULL, ?3, ?4, ?5, ?6)",
                        params![
                            result.monitor_id,
                            checked_at_str,
                            i64::from(*failure_count),
                            error_class_str,
                            last_error,
                            diagnostics_json,
                        ],
                    )?;
                    let incident_id = tx.last_insert_rowid();
                    events.push(insert_event(
                        &tx,
                        EventKind::IncidentOpened,
                        &result.monitor_id,
                        Some(incident_id),
                        json!({
                            "failure_count": failure_count,
                            "error_class": result.error_class,
                            "last_error": last_error,
                            "diagnostics": diagnostics,
                        }),
                        result.checked_at,
                    )?);
                }
                Transition::StillOpen {
                    failure_count,
                    last_error,
                } => {
                    let diagnostics = build_diagnostics(result);
                    let diagnostics_json = serde_json::to_string(&diagnostics)?;
                    tx.execute(
                        "UPDATE incidents
                         SET failure_count = ?1, error_class = ?2, last_error = ?3, diagnostics_json = ?4
                         WHERE id = (
                             SELECT id FROM incidents
                             WHERE monitor_id = ?5 AND state IN ('open', 'acknowledged')
                             ORDER BY id DESC LIMIT 1
                         )",
                        params![
                            i64::from(*failure_count),
                            error_class_str,
                            last_error,
                            diagnostics_json,
                            result.monitor_id,
                        ],
                    )?;
                }
                Transition::Resolved {
                    recovered_after_failures,
                } => {
                    let active_id: Option<i64> = tx
                        .query_row(
                            "SELECT id FROM incidents
                             WHERE monitor_id = ?1 AND state IN ('open', 'acknowledged')
                             ORDER BY id DESC LIMIT 1",
                            params![result.monitor_id],
                            |row| row.get(0),
                        )
                        .optional()?;

                    if let Some(incident_id) = active_id {
                        tx.execute(
                            "UPDATE incidents SET state = 'resolved', resolved_at = ?1 WHERE id = ?2",
                            params![checked_at_str, incident_id],
                        )?;
                        events.push(insert_event(
                            &tx,
                            EventKind::IncidentResolved,
                            &result.monitor_id,
                            Some(incident_id),
                            json!({
                                "recovered_after_failures": recovered_after_failures,
                            }),
                            result.checked_at,
                        )?);
                    }
                }
            }
        }

        enqueue_notifications_in_tx(&tx, &events)?;
        enqueue_subscriber_events_in_tx(&tx, &events)?;
        tx.commit()?;
        Ok(events)
    }

    /// Records a [`EventKind::ConnectivityGuardTripped`] event when outbound connectivity loss is detected.
    pub fn record_connectivity_guard_tripped(
        &mut self,
        monitor_id: &str,
        baseline_errors: &[String],
    ) -> Result<Event> {
        let tx = self.conn.transaction()?;
        let event = insert_event(
            &tx,
            EventKind::ConnectivityGuardTripped,
            monitor_id,
            None,
            json!({ "baseline_errors": baseline_errors }),
            Utc::now(),
        )?;
        enqueue_notifications_in_tx(&tx, std::slice::from_ref(&event))?;
        tx.commit()?;
        Ok(event)
    }

    /// Lists incidents ordered newest-first. When `include_resolved` is false,
    /// only `open` and `acknowledged` incidents are returned.
    pub fn list_incidents(&self, include_resolved: bool) -> Result<Vec<Incident>> {
        let sql = if include_resolved {
            "SELECT id, monitor_id, state, opened_at, resolved_at, failure_count,
                    error_class, last_error, diagnostics_json, title, severity, postmortem_json
             FROM incidents ORDER BY id DESC"
        } else {
            "SELECT id, monitor_id, state, opened_at, resolved_at, failure_count,
                    error_class, last_error, diagnostics_json, title, severity, postmortem_json
             FROM incidents WHERE state IN ('open', 'acknowledged') ORDER BY id DESC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], row_to_incident)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Transitions an `open` incident to `acknowledged` and appends an [`EventKind::IncidentAcknowledged`] event.
    pub fn ack_incident(&mut self, incident_id: i64) -> Result<(Incident, Event)> {
        let tx = self.conn.transaction()?;
        let updated = tx.execute(
            "UPDATE incidents SET state = 'acknowledged' WHERE id = ?1 AND state = 'open'",
            params![incident_id],
        )?;
        if updated == 0 {
            return Err(UpbeatError::NotFound(format!(
                "open incident {incident_id} not found"
            )));
        }

        let incident = tx.query_row(
            "SELECT id, monitor_id, state, opened_at, resolved_at, failure_count,
                    error_class, last_error, diagnostics_json, title, severity, postmortem_json
             FROM incidents WHERE id = ?1",
            params![incident_id],
            row_to_incident,
        )?;

        let now = Utc::now();
        let event = insert_event(
            &tx,
            EventKind::IncidentAcknowledged,
            &incident.monitor_id,
            Some(incident.id),
            json!({ "incident_id": incident.id }),
            now,
        )?;
        enqueue_notifications_in_tx(&tx, std::slice::from_ref(&event))?;
        tx.commit()?;
        Ok((incident, event))
    }

    /// Appends a timeline note to an existing incident and emits [`EventKind::IncidentNoteAdded`].
    pub fn add_incident_note(
        &mut self,
        incident_id: i64,
        author: &str,
        body: &str,
    ) -> Result<(IncidentNote, Event)> {
        let tx = self.conn.transaction()?;
        let monitor_id: Option<String> = tx
            .query_row(
                "SELECT monitor_id FROM incidents WHERE id = ?1",
                params![incident_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(monitor_id) = monitor_id else {
            return Err(UpbeatError::NotFound(format!(
                "incident {incident_id} not found"
            )));
        };

        let now = Utc::now();
        let now_str = now.to_rfc3339();
        tx.execute(
            "INSERT INTO incident_notes (incident_id, author, body, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![incident_id, author, body, now_str],
        )?;
        let note_id = tx.last_insert_rowid();

        let note = IncidentNote {
            id: note_id,
            incident_id,
            author: author.to_owned(),
            body: body.to_owned(),
            created_at: now,
        };
        let event = insert_event(
            &tx,
            EventKind::IncidentNoteAdded,
            &monitor_id,
            Some(incident_id),
            json!({
                "note_id": note_id,
                "author": author,
                "body": body,
            }),
            now,
        )?;
        enqueue_notifications_in_tx(&tx, std::slice::from_ref(&event))?;
        tx.commit()?;
        Ok((note, event))
    }

    /// Lists timeline notes for `incident_id` ordered oldest-first.
    pub fn list_incident_notes(&self, incident_id: i64) -> Result<Vec<IncidentNote>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, incident_id, author, body, created_at
             FROM incident_notes
             WHERE incident_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![incident_id], |row| {
            let created_str: String = row.get(4)?;
            Ok(IncidentNote {
                id: row.get(0)?,
                incident_id: row.get(1)?,
                author: row.get(2)?,
                body: row.get(3)?,
                created_at: parse_rfc3339(&created_str, 4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Returns append-only events strictly after `since_seq_id` ordered ascending up to `limit`.
    pub fn list_events_since(&self, since_seq_id: i64, limit: usize) -> Result<Vec<Event>> {
        let mut stmt = self.conn.prepare(
            "SELECT seq_id, kind, monitor_id, incident_id, payload_json, created_at
             FROM events
             WHERE seq_id > ?1
             ORDER BY seq_id ASC
             LIMIT ?2",
        )?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![since_seq_id, limit_i64], row_to_event)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Inserts or updates a [`NotificationChannel`].
    pub fn upsert_notification_channel(&self, channel: &NotificationChannel) -> Result<()> {
        let events_json = serde_json::to_string(&channel.events)?;
        let config_json = serde_json::to_string(&channel.config)?;
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO notification_channels (id, name, enabled, events_json, config_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 enabled = excluded.enabled,
                 events_json = excluded.events_json,
                 config_json = excluded.config_json",
            params![
                channel.id,
                channel.name,
                i64::from(channel.enabled),
                events_json,
                config_json,
                now,
            ],
        )?;
        Ok(())
    }

    /// Fetches a notification channel by ID, if present.
    pub fn get_notification_channel(&self, id: &str) -> Result<Option<NotificationChannel>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, enabled, events_json, config_json
             FROM notification_channels WHERE id = ?1",
        )?;
        stmt.query_row(params![id], row_to_notification_channel)
            .optional()
            .map_err(UpbeatError::from)
    }

    /// Lists all configured notification channels ordered by `id`.
    pub fn list_notification_channels(&self) -> Result<Vec<NotificationChannel>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, enabled, events_json, config_json
             FROM notification_channels ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], row_to_notification_channel)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Deletes a notification channel (and cascades pending outbox rows).
    pub fn delete_notification_channel(&self, id: &str) -> Result<bool> {
        let affected = self
            .conn
            .execute("DELETE FROM notification_channels WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    /// Explicitly enqueues matching notifications for `events` into the outbox.
    pub fn enqueue_notifications_for_events(&mut self, events: &[Event]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let count = enqueue_notifications_in_tx(&tx, events)?;
        tx.commit()?;
        Ok(count)
    }

    /// Returns due `pending` outbox items whose `next_attempt_at <= now`.
    pub fn claim_due_outbox(&self, limit: usize) -> Result<Vec<OutboxItem>> {
        let now = Utc::now().to_rfc3339();
        let limit_i64 = i64::try_from(limit).unwrap_or(50);
        let mut stmt = self.conn.prepare(
            "SELECT id, channel_id, event_seq_id, payload_json, status, attempts,
                    last_error, next_attempt_at, created_at
             FROM notification_outbox
             WHERE status = 'pending' AND next_attempt_at <= ?1
             ORDER BY id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit_i64], row_to_outbox_item)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Marks an outbox item as `delivered`.
    pub fn mark_outbox_delivered(&self, outbox_id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE notification_outbox SET status = 'delivered', last_error = NULL WHERE id = ?1",
            params![outbox_id],
        )?;
        Ok(())
    }

    /// Records a failed delivery attempt and either schedules `next_attempt_at` or moves to `dead_letter`.
    pub fn mark_outbox_failed(
        &self,
        outbox_id: i64,
        error: &str,
        next_attempt_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        match next_attempt_at {
            Some(next) => {
                self.conn.execute(
                    "UPDATE notification_outbox
                     SET attempts = attempts + 1, last_error = ?1, next_attempt_at = ?2
                     WHERE id = ?3",
                    params![error, next.to_rfc3339(), outbox_id],
                )?;
            }
            None => {
                self.conn.execute(
                    "UPDATE notification_outbox
                     SET status = 'dead_letter', attempts = attempts + 1, last_error = ?1
                     WHERE id = ?2",
                    params![error, outbox_id],
                )?;
            }
        }
        Ok(())
    }

    /// Records a passive push heartbeat matching `token`, updates `push_heartbeats`,
    /// inserts an `up` check, resolves any active incident, and returns emitted events.
    pub fn record_push_ping(
        &mut self,
        token: &str,
        payload: Option<&str>,
    ) -> Result<(String, ProbeResult, Vec<Event>)> {
        let monitors = self.list_monitors()?;
        let matched = monitors.into_iter().find(|m| {
            matches!(&m.target, MonitorTarget::Push { token: t, .. } if t == token)
        });
        let Some(spec) = matched else {
            return Err(UpbeatError::NotFound(
                "invalid push heartbeat token".to_owned(),
            ));
        };

        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let result = ProbeResult {
            monitor_id: spec.id.clone(),
            region: "push".to_owned(),
            status: ProbeStatus::Up,
            latency_ms: 0,
            http_status: None,
            error_class: None,
            error: None,
            response_headers: None,
            response_body_snippet: None,
            tls_expires_in_days: None,
            checked_at: now,
        };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO push_heartbeats (monitor_id, last_ping_at, last_payload)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(monitor_id) DO UPDATE SET
                 last_ping_at = excluded.last_ping_at,
                 last_payload = excluded.last_payload",
            params![spec.id, now_str, payload],
        )?;

        tx.execute(
            "INSERT INTO checks (
                monitor_id, region, status, latency_ms, http_status,
                error_class, error, tls_expires_in_days, checked_at
             )
             VALUES (?1, 'push', 'up', 0, NULL, NULL, NULL, NULL, ?2)",
            params![spec.id, now_str],
        )?;

        let mut events = Vec::new();
        events.push(insert_event(
            &tx,
            EventKind::CheckPassed,
            &spec.id,
            None,
            json!({
                "region": "push",
                "status": "up",
                "payload": payload,
            }),
            now,
        )?);

        let active_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM incidents
                 WHERE monitor_id = ?1 AND state IN ('open', 'acknowledged')
                 ORDER BY id DESC LIMIT 1",
                params![spec.id],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(incident_id) = active_id {
            let failure_count: i64 = tx.query_row(
                "SELECT failure_count FROM incidents WHERE id = ?1",
                params![incident_id],
                |row| row.get(0),
            )?;
            tx.execute(
                "UPDATE incidents SET state = 'resolved', resolved_at = ?1 WHERE id = ?2",
                params![now_str, incident_id],
            )?;
            events.push(insert_event(
                &tx,
                EventKind::IncidentResolved,
                &spec.id,
                Some(incident_id),
                json!({
                    "recovered_after_failures": failure_count,
                    "via": "push_ping",
                }),
                now,
            )?);
        }

        enqueue_notifications_in_tx(&tx, &events)?;
        enqueue_subscriber_events_in_tx(&tx, &events)?;
        tx.commit()?;
        Ok((spec.id, result, events))
    }

    /// Returns the last push heartbeat timestamp for `monitor_id`, if any.
    pub fn last_push_ping(&self, monitor_id: &str) -> Result<Option<DateTime<Utc>>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT last_ping_at FROM push_heartbeats WHERE monitor_id = ?1",
                params![monitor_id],
                |row| row.get(0),
            )
            .optional()?;
        raw.as_deref().map(|s| parse_rfc3339(s, 0)).transpose().map_err(UpbeatError::from)
    }

    /// Aggregates raw checks into `rollups_hourly` and `rollups_daily` with exact p50/p95/p99/max latencies.
    pub fn compute_rollups(&mut self) -> Result<usize> {
        let rows: Vec<(String, String, u64, DateTime<Utc>)> = {
            let mut stmt = self
                .conn
                .prepare("SELECT monitor_id, status, latency_ms, checked_at FROM checks")?;
            let mapped = stmt.query_map([], |row| {
                let monitor_id: String = row.get(0)?;
                let status: String = row.get(1)?;
                let lat_raw: i64 = row.get(2)?;
                let checked_str: String = row.get(3)?;
                Ok((
                    monitor_id,
                    status,
                    u64::try_from(lat_raw).unwrap_or(0),
                    parse_rfc3339(&checked_str, 3)?,
                ))
            })?;
            mapped.collect::<std::result::Result<Vec<_>, _>>()?
        };

        if rows.is_empty() {
            return Ok(0);
        }

        let mut hourly: BTreeMap<(String, String), Vec<(String, u64)>> = BTreeMap::new();
        let mut daily: BTreeMap<(String, String), Vec<(String, u64)>> = BTreeMap::new();

        for (monitor_id, status, lat, dt) in rows {
            let hour_key = truncate_hour_rfc3339(dt);
            let day_key = truncate_day_rfc3339(dt);
            hourly
                .entry((monitor_id.clone(), hour_key))
                .or_default()
                .push((status.clone(), lat));
            daily
                .entry((monitor_id, day_key))
                .or_default()
                .push((status, lat));
        }

        let tx = self.conn.transaction()?;
        let mut written = 0usize;
        written += upsert_rollup_table(&tx, "rollups_hourly", hourly)?;
        written += upsert_rollup_table(&tx, "rollups_daily", daily)?;
        tx.commit()?;
        Ok(written)
    }

    /// Lists aggregated rollup buckets for `monitor_id` ordered newest-first.
    pub fn list_rollups(
        &self,
        monitor_id: &str,
        daily: bool,
        limit: usize,
    ) -> Result<Vec<RollupBucket>> {
        let table = if daily {
            "rollups_daily"
        } else {
            "rollups_hourly"
        };
        let sql = format!(
            "SELECT monitor_id, bucket_start, total_checks, up_checks, degraded_checks, down_checks,
                    avg_latency_ms, p50_latency_ms, p95_latency_ms, p99_latency_ms, max_latency_ms
             FROM {table}
             WHERE monitor_id = ?1
             ORDER BY bucket_start DESC
             LIMIT ?2"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(90);
        let rows = stmt.query_map(params![monitor_id, limit_i64], |row| {
            let bucket_str: String = row.get(1)?;
            Ok(RollupBucket {
                monitor_id: row.get(0)?,
                bucket_start: parse_rfc3339(&bucket_str, 1)?,
                total_checks: u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                up_checks: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                degraded_checks: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                down_checks: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                avg_latency_ms: row.get(6)?,
                p50_latency_ms: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                p95_latency_ms: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                p99_latency_ms: u64::try_from(row.get::<_, i64>(9)?).unwrap_or(0),
                max_latency_ms: u64::try_from(row.get::<_, i64>(10)?).unwrap_or(0),
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Deletes up to `batch_limit` raw check rows strictly older than `older_than`
    /// and invokes `PRAGMA incremental_vacuum(100)`.
    pub fn prune_old_checks(
        &mut self,
        older_than: DateTime<Utc>,
        batch_limit: usize,
    ) -> Result<usize> {
        let cutoff = older_than.to_rfc3339();
        let limit_i64 = i64::try_from(batch_limit.max(1)).unwrap_or(5000);
        let deleted = self.conn.execute(
            "DELETE FROM checks WHERE id IN (
                SELECT id FROM checks WHERE checked_at < ?1 ORDER BY id ASC LIMIT ?2
             )",
            params![cutoff, limit_i64],
        )?;
        self.conn.execute_batch("PRAGMA incremental_vacuum(100);")?;
        Ok(deleted)
    }

    /// Appends a public status update to an incident timeline and fans out subscriber notifications.
    pub fn add_incident_update(
        &mut self,
        incident_id: i64,
        phase: IncidentUpdatePhase,
        author: &str,
        body: &str,
    ) -> Result<IncidentUpdate> {
        let tx = self.conn.transaction()?;
        let existing: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT monitor_id, state, title FROM incidents WHERE id = ?1",
                params![incident_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((monitor_id, state_str, title)) = existing else {
            return Err(UpbeatError::NotFound(format!(
                "incident {incident_id} not found"
            )));
        };

        let now = Utc::now();
        let now_str = now.to_rfc3339();
        tx.execute(
            "INSERT INTO incident_updates (incident_id, phase, author, body, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![incident_id, phase.as_str(), author, body, now_str],
        )?;
        let update_id = tx.last_insert_rowid();

        if phase == IncidentUpdatePhase::Resolved && state_str != "resolved" {
            tx.execute(
                "UPDATE incidents SET state = 'resolved', resolved_at = COALESCE(resolved_at, ?1) WHERE id = ?2",
                params![now_str, incident_id],
            )?;
        }

        let update = IncidentUpdate {
            id: update_id,
            incident_id,
            phase,
            author: author.to_owned(),
            body: body.to_owned(),
            created_at: now,
        };

        let event_kind = if phase == IncidentUpdatePhase::Resolved {
            "incident_resolved"
        } else {
            "incident_updated"
        };
        let payload = json!({
            "event": event_kind,
            "incident_id": incident_id,
            "monitor_id": monitor_id,
            "title": title,
            "phase": phase.as_str(),
            "author": author,
            "body": body,
            "created_at": now_str,
        });
        enqueue_subscriber_event_for_targets(&tx, event_kind, Some(&monitor_id), Some(incident_id), &payload, now)?;

        tx.commit()?;
        Ok(update)
    }

    /// Lists status-page updates for `incident_id` ordered newest-first.
    pub fn list_incident_updates(&self, incident_id: i64) -> Result<Vec<IncidentUpdate>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, incident_id, phase, author, body, created_at
             FROM incident_updates
             WHERE incident_id = ?1
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(params![incident_id], |row| {
            let phase_str: String = row.get(2)?;
            let created_str: String = row.get(5)?;
            let phase = IncidentUpdatePhase::from_str(&phase_str).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Text,
                    Box::new(err),
                )
            })?;
            Ok(IncidentUpdate {
                id: row.get(0)?,
                incident_id: row.get(1)?,
                phase,
                author: row.get(3)?,
                body: row.get(4)?,
                created_at: parse_rfc3339(&created_str, 5)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Updates public display metadata (`title`, `severity`) and postmortem/RCA on an incident.
    pub fn update_incident_details(
        &self,
        incident_id: i64,
        title: Option<String>,
        severity: Option<String>,
        postmortem: Option<IncidentPostmortem>,
    ) -> Result<Incident> {
        let postmortem_json = postmortem
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let affected = self.conn.execute(
            "UPDATE incidents
             SET title = COALESCE(?1, title),
                 severity = COALESCE(?2, severity),
                 postmortem_json = COALESCE(?3, postmortem_json)
             WHERE id = ?4",
            params![title, severity, postmortem_json, incident_id],
        )?;
        if affected == 0 {
            return Err(UpbeatError::NotFound(format!(
                "incident {incident_id} not found"
            )));
        }
        self.get_incident(incident_id)?.ok_or_else(|| {
            UpbeatError::NotFound(format!("incident {incident_id} not found"))
        })
    }

    /// Inserts or updates a scheduled [`MaintenanceWindow`]. Enqueues subscriber notifications when newly scheduled.
    pub fn upsert_maintenance(&mut self, window: &MaintenanceWindow) -> Result<MaintenanceWindow> {
        let tx = self.conn.transaction()?;
        let existed: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM maintenances WHERE id = ?1)",
                params![window.id],
                |row| row.get::<_, i64>(0).map(|v| v != 0),
            )?;
        let affected_json = serde_json::to_string(&window.affected_monitors)?;
        let start_str = window.scheduled_start.to_rfc3339();
        let end_str = window.scheduled_end.to_rfc3339();
        let now = Utc::now();
        let now_str = now.to_rfc3339();

        tx.execute(
            "INSERT INTO maintenances (
                id, title, description, status, affected_monitors_json,
                scheduled_start, scheduled_end, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                description = excluded.description,
                status = excluded.status,
                affected_monitors_json = excluded.affected_monitors_json,
                scheduled_start = excluded.scheduled_start,
                scheduled_end = excluded.scheduled_end,
                updated_at = excluded.updated_at",
            params![
                window.id,
                window.title,
                window.description,
                window.status.as_str(),
                affected_json,
                start_str,
                end_str,
                now_str,
                now_str,
            ],
        )?;

        if !existed && window.status == MaintenanceStatus::Scheduled {
            let payload = json!({
                "event": "maintenance_scheduled",
                "maintenance_id": window.id,
                "title": window.title,
                "description": window.description,
                "affected_monitors": window.affected_monitors,
                "scheduled_start": start_str,
                "scheduled_end": end_str,
            });
            if window.affected_monitors.is_empty() {
                enqueue_subscriber_event_for_targets(&tx, "maintenance_scheduled", None, None, &payload, now)?;
            } else {
                // Deliver once per confirmed subscriber matching any affected monitor or all monitors.
                enqueue_maintenance_for_monitors(&tx, &window.affected_monitors, &payload, now)?;
            }
        }

        let stored = tx.query_row(
            "SELECT id, title, description, status, affected_monitors_json,
                    scheduled_start, scheduled_end, created_at, updated_at
             FROM maintenances WHERE id = ?1",
            params![window.id],
            row_to_maintenance,
        )?;
        tx.commit()?;
        Ok(stored)
    }

    /// Lists all maintenance windows ordered by scheduled start descending.
    pub fn list_maintenances(&self) -> Result<Vec<MaintenanceWindow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, title, description, status, affected_monitors_json,
                    scheduled_start, scheduled_end, created_at, updated_at
             FROM maintenances
             ORDER BY scheduled_start DESC",
        )?;
        let rows = stmt.query_map([], row_to_maintenance)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Fetches a maintenance window by ID, if present.
    pub fn get_maintenance(&self, id: &str) -> Result<Option<MaintenanceWindow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, title, description, status, affected_monitors_json,
                    scheduled_start, scheduled_end, created_at, updated_at
             FROM maintenances WHERE id = ?1",
        )?;
        stmt.query_row(params![id], row_to_maintenance)
            .optional()
            .map_err(UpbeatError::from)
    }

    /// Deletes a maintenance window by ID. Returns `true` if a row was removed.
    pub fn delete_maintenance(&self, id: &str) -> Result<bool> {
        let affected = self
            .conn
            .execute("DELETE FROM maintenances WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    /// Creates a new public status page subscriber and enqueues a confirmation email if `kind == Email`.
    pub fn create_subscriber(
        &mut self,
        kind: SubscriberKind,
        target: &str,
        secret: Option<String>,
        monitor_ids: Vec<String>,
        incident_id: Option<i64>,
        base_url: Option<&str>,
    ) -> Result<Subscriber> {
        let tx = self.conn.transaction()?;
        if let Some(inc_id) = incident_id {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM incidents WHERE id = ?1)",
                params![inc_id],
                |row| row.get::<_, i64>(0).map(|v| v != 0),
            )?;
            if !exists {
                return Err(UpbeatError::NotFound(format!("incident {inc_id} not found")));
            }
        }

        let id = generate_token("sub", target);
        let confirm_token = generate_token("cfm", target);
        let unsubscribe_token = generate_token("uns", target);
        let confirmed = kind != SubscriberKind::Email;
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let monitor_ids_json = serde_json::to_string(&monitor_ids)?;

        tx.execute(
            "INSERT INTO subscribers (
                id, kind, target, secret, confirmed, confirm_token, unsubscribe_token,
                monitor_ids_json, incident_id, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                kind.as_str(),
                target,
                secret,
                i64::from(confirmed),
                confirm_token,
                unsubscribe_token,
                monitor_ids_json,
                incident_id,
                now_str,
            ],
        )?;

        if kind == SubscriberKind::Email {
            let base = base_url.unwrap_or("").trim_end_matches('/');
            let confirm_url = format!("{base}/public/v1/confirm/{confirm_token}");
            let unsubscribe_url = format!("{base}/public/v1/unsubscribe/{unsubscribe_token}");
            let payload_json = serde_json::to_string(&json!({
                "event": "subscriber_confirm",
                "subscriber_id": id,
                "target": target,
                "confirm_token": confirm_token,
                "confirm_url": confirm_url,
                "unsubscribe_token": unsubscribe_token,
                "unsubscribe_url": unsubscribe_url,
                "incident_id": incident_id,
            }))?;
            tx.execute(
                "INSERT INTO subscriber_outbox (
                    subscriber_id, event_kind, payload_json, status, attempts, last_error, next_attempt_at, created_at
                 ) VALUES (?1, 'subscriber_confirm', ?2, 'pending', 0, NULL, ?3, ?3)",
                params![id, payload_json, now_str],
            )?;
        }

        tx.commit()?;
        Ok(Subscriber {
            id,
            kind,
            target: target.to_owned(),
            secret,
            confirmed,
            confirm_token,
            unsubscribe_token,
            monitor_ids,
            incident_id,
            created_at: now,
        })
    }

    /// Confirms an email subscriber via `confirm_token`. Returns `None` if token is unknown.
    pub fn confirm_subscriber(&self, confirm_token: &str) -> Result<Option<Subscriber>> {
        let updated = self.conn.execute(
            "UPDATE subscribers SET confirmed = 1 WHERE confirm_token = ?1",
            params![confirm_token],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, target, secret, confirmed, confirm_token, unsubscribe_token,
                    monitor_ids_json, incident_id, created_at
             FROM subscribers WHERE confirm_token = ?1",
        )?;
        stmt.query_row(params![confirm_token], row_to_subscriber)
            .optional()
            .map_err(UpbeatError::from)
    }

    /// Removes a subscriber using their persistent `unsubscribe_token`. Returns `true` if deleted.
    pub fn unsubscribe_by_token(&self, unsubscribe_token: &str) -> Result<bool> {
        let affected = self.conn.execute(
            "DELETE FROM subscribers WHERE unsubscribe_token = ?1",
            params![unsubscribe_token],
        )?;
        Ok(affected > 0)
    }

    /// Lists all subscribers ordered newest-first.
    pub fn list_subscribers(&self) -> Result<Vec<Subscriber>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, target, secret, confirmed, confirm_token, unsubscribe_token,
                    monitor_ids_json, incident_id, created_at
             FROM subscribers ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], row_to_subscriber)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Fetches a subscriber by ID.
    pub fn get_subscriber(&self, id: &str) -> Result<Option<Subscriber>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, target, secret, confirmed, confirm_token, unsubscribe_token,
                    monitor_ids_json, incident_id, created_at
             FROM subscribers WHERE id = ?1",
        )?;
        stmt.query_row(params![id], row_to_subscriber)
            .optional()
            .map_err(UpbeatError::from)
    }

    /// Deletes a subscriber by ID.
    pub fn delete_subscriber(&self, id: &str) -> Result<bool> {
        let affected = self
            .conn
            .execute("DELETE FROM subscribers WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    /// Claims up to `limit` due subscriber outbox records whose `next_attempt_at <= now`.
    pub fn claim_due_subscriber_outbox(&self, limit: usize) -> Result<Vec<SubscriberOutboxItem>> {
        let now_str = Utc::now().to_rfc3339();
        let limit_i64 = i64::try_from(limit.max(1)).unwrap_or(50);
        let mut stmt = self.conn.prepare(
            "SELECT id, subscriber_id, event_kind, payload_json, status, attempts, last_error, next_attempt_at, created_at
             FROM subscriber_outbox
             WHERE status = 'pending' AND next_attempt_at <= ?1
             ORDER BY id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now_str, limit_i64], row_to_subscriber_outbox_item)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(UpbeatError::from)
    }

    /// Marks a subscriber outbox item as delivered.
    pub fn mark_subscriber_outbox_delivered(&self, outbox_id: i64) -> Result<()> {
        let updated = self.conn.execute(
            "UPDATE subscriber_outbox
             SET status = 'delivered', attempts = attempts + 1, last_error = NULL
             WHERE id = ?1",
            params![outbox_id],
        )?;
        if updated == 0 {
            return Err(UpbeatError::NotFound(format!(
                "subscriber outbox item {outbox_id} not found"
            )));
        }
        Ok(())
    }

    /// Marks a subscriber outbox delivery attempt as failed and schedules retry or marks dead-lettered.
    pub fn mark_subscriber_outbox_failed(
        &self,
        outbox_id: i64,
        error: &str,
        next_attempt_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let updated = match next_attempt_at {
            Some(next) => self.conn.execute(
                "UPDATE subscriber_outbox
                 SET attempts = attempts + 1, last_error = ?1, next_attempt_at = ?2
                 WHERE id = ?3",
                params![error, next.to_rfc3339(), outbox_id],
            )?,
            None => self.conn.execute(
                "UPDATE subscriber_outbox
                 SET status = 'failed', attempts = attempts + 1, last_error = ?1
                 WHERE id = ?2",
                params![error, outbox_id],
            )?,
        };
        if updated == 0 {
            return Err(UpbeatError::NotFound(format!(
                "subscriber outbox item {outbox_id} not found"
            )));
        }
        Ok(())
    }

    /// Builds a sanitized public status snapshot honoring `public_monitors` and `public_groups`.
    pub fn public_status_snapshot(
        &self,
        cfg: &StatusPageConfig,
        region: &str,
    ) -> Result<PublicStatusSnapshot> {
        let specs = self.list_monitors()?;
        let allowed: Vec<MonitorSpec> = specs
            .into_iter()
            .filter(|m| is_monitor_public(m, cfg))
            .collect();
        let allowed_ids: HashSet<String> = allowed.iter().map(|m| m.id.clone()).collect();

        let mut monitors = Vec::with_capacity(allowed.len());
        let mut sla_90_sum = 0.0_f64;
        let mut sla_90_count = 0usize;

        for spec in &allowed {
            let summary24 = self.monitor_summary(&spec.id, 24)?;
            let summary90 = self.monitor_summary(&spec.id, 24 * 90)?;
            let latency_p50_ms = self.monitor_p50_24h(&spec.id)?;

            let mut daily_history = self.list_rollups(&spec.id, true, 90)?;
            daily_history.reverse();

            let mut hourly_buckets = self.list_rollups(&spec.id, false, 24)?;
            hourly_buckets.reverse();
            let hourly_sparkline: Vec<u64> = if hourly_buckets.is_empty() {
                summary24
                    .latest_latency_ms
                    .map(|v| vec![v])
                    .unwrap_or_default()
            } else {
                hourly_buckets
                    .iter()
                    .map(|b| b.avg_latency_ms.round().max(0.0) as u64)
                    .collect()
            };

            if let Some(pct90) = summary90.uptime_pct {
                sla_90_sum += pct90;
                sla_90_count += 1;
            }

            monitors.push(PublicMonitorStatus {
                id: spec.id.clone(),
                name: spec.name.clone(),
                group: spec.group.clone(),
                tags: spec.tags.clone(),
                latest_status: summary24.latest_status,
                uptime_pct_24h: summary24.uptime_pct,
                uptime_pct_90d: summary90.uptime_pct,
                latency_p50_ms,
                latency_p95_ms: summary24.p95_latency_ms,
                latest_latency_ms: summary24.latest_latency_ms,
                daily_history,
                hourly_sparkline,
                paused: spec.paused,
            });
        }

        let name_map: HashMap<String, String> = allowed
            .iter()
            .map(|m| (m.id.clone(), m.name.clone()))
            .collect();

        let all_incidents = self.list_incidents(true)?;
        let mut public_incidents = Vec::new();
        let mut open_incidents = 0usize;
        for inc in all_incidents {
            if !allowed_ids.contains(&inc.monitor_id) {
                continue;
            }
            if inc.state != IncidentState::Resolved {
                open_incidents += 1;
            }
            if public_incidents.len() < 30 || inc.state != IncidentState::Resolved {
                let updates = self.list_incident_updates(inc.id)?;
                let monitor_name = name_map
                    .get(&inc.monitor_id)
                    .cloned()
                    .unwrap_or_else(|| inc.monitor_id.clone());
                public_incidents.push(PublicIncident {
                    id: inc.id,
                    monitor_id: inc.monitor_id,
                    monitor_name,
                    title: inc.title,
                    severity: inc.severity,
                    state: inc.state,
                    opened_at: inc.opened_at,
                    resolved_at: inc.resolved_at,
                    last_error: inc.last_error,
                    updates,
                    postmortem: inc.postmortem,
                });
            }
        }

        let maintenances: Vec<MaintenanceWindow> = self
            .list_maintenances()?
            .into_iter()
            .filter(|m| {
                m.affected_monitors.is_empty()
                    || m.affected_monitors.iter().any(|id| allowed_ids.contains(id))
            })
            .collect();

        let overall_uptime_pct_90d = if sla_90_count > 0 {
            Some(sla_90_sum / sla_90_count as f64)
        } else {
            None
        };

        Ok(PublicStatusSnapshot {
            title: cfg.title.clone(),
            domain: cfg.domain.clone(),
            description: cfg.description.clone(),
            template: cfg.template,
            region: region.to_owned(),
            generated_at: Utc::now(),
            overall_uptime_pct_90d,
            open_incidents,
            monitors,
            incidents: public_incidents,
            maintenances,
        })
    }

    /// Returns a sanitized [`PublicIncident`] by ID if the monitor passes `cfg` public visibility filters.
    pub fn public_incident_detail(
        &self,
        cfg: &StatusPageConfig,
        incident_id: i64,
    ) -> Result<Option<PublicIncident>> {
        let Some(inc) = self.get_incident(incident_id)? else {
            return Ok(None);
        };
        let Some(spec) = self.get_monitor(&inc.monitor_id)? else {
            return Ok(None);
        };
        if !is_monitor_public(&spec, cfg) {
            return Ok(None);
        }
        let updates = self.list_incident_updates(inc.id)?;
        Ok(Some(PublicIncident {
            id: inc.id,
            monitor_id: inc.monitor_id,
            monitor_name: spec.name,
            title: inc.title,
            severity: inc.severity,
            state: inc.state,
            opened_at: inc.opened_at,
            resolved_at: inc.resolved_at,
            last_error: inc.last_error,
            updates,
            postmortem: inc.postmortem,
        }))
    }

    fn monitor_p50_24h(&self, monitor_id: &str) -> Result<Option<u64>> {
        let cutoff = (Utc::now() - ChronoDuration::hours(24)).to_rfc3339();
        let mut stmt = self.conn.prepare(
            "SELECT latency_ms FROM checks WHERE monitor_id = ?1 AND checked_at >= ?2",
        )?;
        let mut latencies: Vec<u64> = stmt
            .query_map(params![monitor_id, cutoff], |row| {
                let v: i64 = row.get(0)?;
                Ok(u64::try_from(v).unwrap_or(0))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if latencies.is_empty() {
            return Ok(None);
        }
        latencies.sort_unstable();
        Ok(Some(percentile(&latencies, 0.50)))
    }
}

fn is_monitor_public(spec: &MonitorSpec, cfg: &StatusPageConfig) -> bool {
    let by_id = cfg.public_monitors.is_empty()
        || cfg.public_monitors.iter().any(|id| id == &spec.id);
    let by_group = cfg.public_groups.is_empty()
        || spec
            .group
            .as_ref()
            .is_some_and(|g| cfg.public_groups.iter().any(|allowed| allowed == g));
    by_id && by_group
}

fn generate_token(prefix: &str, seed: &str) -> String {
    let seq = TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let now_nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(seed.as_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(now_nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let digest = hasher.finalize();
    format!("{prefix}_{}", hex::encode(&digest[..12]))
}

fn enqueue_subscriber_events_in_tx(tx: &Transaction<'_>, events: &[Event]) -> Result<usize> {
    let mut total = 0usize;
    for ev in events {
        match ev.kind {
            EventKind::IncidentOpened | EventKind::IncidentResolved => {
                let mut payload = ev.payload.clone();
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("event".to_owned(), json!(ev.kind.as_str()));
                    obj.insert("monitor_id".to_owned(), json!(ev.monitor_id));
                    obj.insert("incident_id".to_owned(), json!(ev.incident_id));
                    obj.insert("created_at".to_owned(), json!(ev.created_at.to_rfc3339()));
                }
                total += enqueue_subscriber_event_for_targets(
                    tx,
                    ev.kind.as_str(),
                    Some(&ev.monitor_id),
                    ev.incident_id,
                    &payload,
                    ev.created_at,
                )?;
            }
            _ => {}
        }
    }
    Ok(total)
}

fn enqueue_subscriber_event_for_targets(
    tx: &Transaction<'_>,
    event_kind: &str,
    monitor_id: Option<&str>,
    incident_id: Option<i64>,
    payload: &serde_json::Value,
    created_at: DateTime<Utc>,
) -> Result<usize> {
    let subs: Vec<(String, String, Option<i64>, String)> = {
        let mut stmt = tx.prepare(
            "SELECT id, monitor_ids_json, incident_id, unsubscribe_token
             FROM subscribers
             WHERE confirmed = 1",
        )?;
        let mapped = stmt.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
        mapped.collect::<std::result::Result<Vec<_>, _>>()?
    };

    if subs.is_empty() {
        return Ok(0);
    }

    let now_str = created_at.to_rfc3339();
    let mut insert_stmt = tx.prepare(
        "INSERT INTO subscriber_outbox (
            subscriber_id, event_kind, payload_json, status, attempts, last_error, next_attempt_at, created_at
         ) VALUES (?1, ?2, ?3, 'pending', 0, NULL, ?4, ?4)",
    )?;

    let mut count = 0usize;
    for (sub_id, mon_json, sub_inc_id, unsub_token) in subs {
        let matches = if let Some(target_inc) = sub_inc_id {
            incident_id == Some(target_inc)
        } else {
            let mon_list: Vec<String> = serde_json::from_str(&mon_json).unwrap_or_default();
            mon_list.is_empty()
                || monitor_id.is_some_and(|mid| mon_list.iter().any(|m| m == mid))
        };
        if !matches {
            continue;
        }
        let mut enriched = payload.clone();
        if let Some(obj) = enriched.as_object_mut() {
            obj.insert("unsubscribe_token".to_owned(), json!(unsub_token));
        }
        let payload_str = serde_json::to_string(&enriched)?;
        insert_stmt.execute(params![sub_id, event_kind, payload_str, now_str])?;
        count += 1;
    }
    Ok(count)
}

fn enqueue_maintenance_for_monitors(
    tx: &Transaction<'_>,
    affected_monitors: &[String],
    payload: &serde_json::Value,
    created_at: DateTime<Utc>,
) -> Result<usize> {
    let subs: Vec<(String, String, Option<i64>, String)> = {
        let mut stmt = tx.prepare(
            "SELECT id, monitor_ids_json, incident_id, unsubscribe_token
             FROM subscribers
             WHERE confirmed = 1 AND incident_id IS NULL",
        )?;
        let mapped = stmt.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
        mapped.collect::<std::result::Result<Vec<_>, _>>()?
    };

    let now_str = created_at.to_rfc3339();
    let mut insert_stmt = tx.prepare(
        "INSERT INTO subscriber_outbox (
            subscriber_id, event_kind, payload_json, status, attempts, last_error, next_attempt_at, created_at
         ) VALUES (?1, 'maintenance_scheduled', ?2, 'pending', 0, NULL, ?3, ?3)",
    )?;
    let mut count = 0usize;
    for (sub_id, mon_json, _, unsub_token) in subs {
        let mon_list: Vec<String> = serde_json::from_str(&mon_json).unwrap_or_default();
        let matches = mon_list.is_empty()
            || affected_monitors
                .iter()
                .any(|m| mon_list.iter().any(|sub_m| sub_m == m));
        if !matches {
            continue;
        }
        let mut enriched = payload.clone();
        if let Some(obj) = enriched.as_object_mut() {
            obj.insert("unsubscribe_token".to_owned(), json!(unsub_token));
        }
        let payload_str = serde_json::to_string(&enriched)?;
        insert_stmt.execute(params![sub_id, payload_str, now_str])?;
        count += 1;
    }
    Ok(count)
}

fn truncate_hour_rfc3339(dt: DateTime<Utc>) -> String {
    dt.date_naive()
        .and_hms_opt(dt.hour(), 0, 0)
        .map(|naive| DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc).to_rfc3339())
        .unwrap_or_else(|| dt.to_rfc3339())
}

fn truncate_day_rfc3339(dt: DateTime<Utc>) -> String {
    dt.date_naive()
        .and_hms_opt(0, 0, 0)
        .map(|naive| DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc).to_rfc3339())
        .unwrap_or_else(|| dt.to_rfc3339())
}

fn upsert_rollup_table(
    tx: &Transaction<'_>,
    table: &str,
    groups: BTreeMap<(String, String), Vec<(String, u64)>>,
) -> Result<usize> {
    let sql = format!(
        "INSERT OR REPLACE INTO {table} (
            monitor_id, bucket_start, total_checks, up_checks, degraded_checks, down_checks,
            avg_latency_ms, p50_latency_ms, p95_latency_ms, p99_latency_ms, max_latency_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
    );
    let mut stmt = tx.prepare(&sql)?;
    let mut count = 0usize;

    for ((monitor_id, bucket_start), items) in groups {
        let mut up = 0u64;
        let mut degraded = 0u64;
        let mut down = 0u64;
        let mut sum: u128 = 0;
        let mut latencies = Vec::with_capacity(items.len());

        for (status, lat) in items {
            match status.as_str() {
                "up" => up += 1,
                "degraded" => degraded += 1,
                _ => down += 1,
            }
            sum += u128::from(lat);
            latencies.push(lat);
        }

        let total = up + degraded + down;
        latencies.sort_unstable();
        let avg = sum as f64 / total as f64;
        let p50 = percentile(&latencies, 0.50);
        let p95 = percentile(&latencies, 0.95);
        let p99 = percentile(&latencies, 0.99);
        let max = *latencies.last().unwrap_or(&0);

        stmt.execute(params![
            monitor_id,
            bucket_start,
            i64::try_from(total).unwrap_or(i64::MAX),
            i64::try_from(up).unwrap_or(i64::MAX),
            i64::try_from(degraded).unwrap_or(i64::MAX),
            i64::try_from(down).unwrap_or(i64::MAX),
            avg,
            i64::try_from(p50).unwrap_or(i64::MAX),
            i64::try_from(p95).unwrap_or(i64::MAX),
            i64::try_from(p99).unwrap_or(i64::MAX),
            i64::try_from(max).unwrap_or(i64::MAX),
        ])?;
        count += 1;
    }

    Ok(count)
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn enqueue_notifications_in_tx(tx: &Transaction<'_>, events: &[Event]) -> Result<usize> {
    if events.is_empty() {
        return Ok(0);
    }
    let channels: Vec<(String, BTreeSet<EventKind>)> = {
        let mut stmt =
            tx.prepare("SELECT id, events_json FROM notification_channels WHERE enabled = 1")?;
        let mapped = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let events_str: String = row.get(1)?;
            let subscribed: BTreeSet<EventKind> = serde_json::from_str(&events_str).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    Box::new(err),
                )
            })?;
            Ok((id, subscribed))
        })?;
        mapped.collect::<std::result::Result<Vec<_>, _>>()?
    };

    if channels.is_empty() {
        return Ok(0);
    }

    let now_str = Utc::now().to_rfc3339();
    let mut enqueued = 0usize;
    let mut insert_stmt = tx.prepare(
        "INSERT INTO notification_outbox (
            channel_id, event_seq_id, payload_json, status, attempts, last_error, next_attempt_at, created_at
         )
         VALUES (?1, ?2, ?3, 'pending', 0, NULL, ?4, ?4)",
    )?;

    for event in events {
        let payload_json = serde_json::to_string(event)?;
        for (channel_id, subscribed) in &channels {
            if subscribed.contains(&event.kind) {
                insert_stmt.execute(params![channel_id, event.seq_id, payload_json, now_str])?;
                enqueued += 1;
            }
        }
    }
    Ok(enqueued)
}

fn migrate_v02_columns(conn: &Connection) -> Result<()> {
    ensure_column(conn, "monitors", "group_name", "group_name TEXT")?;
    ensure_column(
        conn,
        "monitors",
        "tags_json",
        "tags_json TEXT NOT NULL DEFAULT '[]'",
    )?;
    ensure_column(
        conn,
        "monitors",
        "retry_interval_secs",
        "retry_interval_secs INTEGER",
    )?;
    ensure_column(
        conn,
        "monitors",
        "degraded_latency_ms",
        "degraded_latency_ms INTEGER",
    )?;
    ensure_column(
        conn,
        "monitors",
        "confirm_recoveries",
        "confirm_recoveries INTEGER NOT NULL DEFAULT 1",
    )?;
    ensure_column(conn, "monitors", "paused", "paused INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "monitors", "silenced_until", "silenced_until TEXT")?;

    ensure_column(conn, "checks", "region", "region TEXT NOT NULL DEFAULT 'local'")?;
    ensure_column(conn, "checks", "error_class", "error_class TEXT")?;
    ensure_column(
        conn,
        "checks",
        "tls_expires_in_days",
        "tls_expires_in_days INTEGER",
    )?;

    ensure_column(conn, "incidents", "error_class", "error_class TEXT")?;
    ensure_column(conn, "incidents", "diagnostics_json", "diagnostics_json TEXT")?;
    ensure_column(conn, "incidents", "title", "title TEXT")?;
    ensure_column(conn, "incidents", "severity", "severity TEXT")?;
    ensure_column(conn, "incidents", "postmortem_json", "postmortem_json TEXT")?;
    Ok(())
}

fn ensure_column(
    conn: &Connection,
    table: &str,
    column: &str,
    alter_definition: &str,
) -> Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let existing = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if !existing.iter().any(|name| name == column) {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {alter_definition}"),
            [],
        )?;
    }
    Ok(())
}

fn build_diagnostics(result: &ProbeResult) -> serde_json::Value {
    json!({
        "region": result.region,
        "http_status": result.http_status,
        "latency_ms": result.latency_ms,
        "error_class": result.error_class,
        "response_headers": result.response_headers,
        "response_body_snippet": result.response_body_snippet,
    })
}

fn insert_event(
    tx: &Transaction<'_>,
    kind: EventKind,
    monitor_id: &str,
    incident_id: Option<i64>,
    payload: serde_json::Value,
    created_at: DateTime<Utc>,
) -> Result<Event> {
    let payload_json = serde_json::to_string(&payload)?;
    let created_str = created_at.to_rfc3339();
    tx.execute(
        "INSERT INTO events (kind, monitor_id, incident_id, payload_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![kind.as_str(), monitor_id, incident_id, payload_json, created_str],
    )?;
    let seq_id = tx.last_insert_rowid();
    Ok(Event {
        seq_id,
        kind,
        monitor_id: monitor_id.to_owned(),
        incident_id,
        payload,
        created_at,
    })
}

fn row_to_monitor(row: &rusqlite::Row<'_>) -> rusqlite::Result<MonitorSpec> {
    let tags_str: String = row.get(3)?;
    let target_str: String = row.get(4)?;
    let interval_raw: i64 = row.get(5)?;
    let retry_raw: Option<i64> = row.get(6)?;
    let timeout_raw: i64 = row.get(7)?;
    let degraded_raw: Option<i64> = row.get(8)?;
    let confirm_failures_raw: i64 = row.get(9)?;
    let confirm_recoveries_raw: i64 = row.get(10)?;
    let paused_raw: i64 = row.get(11)?;

    let tags: BTreeSet<String> = serde_json::from_str(&tags_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let target: MonitorTarget = serde_json::from_str(&target_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(err))
    })?;

    Ok(MonitorSpec {
        id: row.get(0)?,
        name: row.get(1)?,
        group: row.get(2)?,
        tags,
        target,
        interval_secs: u64::try_from(interval_raw).unwrap_or(30).max(1),
        retry_interval_secs: retry_raw.map(|v| u64::try_from(v).unwrap_or(5).max(1)),
        timeout_ms: u64::try_from(timeout_raw).unwrap_or(5000).max(1),
        degraded_latency_ms: degraded_raw.map(|v| u64::try_from(v).unwrap_or(0)),
        confirm_failures: u32::try_from(confirm_failures_raw).unwrap_or(2).max(1),
        confirm_recoveries: u32::try_from(confirm_recoveries_raw).unwrap_or(1).max(1),
        paused: paused_raw != 0,
    })
}

fn row_to_incident(row: &rusqlite::Row<'_>) -> rusqlite::Result<Incident> {
    let state_str: String = row.get(2)?;
    let opened_str: String = row.get(3)?;
    let resolved_str: Option<String> = row.get(4)?;
    let failure_count_raw: i64 = row.get(5)?;
    let error_class_str: Option<String> = row.get(6)?;
    let diagnostics_str: Option<String> = row.get(8)?;
    let title: Option<String> = row.get(9)?;
    let severity: Option<String> = row.get(10)?;
    let postmortem_str: Option<String> = row.get(11)?;

    let state = IncidentState::from_str(&state_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let opened_at = parse_rfc3339(&opened_str, 3)?;
    let resolved_at = resolved_str
        .as_deref()
        .map(|s| parse_rfc3339(s, 4))
        .transpose()?;
    let error_class = error_class_str
        .as_deref()
        .map(ErrorClass::from_str)
        .transpose()
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(err))
        })?;
    let diagnostics = diagnostics_str
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(err))
        })?;
    let postmortem: Option<IncidentPostmortem> = postmortem_str
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(11, rusqlite::types::Type::Text, Box::new(err))
        })?;

    Ok(Incident {
        id: row.get(0)?,
        monitor_id: row.get(1)?,
        state,
        opened_at,
        resolved_at,
        failure_count: u32::try_from(failure_count_raw).unwrap_or(0),
        error_class,
        last_error: row.get(7)?,
        diagnostics,
        title,
        severity,
        postmortem,
    })
}

fn row_to_maintenance(row: &rusqlite::Row<'_>) -> rusqlite::Result<MaintenanceWindow> {
    let status_str: String = row.get(3)?;
    let affected_str: String = row.get(4)?;
    let start_str: String = row.get(5)?;
    let end_str: String = row.get(6)?;
    let created_str: String = row.get(7)?;
    let updated_str: String = row.get(8)?;

    let status = MaintenanceStatus::from_str(&status_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let affected_monitors: Vec<String> = serde_json::from_str(&affected_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(err))
    })?;

    Ok(MaintenanceWindow {
        id: row.get(0)?,
        title: row.get(1)?,
        description: row.get(2)?,
        status,
        affected_monitors,
        scheduled_start: parse_rfc3339(&start_str, 5)?,
        scheduled_end: parse_rfc3339(&end_str, 6)?,
        created_at: parse_rfc3339(&created_str, 7)?,
        updated_at: parse_rfc3339(&updated_str, 8)?,
    })
}

fn row_to_subscriber(row: &rusqlite::Row<'_>) -> rusqlite::Result<Subscriber> {
    let kind_str: String = row.get(1)?;
    let confirmed_raw: i64 = row.get(4)?;
    let monitor_ids_str: String = row.get(7)?;
    let created_str: String = row.get(9)?;

    let kind = SubscriberKind::from_str(&kind_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let monitor_ids: Vec<String> = serde_json::from_str(&monitor_ids_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(err))
    })?;

    Ok(Subscriber {
        id: row.get(0)?,
        kind,
        target: row.get(2)?,
        secret: row.get(3)?,
        confirmed: confirmed_raw != 0,
        confirm_token: row.get(5)?,
        unsubscribe_token: row.get(6)?,
        monitor_ids,
        incident_id: row.get(8)?,
        created_at: parse_rfc3339(&created_str, 9)?,
    })
}

fn row_to_subscriber_outbox_item(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<SubscriberOutboxItem> {
    let payload_str: String = row.get(3)?;
    let status_str: String = row.get(4)?;
    let attempts_raw: i64 = row.get(5)?;
    let next_str: String = row.get(7)?;
    let created_str: String = row.get(8)?;

    let payload: serde_json::Value = serde_json::from_str(&payload_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let status = OutboxStatus::from_str(&status_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(err))
    })?;

    Ok(SubscriberOutboxItem {
        id: row.get(0)?,
        subscriber_id: row.get(1)?,
        event_kind: row.get(2)?,
        payload,
        status,
        attempts: u32::try_from(attempts_raw).unwrap_or(0),
        last_error: row.get(6)?,
        next_attempt_at: parse_rfc3339(&next_str, 7)?,
        created_at: parse_rfc3339(&created_str, 8)?,
    })
}

fn row_to_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<Event> {
    let kind_str: String = row.get(1)?;
    let payload_str: String = row.get(4)?;
    let created_str: String = row.get(5)?;

    let kind = EventKind::from_str(&kind_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let payload: serde_json::Value = serde_json::from_str(&payload_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let created_at = parse_rfc3339(&created_str, 5)?;

    Ok(Event {
        seq_id: row.get(0)?,
        kind,
        monitor_id: row.get(2)?,
        incident_id: row.get(3)?,
        payload,
        created_at,
    })
}

fn row_to_notification_channel(row: &rusqlite::Row<'_>) -> rusqlite::Result<NotificationChannel> {
    let enabled_raw: i64 = row.get(2)?;
    let events_str: String = row.get(3)?;
    let config_str: String = row.get(4)?;

    let events: BTreeSet<EventKind> = serde_json::from_str(&events_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let config: NotificationChannelKind = serde_json::from_str(&config_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(err))
    })?;

    Ok(NotificationChannel {
        id: row.get(0)?,
        name: row.get(1)?,
        enabled: enabled_raw != 0,
        events,
        config,
    })
}

fn row_to_outbox_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxItem> {
    let payload_str: String = row.get(3)?;
    let status_str: String = row.get(4)?;
    let attempts_raw: i64 = row.get(5)?;
    let next_str: String = row.get(7)?;
    let created_str: String = row.get(8)?;

    let payload: serde_json::Value = serde_json::from_str(&payload_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let status = OutboxStatus::from_str(&status_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(err))
    })?;

    Ok(OutboxItem {
        id: row.get(0)?,
        channel_id: row.get(1)?,
        event_seq_id: row.get(2)?,
        payload,
        status,
        attempts: u32::try_from(attempts_raw).unwrap_or(0),
        last_error: row.get(6)?,
        next_attempt_at: parse_rfc3339(&next_str, 7)?,
        created_at: parse_rfc3339(&created_str, 8)?,
    })
}

fn parse_rfc3339(raw: &str, col: usize) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(col, rusqlite::types::Type::Text, Box::new(err))
        })
}
