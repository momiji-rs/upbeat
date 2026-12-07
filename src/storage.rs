//! SQLite persistence layer using WAL mode and transactional check/incident/event writes.

use std::path::Path;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::json;

use crate::error::{Result, UpbeatError};
use crate::incident::Transition;
use crate::model::{
    Event, EventKind, Incident, IncidentState, MonitorSpec, ProbeResult, ProbeStatus,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS monitors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_json TEXT NOT NULL,
    interval_secs INTEGER NOT NULL,
    timeout_ms INTEGER NOT NULL,
    confirm_failures INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    http_status INTEGER,
    error TEXT,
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
    last_error TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_monitor_state
    ON incidents(monitor_id, state);

CREATE TABLE IF NOT EXISTS events (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    monitor_id TEXT NOT NULL,
    incident_id INTEGER,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"#;

/// SQLite-backed store for monitors, checks, incidents, and append-only events.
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
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self { conn })
    }

    /// Inserts or updates a monitor specification.
    pub fn upsert_monitor(&self, spec: &MonitorSpec) -> Result<()> {
        let target_json = serde_json::to_string(&spec.target)?;
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO monitors (id, name, target_json, interval_secs, timeout_ms, confirm_failures, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 target_json = excluded.target_json,
                 interval_secs = excluded.interval_secs,
                 timeout_ms = excluded.timeout_ms,
                 confirm_failures = excluded.confirm_failures",
            params![
                spec.id,
                spec.name,
                target_json,
                i64::try_from(spec.interval_secs).unwrap_or(i64::MAX),
                i64::try_from(spec.timeout_ms).unwrap_or(i64::MAX),
                i64::from(spec.confirm_failures),
                now,
            ],
        )?;
        Ok(())
    }

    /// Returns the currently active (`open` or `acknowledged`) incident for `monitor_id`, if any.
    pub fn active_incident(&self, monitor_id: &str) -> Result<Option<Incident>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, monitor_id, state, opened_at, resolved_at, failure_count, last_error
             FROM incidents
             WHERE monitor_id = ?1 AND state IN ('open', 'acknowledged')
             ORDER BY id DESC
             LIMIT 1",
        )?;
        stmt.query_row(params![monitor_id], row_to_incident)
            .optional()
            .map_err(UpbeatError::from)
    }

    /// Persists a probe result and its state machine [`Transition`] in a single transaction,
    /// returning all emitted append-only [`Event`] records.
    pub fn record_check(
        &mut self,
        result: &ProbeResult,
        transition: &Transition,
    ) -> Result<Vec<Event>> {
        let tx = self.conn.transaction()?;
        let checked_at_str = result.checked_at.to_rfc3339();

        tx.execute(
            "INSERT INTO checks (monitor_id, status, latency_ms, http_status, error, checked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                result.monitor_id,
                result.status.as_str(),
                i64::try_from(result.latency_ms).unwrap_or(i64::MAX),
                result.http_status.map(i64::from),
                result.error,
                checked_at_str,
            ],
        )?;

        let mut events = Vec::new();
        let check_kind = match result.status {
            ProbeStatus::Up => EventKind::CheckPassed,
            ProbeStatus::Down => EventKind::CheckFailed,
        };
        let check_payload = json!({
            "status": result.status,
            "latency_ms": result.latency_ms,
            "http_status": result.http_status,
            "error": result.error,
        });
        events.push(insert_event(
            &tx,
            check_kind,
            &result.monitor_id,
            None,
            check_payload,
            result.checked_at,
        )?);

        match transition {
            Transition::None => {}
            Transition::Opened {
                failure_count,
                last_error,
            } => {
                tx.execute(
                    "INSERT INTO incidents (monitor_id, state, opened_at, resolved_at, failure_count, last_error)
                     VALUES (?1, 'open', ?2, NULL, ?3, ?4)",
                    params![
                        result.monitor_id,
                        checked_at_str,
                        i64::from(*failure_count),
                        last_error,
                    ],
                )?;
                let incident_id = tx.last_insert_rowid();
                let payload = json!({
                    "failure_count": failure_count,
                    "last_error": last_error,
                });
                events.push(insert_event(
                    &tx,
                    EventKind::IncidentOpened,
                    &result.monitor_id,
                    Some(incident_id),
                    payload,
                    result.checked_at,
                )?);
            }
            Transition::StillOpen {
                failure_count,
                last_error,
            } => {
                tx.execute(
                    "UPDATE incidents
                     SET failure_count = ?1, last_error = ?2
                     WHERE id = (
                         SELECT id FROM incidents
                         WHERE monitor_id = ?3 AND state IN ('open', 'acknowledged')
                         ORDER BY id DESC LIMIT 1
                     )",
                    params![i64::from(*failure_count), last_error, result.monitor_id],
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
                    let payload = json!({
                        "recovered_after_failures": recovered_after_failures,
                    });
                    events.push(insert_event(
                        &tx,
                        EventKind::IncidentResolved,
                        &result.monitor_id,
                        Some(incident_id),
                        payload,
                        result.checked_at,
                    )?);
                }
            }
        }

        tx.commit()?;
        Ok(events)
    }

    /// Lists incidents ordered newest-first. When `include_resolved` is false,
    /// only `open` and `acknowledged` incidents are returned.
    pub fn list_incidents(&self, include_resolved: bool) -> Result<Vec<Incident>> {
        let sql = if include_resolved {
            "SELECT id, monitor_id, state, opened_at, resolved_at, failure_count, last_error
             FROM incidents ORDER BY id DESC"
        } else {
            "SELECT id, monitor_id, state, opened_at, resolved_at, failure_count, last_error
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
            "SELECT id, monitor_id, state, opened_at, resolved_at, failure_count, last_error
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
        tx.commit()?;
        Ok((incident, event))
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

fn row_to_incident(row: &rusqlite::Row<'_>) -> rusqlite::Result<Incident> {
    let state_str: String = row.get(2)?;
    let opened_str: String = row.get(3)?;
    let resolved_str: Option<String> = row.get(4)?;
    let failure_count_raw: i64 = row.get(5)?;

    let state = IncidentState::from_str(&state_str).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let opened_at = parse_rfc3339(&opened_str, 3)?;
    let resolved_at = resolved_str
        .as_deref()
        .map(|s| parse_rfc3339(s, 4))
        .transpose()?;

    Ok(Incident {
        id: row.get(0)?,
        monitor_id: row.get(1)?,
        state,
        opened_at,
        resolved_at,
        failure_count: u32::try_from(failure_count_raw).unwrap_or(0),
        last_error: row.get(6)?,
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

fn parse_rfc3339(raw: &str, col: usize) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(col, rusqlite::types::Type::Text, Box::new(err))
        })
}
