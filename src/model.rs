//! Domain models for monitors, probe results, incidents, and events.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Result, UpbeatError};

/// Target endpoint to probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MonitorTarget {
    /// HTTP or HTTPS GET probe expecting a specific status code.
    Http {
        /// Full HTTP or HTTPS URL.
        url: String,
        /// Expected HTTP status code (e.g. 200).
        expected_status: u16,
    },
    /// Raw TCP handshake probe.
    Tcp {
        /// Target hostname or IP address.
        host: String,
        /// Target TCP port.
        port: u16,
    },
}

impl MonitorTarget {
    /// Parses a target string (`http://...`, `https://...`, or `tcp://host:port`).
    pub fn parse(raw: &str, expected_status: u16) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(UpbeatError::InvalidTarget("target cannot be empty".into()));
        }

        if let Some(rest) = trimmed.strip_prefix("tcp://") {
            let (host, port_str) = parse_host_port(rest)?;
            let port: u16 = port_str.parse().map_err(|_| {
                UpbeatError::InvalidTarget(format!("invalid TCP port `{port_str}` in `{raw}`"))
            })?;
            if port == 0 {
                return Err(UpbeatError::InvalidTarget(format!(
                    "TCP port cannot be 0 in `{raw}`"
                )));
            }
            return Ok(Self::Tcp { host, port });
        }

        if let Some(after_scheme) = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
        {
            let host_part = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
            if host_part.is_empty() {
                return Err(UpbeatError::InvalidTarget(format!(
                    "missing host in URL `{raw}`"
                )));
            }
            return Ok(Self::Http {
                url: trimmed.to_owned(),
                expected_status,
            });
        }

        Err(UpbeatError::InvalidTarget(format!(
            "unsupported scheme in `{raw}` (expected http://, https://, or tcp://)"
        )))
    }
}

fn parse_host_port(input: &str) -> Result<(String, &str)> {
    let authority = input.split('/').next().unwrap_or("");
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, remainder) = bracketed.split_once(']').ok_or_else(|| {
            UpbeatError::InvalidTarget(format!("unclosed IPv6 bracket in `{input}`"))
        })?;
        let port_str = remainder.strip_prefix(':').ok_or_else(|| {
            UpbeatError::InvalidTarget(format!("missing `:port` after IPv6 host in `{input}`"))
        })?;
        if host.is_empty() {
            return Err(UpbeatError::InvalidTarget(format!(
                "empty host in `{input}`"
            )));
        }
        return Ok((host.to_owned(), port_str));
    }

    let (host, port_str) = authority.rsplit_once(':').ok_or_else(|| {
        UpbeatError::InvalidTarget(format!("expected `host:port` in `{input}`"))
    })?;
    if host.is_empty() {
        return Err(UpbeatError::InvalidTarget(format!(
            "empty host in `{input}`"
        )));
    }
    Ok((host.to_owned(), port_str))
}

impl fmt::Display for MonitorTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http { url, .. } => f.write_str(url),
            Self::Tcp { host, port } => {
                if host.contains(':') {
                    write!(f, "tcp://[{host}]:{port}")
                } else {
                    write!(f, "tcp://{host}:{port}")
                }
            }
        }
    }
}

/// Configuration for a monitored endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorSpec {
    /// Stable monitor identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Probe target definition.
    pub target: MonitorTarget,
    /// Probe interval in seconds.
    pub interval_secs: u64,
    /// Probe timeout in milliseconds.
    pub timeout_ms: u64,
    /// Consecutive failures required before opening an incident.
    pub confirm_failures: u32,
}

/// Outcome status of a single probe execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    /// Target responded within expectations.
    Up,
    /// Target failed or timed out.
    Down,
}

impl ProbeStatus {
    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

impl fmt::Display for ProbeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result produced by a single probe execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    /// Identifier of the monitor that was checked.
    pub monitor_id: String,
    /// Probe outcome status.
    pub status: ProbeStatus,
    /// Measured round-trip latency in milliseconds.
    pub latency_ms: u64,
    /// Observed HTTP status code, if applicable.
    pub http_status: Option<u16>,
    /// Failure description when `status` is [`ProbeStatus::Down`].
    pub error: Option<String>,
    /// UTC timestamp when the probe completed.
    pub checked_at: DateTime<Utc>,
}

/// Lifecycle state of an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    /// Incident is active and unacknowledged.
    Open,
    /// Incident is active and acknowledged by an operator or agent.
    Acknowledged,
    /// Incident recovered and is closed.
    Resolved,
}

impl IncidentState {
    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
        }
    }
}

impl FromStr for IncidentState {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "open" => Ok(Self::Open),
            "acknowledged" => Ok(Self::Acknowledged),
            "resolved" => Ok(Self::Resolved),
            other => Err(UpbeatError::NotFound(format!(
                "unknown incident state `{other}`"
            ))),
        }
    }
}

impl fmt::Display for IncidentState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted outage incident for a monitor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    /// Unique auto-incremented incident identifier.
    pub id: i64,
    /// Monitor identifier associated with this incident.
    pub monitor_id: String,
    /// Current lifecycle state.
    pub state: IncidentState,
    /// UTC timestamp when the incident was opened.
    pub opened_at: DateTime<Utc>,
    /// UTC timestamp when the incident was resolved, if closed.
    pub resolved_at: Option<DateTime<Utc>>,
    /// Number of consecutive failures observed during the incident.
    pub failure_count: u32,
    /// Most recent error message observed during the incident.
    pub last_error: Option<String>,
}

/// Type of append-only event emitted by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Probe succeeded.
    CheckPassed,
    /// Probe failed.
    CheckFailed,
    /// Consecutive failures reached threshold and opened an incident.
    IncidentOpened,
    /// Operator or agent acknowledged an open incident.
    IncidentAcknowledged,
    /// Target recovered and closed the active incident.
    IncidentResolved,
}

impl EventKind {
    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CheckPassed => "check_passed",
            Self::CheckFailed => "check_failed",
            Self::IncidentOpened => "incident_opened",
            Self::IncidentAcknowledged => "incident_acknowledged",
            Self::IncidentResolved => "incident_resolved",
        }
    }
}

impl FromStr for EventKind {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "check_passed" => Ok(Self::CheckPassed),
            "check_failed" => Ok(Self::CheckFailed),
            "incident_opened" => Ok(Self::IncidentOpened),
            "incident_acknowledged" => Ok(Self::IncidentAcknowledged),
            "incident_resolved" => Ok(Self::IncidentResolved),
            other => Err(UpbeatError::NotFound(format!(
                "unknown event kind `{other}`"
            ))),
        }
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Append-only cursor-addressable event record for agent consumption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Monotonic sequence cursor for replay and streaming.
    pub seq_id: i64,
    /// Kind of event.
    pub kind: EventKind,
    /// Monitor identifier associated with the event.
    pub monitor_id: String,
    /// Incident identifier if this event relates to an incident.
    pub incident_id: Option<i64>,
    /// Structured JSON payload with event details.
    pub payload: serde_json::Value,
    /// UTC timestamp when the event was persisted.
    pub created_at: DateTime<Utc>,
}
