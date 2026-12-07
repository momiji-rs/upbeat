//! Domain models for monitors, probe results, incidents, and events.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Result, UpbeatError};

/// Supported HTTP methods for HTTP(S) probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// HTTP GET request.
    #[default]
    Get,
    /// HTTP HEAD request.
    Head,
    /// HTTP POST request.
    Post,
    /// HTTP PUT request.
    Put,
    /// HTTP DELETE request.
    Delete,
    /// HTTP PATCH request.
    Patch,
}

impl HttpMethod {
    /// Converts to [`reqwest::Method`].
    #[must_use]
    pub const fn as_reqwest(self) -> reqwest::Method {
        match self {
            Self::Get => reqwest::Method::GET,
            Self::Head => reqwest::Method::HEAD,
            Self::Post => reqwest::Method::POST,
            Self::Put => reqwest::Method::PUT,
            Self::Delete => reqwest::Method::DELETE,
            Self::Patch => reqwest::Method::PATCH,
        }
    }
}

impl FromStr for HttpMethod {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "DELETE" => Ok(Self::Delete),
            "PATCH" => Ok(Self::Patch),
            other => Err(UpbeatError::Config(format!(
                "unsupported HTTP method `{other}`"
            ))),
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_reqwest().as_str())
    }
}

const fn default_status_min() -> u16 {
    200
}

const fn default_status_max() -> u16 {
    299
}

const fn default_true() -> bool {
    true
}

const fn default_confirm_recoveries() -> u32 {
    1
}

const fn default_push_grace() -> u64 {
    60
}

/// Target endpoint to probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MonitorTarget {
    /// HTTP or HTTPS probe with method, headers, status range, body assertions, and TLS expiry inspection.
    Http {
        /// Full HTTP or HTTPS URL.
        url: String,
        /// HTTP method to send.
        #[serde(default)]
        method: HttpMethod,
        /// Custom request headers (sorted map for deterministic IaC diffs).
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// Optional request body payload.
        #[serde(default)]
        body: Option<String>,
        /// Minimum acceptable HTTP status code (inclusive).
        #[serde(default = "default_status_min")]
        expected_status_min: u16,
        /// Maximum acceptable HTTP status code (inclusive).
        #[serde(default = "default_status_max")]
        expected_status_max: u16,
        /// Whether to follow HTTP redirects (3xx).
        #[serde(default = "default_true")]
        follow_redirects: bool,
        /// Optional substring that must appear in the response body.
        #[serde(default)]
        body_contains: Option<String>,
        /// Optional substring that must NOT appear in the response body.
        #[serde(default)]
        body_not_contains: Option<String>,
        /// Optional TLS certificate expiry warning threshold in days.
        #[serde(default)]
        tls_warn_days: Option<u32>,
    },
    /// Raw TCP handshake probe.
    Tcp {
        /// Target hostname or IP address.
        host: String,
        /// Target TCP port.
        port: u16,
    },
    /// Passive push / heartbeat monitor expecting periodic pings on `/api/v1/push/{token}`.
    Push {
        /// Secret push token identifying this monitor.
        token: String,
        /// Extra grace period in seconds beyond `interval_secs` before marking overdue.
        #[serde(default = "default_push_grace")]
        grace_secs: u64,
    },
}

impl MonitorTarget {
    /// Parses a target string (`http://...`, `https://...`, or `tcp://host:port`).
    ///
    /// For HTTP(S) targets, `expected_status` sets both `expected_status_min` and
    /// `expected_status_max`, with default GET method and `follow_redirects = true`.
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
                method: HttpMethod::Get,
                headers: BTreeMap::new(),
                body: None,
                expected_status_min: expected_status,
                expected_status_max: expected_status,
                follow_redirects: true,
                body_contains: None,
                body_not_contains: None,
                tls_warn_days: None,
            });
        }

        if let Some(token) = trimmed.strip_prefix("push://") {
            let clean = token.trim();
            if clean.is_empty() {
                return Err(UpbeatError::InvalidTarget(
                    "push token cannot be empty".into(),
                ));
            }
            return Ok(Self::Push {
                token: clean.to_owned(),
                grace_secs: default_push_grace(),
            });
        }

        Err(UpbeatError::InvalidTarget(format!(
            "unsupported scheme in `{raw}` (expected http://, https://, tcp://, or push://)"
        )))
    }

    /// Returns `tls_warn_days` if this is an HTTP(S) target with certificate warning enabled.
    #[must_use]
    pub const fn tls_warn_days(&self) -> Option<u32> {
        match self {
            Self::Http { tls_warn_days, .. } => *tls_warn_days,
            Self::Tcp { .. } | Self::Push { .. } => None,
        }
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
            Self::Push { token, .. } => write!(f, "push://{token}"),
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
    /// Optional logical group name.
    #[serde(default)]
    pub group: Option<String>,
    /// Sorted unique tags for filtering and IaC stability.
    #[serde(default)]
    pub tags: BTreeSet<String>,
    /// Probe target definition.
    pub target: MonitorTarget,
    /// Normal probe interval in seconds.
    pub interval_secs: u64,
    /// Optional shorter retry interval in seconds while confirming consecutive failures.
    #[serde(default)]
    pub retry_interval_secs: Option<u64>,
    /// Probe timeout in milliseconds.
    pub timeout_ms: u64,
    /// Optional latency threshold in milliseconds above which a passing probe is marked `degraded`.
    #[serde(default)]
    pub degraded_latency_ms: Option<u64>,
    /// Consecutive failures required before opening an incident.
    pub confirm_failures: u32,
    /// Consecutive healthy probes required to resolve an active incident.
    #[serde(default = "default_confirm_recoveries")]
    pub confirm_recoveries: u32,
    /// Whether scheduling is paused for this monitor.
    #[serde(default)]
    pub paused: bool,
}

/// Outcome status of a single probe execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    /// Target responded within expectations and latency thresholds.
    Up,
    /// Target passed functional assertions but exceeded `degraded_latency_ms`.
    Degraded,
    /// Target failed or timed out.
    Down,
}

impl ProbeStatus {
    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Degraded => "degraded",
            Self::Down => "down",
        }
    }
}

impl fmt::Display for ProbeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Machine-readable classification of a probe failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// Request or TCP connection timed out.
    Timeout,
    /// DNS resolution failed.
    Dns,
    /// TCP connection could not be established.
    Connect,
    /// TLS handshake or certificate verification failed.
    Tls,
    /// HTTP status code fell outside the expected range.
    HttpStatus,
    /// HTTP response body failed `body_contains` or `body_not_contains` assertions.
    BodyAssertion,
    /// Unclassified error.
    Other,
}

impl ErrorClass {
    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Dns => "dns",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::HttpStatus => "http_status",
            Self::BodyAssertion => "body_assertion",
            Self::Other => "other",
        }
    }
}

impl FromStr for ErrorClass {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "timeout" => Ok(Self::Timeout),
            "dns" => Ok(Self::Dns),
            "connect" => Ok(Self::Connect),
            "tls" => Ok(Self::Tls),
            "http_status" => Ok(Self::HttpStatus),
            "body_assertion" => Ok(Self::BodyAssertion),
            "other" => Ok(Self::Other),
            other => Err(UpbeatError::NotFound(format!(
                "unknown error class `{other}`"
            ))),
        }
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result produced by a single probe execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    /// Identifier of the monitor that was checked.
    pub monitor_id: String,
    /// Probe region identifier (e.g. `"local"` or `"eu-central"`).
    pub region: String,
    /// Probe outcome status.
    pub status: ProbeStatus,
    /// Measured round-trip latency in milliseconds.
    pub latency_ms: u64,
    /// Observed HTTP status code, if applicable.
    pub http_status: Option<u16>,
    /// Failure classification when `status` is [`ProbeStatus::Down`].
    pub error_class: Option<ErrorClass>,
    /// Failure description when `status` is [`ProbeStatus::Down`].
    pub error: Option<String>,
    /// Truncated response headers captured on HTTP assertion failures.
    pub response_headers: Option<BTreeMap<String, String>>,
    /// Truncated response body snippet captured on HTTP assertion failures.
    pub response_body_snippet: Option<String>,
    /// Remaining days until peer TLS leaf certificate expires, if inspected.
    pub tls_expires_in_days: Option<i64>,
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

/// Structured postmortem remediation action item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationItem {
    /// Concrete follow-up action item.
    pub item: String,
    /// Owning team or person.
    pub owner: String,
    /// Tracking status (e.g. `"Done"`, `"In Progress"`, `"Planned"`).
    pub status: String,
}

/// Structured postmortem / Root Cause Analysis attached to an incident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentPostmortem {
    /// Executive incident summary.
    pub summary: String,
    /// Technical root cause explanation.
    pub root_cause: String,
    /// Optional customer-facing impact summary.
    #[serde(default)]
    pub impact_summary: Option<String>,
    /// Follow-up remediation tasks.
    #[serde(default)]
    pub remediation: Vec<RemediationItem>,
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
    /// Latest failure classification, if available.
    pub error_class: Option<ErrorClass>,
    /// Most recent error message observed during the incident.
    pub last_error: Option<String>,
    /// Structured diagnostic snapshot captured from the failing probe.
    pub diagnostics: Option<serde_json::Value>,
    /// Optional human-readable incident title displayed on the public status page.
    #[serde(default)]
    pub title: Option<String>,
    /// Optional severity label (`minor`, `major`, `critical`).
    #[serde(default)]
    pub severity: Option<String>,
    /// Optional structured postmortem / RCA details.
    #[serde(default)]
    pub postmortem: Option<IncidentPostmortem>,
}

/// Timeline annotation attached to an incident by a human or agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentNote {
    /// Unique note identifier.
    pub id: i64,
    /// Associated incident identifier.
    pub incident_id: i64,
    /// Author label (e.g. `"cli"`, `"agent"`, or operator name).
    pub author: String,
    /// Note contents.
    pub body: String,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Type of append-only event emitted by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Probe succeeded within latency thresholds.
    CheckPassed,
    /// Probe passed functional assertions but exceeded degraded latency threshold.
    CheckDegraded,
    /// Probe failed.
    CheckFailed,
    /// Consecutive failures reached threshold and opened an incident.
    IncidentOpened,
    /// Operator or agent acknowledged an open incident.
    IncidentAcknowledged,
    /// Note was added to an incident timeline.
    IncidentNoteAdded,
    /// Target recovered and closed the active incident.
    IncidentResolved,
    /// Peer TLS certificate is nearing or past expiration.
    CertExpiring,
    /// Monitor was placed into maintenance silence.
    MonitorSilenced,
    /// Self-connectivity guard detected outbound network loss and suppressed incident opening.
    ConnectivityGuardTripped,
}

impl EventKind {
    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CheckPassed => "check_passed",
            Self::CheckDegraded => "check_degraded",
            Self::CheckFailed => "check_failed",
            Self::IncidentOpened => "incident_opened",
            Self::IncidentAcknowledged => "incident_acknowledged",
            Self::IncidentNoteAdded => "incident_note_added",
            Self::IncidentResolved => "incident_resolved",
            Self::CertExpiring => "cert_expiring",
            Self::MonitorSilenced => "monitor_silenced",
            Self::ConnectivityGuardTripped => "connectivity_guard_tripped",
        }
    }
}

impl FromStr for EventKind {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "check_passed" => Ok(Self::CheckPassed),
            "check_degraded" => Ok(Self::CheckDegraded),
            "check_failed" => Ok(Self::CheckFailed),
            "incident_opened" => Ok(Self::IncidentOpened),
            "incident_acknowledged" => Ok(Self::IncidentAcknowledged),
            "incident_note_added" => Ok(Self::IncidentNoteAdded),
            "incident_resolved" => Ok(Self::IncidentResolved),
            "cert_expiring" => Ok(Self::CertExpiring),
            "monitor_silenced" => Ok(Self::MonitorSilenced),
            "connectivity_guard_tripped" => Ok(Self::ConnectivityGuardTripped),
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

const fn default_channel_enabled() -> bool {
    true
}

/// Default set of event kinds that trigger outbound notifications.
#[must_use]
pub fn default_notification_events() -> BTreeSet<EventKind> {
    BTreeSet::from([
        EventKind::IncidentOpened,
        EventKind::IncidentResolved,
        EventKind::CertExpiring,
        EventKind::ConnectivityGuardTripped,
    ])
}

/// Delivery transport configuration for a [`NotificationChannel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NotificationChannelKind {
    /// Generic HTTP POST webhook with optional HMAC-SHA256 signing and custom headers.
    Webhook {
        /// Destination HTTP(S) endpoint URL.
        url: String,
        /// Optional HMAC-SHA256 shared secret for `X-Upbeat-Signature-256`.
        #[serde(default)]
        secret: Option<String>,
        /// Optional custom HTTP headers.
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
    /// Telegram Bot API `sendMessage` transport.
    Telegram {
        /// Telegram bot token.
        bot_token: String,
        /// Destination chat or channel ID.
        chat_id: String,
    },
    /// Discord incoming webhook transport.
    Discord {
        /// Discord webhook URL.
        webhook_url: String,
    },
    /// Slack incoming webhook transport.
    Slack {
        /// Slack webhook URL.
        webhook_url: String,
    },
}

/// Configured outbound notification destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationChannel {
    /// Stable channel identifier (used for IaC and CRUD APIs).
    pub id: String,
    /// Human-readable channel name.
    pub name: String,
    /// Whether this channel actively receives queued notifications.
    #[serde(default = "default_channel_enabled")]
    pub enabled: bool,
    /// Event kinds subscribed by this channel.
    #[serde(default = "default_notification_events")]
    pub events: BTreeSet<EventKind>,
    /// Transport-specific configuration.
    pub config: NotificationChannelKind,
}

/// Delivery lifecycle state of an outbox item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    /// Waiting to be delivered or retried.
    Pending,
    /// Successfully delivered to the destination transport.
    Delivered,
    /// Exhausted retry budget and moved to dead-letter state.
    DeadLetter,
}

impl OutboxStatus {
    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::DeadLetter => "dead_letter",
        }
    }
}

impl FromStr for OutboxStatus {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "pending" => Ok(Self::Pending),
            "delivered" => Ok(Self::Delivered),
            "dead_letter" => Ok(Self::DeadLetter),
            other => Err(UpbeatError::NotFound(format!(
                "unknown outbox status `{other}`"
            ))),
        }
    }
}

impl fmt::Display for OutboxStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted outbound notification delivery item in the SQLite outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxItem {
    /// Unique outbox row identifier.
    pub id: i64,
    /// Target [`NotificationChannel`] ID.
    pub channel_id: String,
    /// Source [`Event::seq_id`].
    pub event_seq_id: i64,
    /// Serialized [`Event`] JSON payload.
    pub payload: serde_json::Value,
    /// Current delivery state.
    pub status: OutboxStatus,
    /// Number of failed delivery attempts so far.
    pub attempts: u32,
    /// Error from the most recent failed attempt, if any.
    pub last_error: Option<String>,
    /// Earliest UTC timestamp for the next delivery attempt.
    pub next_attempt_at: DateTime<Utc>,
    /// UTC timestamp when the outbox row was enqueued.
    pub created_at: DateTime<Utc>,
}

/// Aggregated monitor health & latency summary over a time window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorSummary {
    /// Monitor identifier.
    pub monitor_id: String,
    /// Monitor display name.
    pub name: String,
    /// Optional group name.
    pub group: Option<String>,
    /// Whether monitoring is paused.
    pub paused: bool,
    /// Total checks recorded within the window.
    pub total_checks: u64,
    /// Number of `up` checks within the window.
    pub up_checks: u64,
    /// Number of `degraded` checks within the window.
    pub degraded_checks: u64,
    /// Number of `down` checks within the window.
    pub down_checks: u64,
    /// Percentage of non-down checks `(up + degraded) / total * 100.0`, if `total_checks > 0`.
    pub uptime_pct: Option<f64>,
    /// Mean latency in milliseconds within the window.
    pub avg_latency_ms: Option<f64>,
    /// 95th percentile latency in milliseconds within the window.
    pub p95_latency_ms: Option<u64>,
    /// Most recent probe status, if any check has been recorded.
    pub latest_status: Option<ProbeStatus>,
    /// Most recent probe latency in milliseconds.
    pub latest_latency_ms: Option<u64>,
    /// Most recent inspected TLS certificate remaining days.
    pub latest_tls_expires_in_days: Option<i64>,
    /// UTC timestamp of the most recent probe.
    pub latest_checked_at: Option<DateTime<Utc>>,
    /// Active (`open` or `acknowledged`) incident ID, if any.
    pub active_incident_id: Option<i64>,
}

/// Aggregated hourly or daily rollup bucket for long-term uptime and latency history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RollupBucket {
    /// Monitor identifier.
    pub monitor_id: String,
    /// UTC start timestamp of the hour or day bucket.
    pub bucket_start: DateTime<Utc>,
    /// Total checks aggregated into this bucket.
    pub total_checks: u64,
    /// Number of `up` checks.
    pub up_checks: u64,
    /// Number of `degraded` checks.
    pub degraded_checks: u64,
    /// Number of `down` checks.
    pub down_checks: u64,
    /// Mean latency in milliseconds.
    pub avg_latency_ms: f64,
    /// 50th percentile latency in milliseconds.
    pub p50_latency_ms: u64,
    /// 95th percentile latency in milliseconds.
    pub p95_latency_ms: u64,
    /// 99th percentile latency in milliseconds.
    pub p99_latency_ms: u64,
    /// Maximum latency in milliseconds.
    pub max_latency_ms: u64,
}

/// Permission level assigned to an API bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiScope {
    /// Read-only access to status, incidents, events, and read MCP tools/resources.
    ReadOnly,
    /// Responder access (ReadOnly + ack incidents, add notes, trigger checks, silence monitors).
    Responder,
    /// Full administrative access (Responder + monitor and notification channel CRUD).
    Admin,
}

impl ApiScope {
    /// Returns `true` if `self` satisfies the `required` permission level.
    #[must_use]
    pub const fn allows(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Admin, _)
                | (Self::Responder, Self::ReadOnly | Self::Responder)
                | (Self::ReadOnly, Self::ReadOnly)
        )
    }
}

/// Ordering requirement check: `EventKind` needs `Ord` for `BTreeSet<EventKind>`.
impl Ord for EventKind {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for EventKind {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Visual preset template available for the embedded public status page.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusPageTemplate {
    /// Concept A: Minimal Editorial single-column layout with Light/Dark toggle.
    #[default]
    Editorial,
    /// Concept B: Dark Obsidian Telemetry developer console with sparklines and sticky sidebar.
    Telemetry,
    /// Concept C: Warm Modern Bento SaaS layout with tabbed views and incident drawer.
    Bento,
    /// Concept D: High-contrast Swiss Technical Matrix with live search and group filter.
    Matrix,
}

impl StatusPageTemplate {
    /// Returns the canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Editorial => "editorial",
            Self::Telemetry => "telemetry",
            Self::Bento => "bento",
            Self::Matrix => "matrix",
        }
    }
}

impl FromStr for StatusPageTemplate {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "editorial" => Ok(Self::Editorial),
            "telemetry" => Ok(Self::Telemetry),
            "bento" => Ok(Self::Bento),
            "matrix" => Ok(Self::Matrix),
            other => Err(UpbeatError::Config(format!(
                "unknown status page template `{other}` (expected editorial, telemetry, bento, or matrix)"
            ))),
        }
    }
}

impl fmt::Display for StatusPageTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported HTTP email API transports for public status page subscriptions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailProviderKind {
    /// Built-in Resend Emails API format (`POST /emails` with Bearer API key).
    #[default]
    Resend,
    /// Generic HTTP JSON webhook delivering `{ from, to, subject, html, text, event, payload }`.
    Webhook,
}

/// Lifecycle phase of a human- or agent-authored public incident update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentUpdatePhase {
    /// Root cause is currently being investigated.
    Investigating,
    /// Root cause has been identified and mitigation is underway.
    Identified,
    /// Fix has been deployed and system behavior is being monitored.
    Monitoring,
    /// Incident is fully resolved and normal service restored.
    Resolved,
}

impl IncidentUpdatePhase {
    /// Returns the canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Investigating => "investigating",
            Self::Identified => "identified",
            Self::Monitoring => "monitoring",
            Self::Resolved => "resolved",
        }
    }
}

impl FromStr for IncidentUpdatePhase {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "investigating" => Ok(Self::Investigating),
            "identified" => Ok(Self::Identified),
            "monitoring" => Ok(Self::Monitoring),
            "resolved" => Ok(Self::Resolved),
            other => Err(UpbeatError::NotFound(format!(
                "unknown incident update phase `{other}`"
            ))),
        }
    }
}

impl fmt::Display for IncidentUpdatePhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured status-page update entry attached to an incident timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentUpdate {
    /// Unique auto-incremented update ID.
    pub id: i64,
    /// Parent incident ID.
    pub incident_id: i64,
    /// Current investigation/resolution phase.
    pub phase: IncidentUpdatePhase,
    /// Author name or role label.
    pub author: String,
    /// Markdown/plain-text update message.
    pub body: String,
    /// UTC timestamp when the update was published.
    pub created_at: DateTime<Utc>,
}

/// Lifecycle status of a scheduled maintenance window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceStatus {
    /// Upcoming scheduled maintenance window.
    #[default]
    Scheduled,
    /// Maintenance work is currently in progress.
    InProgress,
    /// Maintenance completed cleanly.
    Completed,
    /// Maintenance window was cancelled.
    Cancelled,
}

impl MaintenanceStatus {
    /// Returns the canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }
}

impl FromStr for MaintenanceStatus {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "scheduled" => Ok(Self::Scheduled),
            "in_progress" => Ok(Self::InProgress),
            "completed" => Ok(Self::Completed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(UpbeatError::NotFound(format!(
                "unknown maintenance status `{other}`"
            ))),
        }
    }
}

impl fmt::Display for MaintenanceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Scheduled maintenance window published on the public status page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceWindow {
    /// Stable identifier (e.g. `"MAINT-2026-18"`).
    pub id: String,
    /// Short maintenance title.
    pub title: String,
    /// Description and expected customer impact.
    pub description: String,
    /// Current maintenance status.
    pub status: MaintenanceStatus,
    /// List of affected monitor IDs.
    #[serde(default)]
    pub affected_monitors: Vec<String>,
    /// UTC start timestamp.
    pub scheduled_start: DateTime<Utc>,
    /// UTC end timestamp.
    pub scheduled_end: DateTime<Utc>,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
    /// UTC last updated timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Subscription delivery channel kind for public status page subscribers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriberKind {
    /// Email notifications via configured HTTP email API (double opt-in required).
    Email,
    /// Generic signed HTTP webhook.
    Webhook,
    /// Slack incoming webhook URL.
    Slack,
    /// Discord incoming webhook URL.
    Discord,
}

impl SubscriberKind {
    /// Returns the canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Webhook => "webhook",
            Self::Slack => "slack",
            Self::Discord => "discord",
        }
    }
}

impl FromStr for SubscriberKind {
    type Err = UpbeatError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "email" => Ok(Self::Email),
            "webhook" => Ok(Self::Webhook),
            "slack" => Ok(Self::Slack),
            "discord" => Ok(Self::Discord),
            other => Err(UpbeatError::Config(format!(
                "unknown subscriber kind `{other}` (expected email, webhook, slack, or discord)"
            ))),
        }
    }
}

impl fmt::Display for SubscriberKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Public status page subscriber persisted in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscriber {
    /// Unique subscriber identifier.
    pub id: String,
    /// Delivery channel type.
    pub kind: SubscriberKind,
    /// Email address or webhook URL.
    pub target: String,
    /// Optional HMAC-SHA256 secret for webhook subscribers.
    #[serde(default)]
    pub secret: Option<String>,
    /// Whether this subscriber is confirmed (always `true` for webhooks; `true` after double opt-in for email).
    pub confirmed: bool,
    /// One-time confirmation token sent via double opt-in email.
    pub confirm_token: String,
    /// Persistent unsubscribe token embedded in every notification.
    pub unsubscribe_token: String,
    /// Optional monitor ID filter (empty = subscribed to all public monitors).
    #[serde(default)]
    pub monitor_ids: Vec<String>,
    /// Optional single-incident subscription filter.
    #[serde(default)]
    pub incident_id: Option<i64>,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Outbound notification record queued for a public status page subscriber.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriberOutboxItem {
    /// Unique outbox row ID.
    pub id: i64,
    /// Target subscriber ID.
    pub subscriber_id: String,
    /// Event kind (e.g. `subscriber_confirm`, `incident_opened`, `incident_updated`, `incident_resolved`, `maintenance_scheduled`).
    pub event_kind: String,
    /// Structured JSON payload for delivery.
    pub payload: serde_json::Value,
    /// Current delivery state.
    pub status: OutboxStatus,
    /// Number of delivery attempts so far.
    pub attempts: u32,
    /// Last delivery error message, if any.
    pub last_error: Option<String>,
    /// Scheduled timestamp for the next retry.
    pub next_attempt_at: DateTime<Utc>,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Sanitized monitor summary exposed on public status pages (omits internal URLs, headers, and tokens).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicMonitorStatus {
    /// Monitor identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Optional display group.
    pub group: Option<String>,
    /// Tags associated with the monitor.
    pub tags: BTreeSet<String>,
    /// Most recent probe status.
    pub latest_status: Option<ProbeStatus>,
    /// 24-hour uptime percentage.
    pub uptime_pct_24h: Option<f64>,
    /// 90-day uptime percentage.
    pub uptime_pct_90d: Option<f64>,
    /// 24-hour median (p50) latency in milliseconds.
    pub latency_p50_ms: Option<u64>,
    /// 24-hour 95th percentile latency in milliseconds.
    pub latency_p95_ms: Option<u64>,
    /// Most recent probe latency in milliseconds.
    pub latest_latency_ms: Option<u64>,
    /// Daily rollup history (up to 90 days, oldest to newest).
    pub daily_history: Vec<RollupBucket>,
    /// Recent hourly average latencies (up to 24 points) for sparkline rendering.
    pub hourly_sparkline: Vec<u64>,
    /// Whether monitoring is currently paused.
    pub paused: bool,
}

/// Sanitized incident record exposed on public status pages and feeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIncident {
    /// Unique incident ID.
    pub id: i64,
    /// Associated monitor ID.
    pub monitor_id: String,
    /// Display name of the associated monitor.
    pub monitor_name: String,
    /// Optional human-authored incident title (falls back to generated label in UI).
    pub title: Option<String>,
    /// Optional severity label (`minor`, `major`, `critical`).
    pub severity: Option<String>,
    /// Incident lifecycle state (`open`, `acknowledged`, `resolved`).
    pub state: IncidentState,
    /// UTC timestamp when opened.
    pub opened_at: DateTime<Utc>,
    /// UTC timestamp when resolved.
    pub resolved_at: Option<DateTime<Utc>>,
    /// Most recent public error message.
    pub last_error: Option<String>,
    /// Chronological incident updates authored by responders/agents.
    pub updates: Vec<IncidentUpdate>,
    /// Optional postmortem / Root Cause Analysis.
    pub postmortem: Option<IncidentPostmortem>,
}

/// Complete sanitized snapshot powering public status pages (`GET /public/v1/status.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicStatusSnapshot {
    /// Configured status page title.
    pub title: String,
    /// Optional custom domain name.
    pub domain: Option<String>,
    /// Configured status page subtitle.
    pub description: String,
    /// Selected visual template.
    pub template: StatusPageTemplate,
    /// Daemon region label.
    pub region: String,
    /// Snapshot generation timestamp in UTC.
    pub generated_at: DateTime<Utc>,
    /// Aggregate 90-day uptime SLA across all public monitors.
    pub overall_uptime_pct_90d: Option<f64>,
    /// Count of currently active (`open` or `acknowledged`) public incidents.
    pub open_incidents: usize,
    /// Sanitized public monitor statuses.
    pub monitors: Vec<PublicMonitorStatus>,
    /// Recent and active public incidents (newest first).
    pub incidents: Vec<PublicIncident>,
    /// Scheduled and recent maintenance windows.
    pub maintenances: Vec<MaintenanceWindow>,
}
