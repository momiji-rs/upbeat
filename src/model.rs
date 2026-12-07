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
