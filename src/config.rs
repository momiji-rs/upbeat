//! Declarative TOML configuration loader and validator for multi-website monitoring.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Result, UpbeatError};
use crate::model::{
    ApiScope, EmailProviderKind, EventKind, HttpMethod, MonitorSpec, MonitorTarget,
    NotificationChannel, NotificationChannelKind, StatusPageTemplate, default_notification_events,
};

const fn default_max_concurrency() -> usize {
    32
}

const fn default_write_batch_size() -> usize {
    50
}

const fn default_write_flush_ms() -> u64 {
    500
}

fn default_db_path() -> PathBuf {
    PathBuf::from("upbeat.db")
}

fn default_region() -> String {
    "local".to_owned()
}

const fn default_interval_secs() -> u64 {
    30
}

const fn default_timeout_ms() -> u64 {
    5000
}

const fn default_confirm_failures() -> u32 {
    2
}

const fn default_confirm_recoveries() -> u32 {
    1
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

const fn default_watchdog_interval() -> u64 {
    30
}

const fn default_raw_days() -> u32 {
    14
}

const fn default_rollup_interval() -> u64 {
    300
}

const fn default_push_grace() -> u64 {
    60
}

/// Scoped API token entry configured for the HTTP/MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiTokenConfig {
    /// Bearer token secret.
    pub token: String,
    /// Assigned permission scope.
    pub scope: ApiScope,
}

/// Dead-Man's-Switch watchdog configuration for cross-cloud monitoring (e.g. Cloudflare Workers).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WatchdogConfig {
    /// Base URL of the external watchdog service (e.g. `https://upbeat-edge.example.workers.dev`).
    pub url: String,
    /// Shared secret used for Bearer auth and HMAC signing of heartbeat snapshots.
    pub secret: String,
    /// Heartbeat interval in seconds (default 30s).
    #[serde(default = "default_watchdog_interval")]
    pub interval_secs: u64,
}

/// Raw check retention and rollup aggregation schedule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct RetentionConfig {
    /// Number of days to retain raw per-check rows before pruning (default 14).
    #[serde(default = "default_raw_days")]
    pub raw_days: u32,
    /// Interval in seconds between background rollup and pruning runs (default 300s).
    #[serde(default = "default_rollup_interval")]
    pub rollup_interval_secs: u64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            raw_days: default_raw_days(),
            rollup_interval_secs: default_rollup_interval(),
        }
    }
}

/// Daemon-wide runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
    /// Path to the SQLite database file.
    #[serde(default = "default_db_path")]
    pub db: PathBuf,
    /// Region label attached to checks and diagnostics.
    #[serde(default = "default_region")]
    pub region: String,
    /// Optional HTTP/SSE/MCP bind address (e.g. `"127.0.0.1:8080"` or `"0.0.0.0:8080"`).
    #[serde(default)]
    pub listen: Option<String>,
    /// Optional bearer tokens for HTTP/SSE/MCP authentication. When empty, auth is disabled.
    #[serde(default)]
    pub api_tokens: Vec<ApiTokenConfig>,
    /// Maximum concurrent in-flight probes across all monitors.
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    /// Maximum check records accumulated before flushing a SQLite batch transaction.
    #[serde(default = "default_write_batch_size")]
    pub write_batch_size: usize,
    /// Maximum milliseconds between SQLite batch flushes.
    #[serde(default = "default_write_flush_ms")]
    pub write_flush_ms: u64,
    /// Baseline endpoints probed when opening an incident to detect local network loss.
    #[serde(default)]
    pub connectivity_check_targets: Vec<String>,
    /// Optional external Dead-Man's-Switch watchdog configuration.
    #[serde(default)]
    pub watchdog: Option<WatchdogConfig>,
    /// Raw check retention and rollup settings.
    #[serde(default)]
    pub retention: RetentionConfig,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            db: default_db_path(),
            region: default_region(),
            listen: None,
            api_tokens: Vec::new(),
            max_concurrency: default_max_concurrency(),
            write_batch_size: default_write_batch_size(),
            write_flush_ms: default_write_flush_ms(),
            connectivity_check_targets: Vec::new(),
            watchdog: None,
            retention: RetentionConfig::default(),
        }
    }
}

impl DaemonConfig {
    /// Parses and validates `connectivity_check_targets` as [`MonitorTarget`]s.
    pub fn parsed_connectivity_targets(&self) -> Result<Vec<MonitorTarget>> {
        self.connectivity_check_targets
            .iter()
            .map(|raw| MonitorTarget::parse(raw, 200))
            .collect()
    }
}

fn default_status_page_title() -> String {
    "upbeat Status".to_owned()
}

fn default_status_page_description() -> String {
    "Real-time service status and incident history".to_owned()
}

fn default_email_api_url() -> String {
    "https://api.resend.com/emails".to_owned()
}

/// HTTP email API configuration for public status page double opt-in and incident emails.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StatusPageEmailConfig {
    /// Email API transport provider (`resend` or `webhook`).
    #[serde(default)]
    pub provider: EmailProviderKind,
    /// HTTP endpoint URL (defaults to `https://api.resend.com/emails`).
    #[serde(default = "default_email_api_url")]
    pub api_url: String,
    /// Optional Bearer API key (for Resend) or HMAC secret (for webhook email relay).
    #[serde(default)]
    pub api_key: Option<String>,
    /// Sender address shown in `From` (e.g. `"Loopwise Status <status@loopwise.com>"`).
    pub from: String,
}

/// Public status page theme, branding, allowlist, and email subscription settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct StatusPageConfig {
    /// Whether public status page routes (`/`, `/status`, `/public/v1/*`, `/rss.xml`, `/atom.xml`) are served.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Built-in visual preset template (`editorial`, `telemetry`, `bento`, or `matrix`).
    #[serde(default)]
    pub template: StatusPageTemplate,
    /// Public page title (e.g. `"Loopwise Status"`).
    #[serde(default = "default_status_page_title")]
    pub title: String,
    /// Optional custom public domain (e.g. `"status.loopwise.com"`).
    #[serde(default)]
    pub domain: Option<String>,
    /// Public page subtitle / description.
    #[serde(default = "default_status_page_description")]
    pub description: String,
    /// Optional external support portal link.
    #[serde(default)]
    pub support_url: Option<String>,
    /// Optional custom brand logo image URL.
    #[serde(default)]
    pub logo_url: Option<String>,
    /// Optional local custom HTML template overriding the built-in presets.
    #[serde(default)]
    pub custom_html_path: Option<PathBuf>,
    /// Optional allowlist of monitor IDs exposed publicly (empty = all monitors).
    #[serde(default)]
    pub public_monitors: Vec<String>,
    /// Optional allowlist of monitor group names exposed publicly (empty = all groups).
    #[serde(default)]
    pub public_groups: Vec<String>,
    /// Optional HTTP email API configuration for email subscribers.
    #[serde(default)]
    pub email: Option<StatusPageEmailConfig>,
}

impl Default for StatusPageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            template: StatusPageTemplate::Editorial,
            title: default_status_page_title(),
            domain: None,
            description: default_status_page_description(),
            support_url: None,
            logo_url: None,
            custom_html_path: None,
            public_monitors: Vec::new(),
            public_groups: Vec::new(),
            email: None,
        }
    }
}

/// Parsed and validated multi-monitor configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpbeatConfig {
    /// Daemon runtime settings.
    pub daemon: DaemonConfig,
    /// Validated monitor specifications.
    pub monitors: Vec<MonitorSpec>,
    /// Validated outbound notification channels.
    pub notification_channels: Vec<NotificationChannel>,
    /// Public status page settings.
    pub status_page: StatusPageConfig,
}

#[derive(Debug, Deserialize)]
struct RawConfigFile {
    #[serde(default)]
    daemon: DaemonConfig,
    #[serde(default)]
    monitors: Vec<MonitorEntry>,
    #[serde(default)]
    notification_channels: Vec<NotificationChannelEntry>,
    #[serde(default)]
    status_page: StatusPageConfig,
}

#[derive(Debug, Deserialize)]
struct NotificationChannelEntry {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    events: Option<Vec<EventKind>>,
    #[serde(flatten)]
    config: NotificationChannelKind,
}

#[derive(Debug, Deserialize)]
struct MonitorEntry {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    tcp: Option<String>,
    #[serde(default)]
    push_token: Option<String>,
    #[serde(default)]
    grace_secs: Option<u64>,
    #[serde(default)]
    method: HttpMethod,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    expected_status: Option<u16>,
    #[serde(default = "default_status_min")]
    expected_status_min: u16,
    #[serde(default = "default_status_max")]
    expected_status_max: u16,
    #[serde(default = "default_true")]
    follow_redirects: bool,
    #[serde(default)]
    body_contains: Option<String>,
    #[serde(default)]
    body_not_contains: Option<String>,
    #[serde(default)]
    tls_warn_days: Option<u32>,
    #[serde(default = "default_interval_secs")]
    interval_secs: u64,
    #[serde(default)]
    retry_interval_secs: Option<u64>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    #[serde(default)]
    degraded_latency_ms: Option<u64>,
    #[serde(default = "default_confirm_failures")]
    confirm_failures: u32,
    #[serde(default = "default_confirm_recoveries")]
    confirm_recoveries: u32,
    #[serde(default)]
    paused: bool,
}

impl UpbeatConfig {
    /// Parses and validates configuration from a TOML string.
    pub fn from_toml_str(content: &str) -> Result<Self> {
        let raw: RawConfigFile =
            toml::from_str(content).map_err(|err| UpbeatError::Config(err.to_string()))?;

        let mut daemon = raw.daemon;
        daemon.max_concurrency = daemon.max_concurrency.max(1);
        daemon.write_batch_size = daemon.write_batch_size.max(1);
        daemon.write_flush_ms = daemon.write_flush_ms.max(10);
        daemon.retention.raw_days = daemon.retention.raw_days.max(1);
        daemon.retention.rollup_interval_secs = daemon.retention.rollup_interval_secs.max(1);
        if daemon.region.trim().is_empty() {
            daemon.region = default_region();
        }
        if let Some(ref listen) = daemon.listen
            && listen.trim().is_empty()
        {
            daemon.listen = None;
        }
        for tok in &daemon.api_tokens {
            if tok.token.trim().is_empty() {
                return Err(UpbeatError::Config(
                    "daemon.api_tokens entries cannot have an empty `token`".to_owned(),
                ));
            }
        }
        if let Some(ref mut wd) = daemon.watchdog {
            wd.url = wd.url.trim().trim_end_matches('/').to_owned();
            if wd.url.is_empty() || wd.secret.trim().is_empty() {
                return Err(UpbeatError::Config(
                    "daemon.watchdog requires non-empty `url` and `secret`".to_owned(),
                ));
            }
            wd.interval_secs = wd.interval_secs.max(5);
        }
        let _ = daemon.parsed_connectivity_targets()?;

        let mut seen_ids = HashSet::new();
        let mut monitors = Vec::with_capacity(raw.monitors.len());

        for entry in raw.monitors {
            let id = entry.id.trim().to_owned();
            if id.is_empty() {
                return Err(UpbeatError::Config(
                    "monitor `id` cannot be empty".to_owned(),
                ));
            }
            if !seen_ids.insert(id.clone()) {
                return Err(UpbeatError::Config(format!(
                    "duplicate monitor `id` `{id}`"
                )));
            }

            let target = match (entry.url, entry.tcp, entry.push_token) {
                (Some(url), None, None) => {
                    let (min_status, max_status) = match entry.expected_status {
                        Some(exact) => (exact, exact),
                        None => (entry.expected_status_min, entry.expected_status_max),
                    };
                    if min_status > max_status {
                        return Err(UpbeatError::Config(format!(
                            "monitor `{id}` has expected_status_min ({min_status}) > expected_status_max ({max_status})"
                        )));
                    }
                    let base = MonitorTarget::parse(&url, min_status)?;
                    match base {
                        MonitorTarget::Http { url, .. } => MonitorTarget::Http {
                            url,
                            expected_status_min: min_status,
                            expected_status_max: max_status,
                            method: entry.method,
                            headers: entry.headers,
                            body: entry.body,
                            follow_redirects: entry.follow_redirects,
                            body_contains: entry.body_contains,
                            body_not_contains: entry.body_not_contains,
                            tls_warn_days: entry.tls_warn_days,
                        },
                        MonitorTarget::Tcp { .. } | MonitorTarget::Push { .. } => {
                            return Err(UpbeatError::Config(format!(
                                "monitor `{id}` specified `url` with non-HTTP scheme"
                            )));
                        }
                    }
                }
                (None, Some(tcp), None) => {
                    let normalized = if tcp.trim().starts_with("tcp://") {
                        tcp
                    } else {
                        format!("tcp://{}", tcp.trim())
                    };
                    MonitorTarget::parse(&normalized, 200)?
                }
                (None, None, Some(token)) => {
                    let clean = token.trim().to_owned();
                    if clean.is_empty() {
                        return Err(UpbeatError::Config(format!(
                            "monitor `{id}` has empty `push_token`"
                        )));
                    }
                    MonitorTarget::Push {
                        token: clean,
                        grace_secs: entry.grace_secs.unwrap_or_else(default_push_grace),
                    }
                }
                (None, None, None) => {
                    return Err(UpbeatError::Config(format!(
                        "monitor `{id}` must specify `url`, `tcp`, or `push_token`"
                    )));
                }
                _ => {
                    return Err(UpbeatError::Config(format!(
                        "monitor `{id}` must specify only one of `url`, `tcp`, or `push_token`"
                    )));
                }
            };

            let tags: BTreeSet<String> = entry
                .tags
                .into_iter()
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect();

            monitors.push(MonitorSpec {
                id: id.clone(),
                name: entry
                    .name
                    .map(|n| n.trim().to_owned())
                    .filter(|n| !n.is_empty())
                    .unwrap_or(id),
                group: entry
                    .group
                    .map(|g| g.trim().to_owned())
                    .filter(|g| !g.is_empty()),
                tags,
                target,
                interval_secs: entry.interval_secs.max(1),
                retry_interval_secs: entry.retry_interval_secs.map(|s| s.max(1)),
                timeout_ms: entry.timeout_ms.max(1),
                degraded_latency_ms: entry.degraded_latency_ms,
                confirm_failures: entry.confirm_failures.max(1),
                confirm_recoveries: entry.confirm_recoveries.max(1),
                paused: entry.paused,
            });
        }

        let mut seen_channel_ids = HashSet::new();
        let mut notification_channels = Vec::with_capacity(raw.notification_channels.len());
        for entry in raw.notification_channels {
            let id = entry.id.trim().to_owned();
            if id.is_empty() {
                return Err(UpbeatError::Config(
                    "notification_channel `id` cannot be empty".to_owned(),
                ));
            }
            if !seen_channel_ids.insert(id.clone()) {
                return Err(UpbeatError::Config(format!(
                    "duplicate notification_channel `id` `{id}`"
                )));
            }
            let events = entry
                .events
                .map(|list| list.into_iter().collect())
                .unwrap_or_else(default_notification_events);
            notification_channels.push(NotificationChannel {
                id: id.clone(),
                name: entry
                    .name
                    .map(|n| n.trim().to_owned())
                    .filter(|n| !n.is_empty())
                    .unwrap_or(id),
                enabled: entry.enabled,
                events,
                config: entry.config,
            });
        }

        let mut status_page = raw.status_page;
        if status_page.title.trim().is_empty() {
            status_page.title = default_status_page_title();
        }
        if let Some(ref mut dom) = status_page.domain {
            let trimmed = dom.trim().to_owned();
            if trimmed.is_empty() {
                status_page.domain = None;
            } else {
                *dom = trimmed;
            }
        }
        if let Some(ref custom) = status_page.custom_html_path
            && custom.as_os_str().is_empty()
        {
            return Err(UpbeatError::Config(
                "status_page.custom_html_path cannot be empty".to_owned(),
            ));
        }
        if let Some(ref mut email) = status_page.email {
            email.from = email.from.trim().to_owned();
            email.api_url = email.api_url.trim().to_owned();
            if email.from.is_empty() {
                return Err(UpbeatError::Config(
                    "status_page.email.from cannot be empty".to_owned(),
                ));
            }
            if !email.api_url.starts_with("http://") && !email.api_url.starts_with("https://") {
                return Err(UpbeatError::Config(
                    "status_page.email.api_url must start with http:// or https://".to_owned(),
                ));
            }
        }

        Ok(Self {
            daemon,
            monitors,
            notification_channels,
            status_page,
        })
    }

    /// Reads and parses a TOML configuration file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }
}
