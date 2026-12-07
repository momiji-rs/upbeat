//! # upbeat
//!
//! Agent-native, high-performance uptime monitor and incident engine built with Rust and SQLite.
//!
//! ## Overview
//! - **Configuration**: Declarative multi-website TOML loader via [`UpbeatConfig`].
//! - **Probing**: Async HTTP(S) (methods, headers, status ranges, body assertions, TLS expiry) and TCP probes via [`Prober`].
//! - **Anti-flapping**: [`MonitorStateMachine`] turns consecutive failures and recoveries into structured incident [`Transition`]s.
//! - **Persistence**: [`Storage`] and batched [`StorageWriter`] write checks, incidents, notes, notification outbox, and cursor-addressable [`Event`]s to SQLite (WAL mode).
//! - **Scheduling**: [`Scheduler`] runs concurrent monitors with startup jitter, fast-retry confirmation, maintenance silence, and self-connectivity protection.
//! - **Notifications**: [`Notifier`] and [`NotifierWorker`] deliver reliable Webhook (HMAC-SHA256), Telegram, Discord, and Slack alerts from the outbox.
//!
//! ## Example
//! ```no_run
//! use std::time::Duration;
//! use upbeat::{MonitorStateMachine, MonitorTarget, Prober, Storage};
//!
//! # async fn example() -> upbeat::Result<()> {
//! let prober = Prober::new()?;
//! let target = MonitorTarget::parse("https://example.com", 200)?;
//! let result = prober.check("example", &target, Duration::from_secs(5)).await;
//!
//! let mut machine = MonitorStateMachine::new(2);
//! let transition = machine.observe(&result);
//!
//! let mut store = Storage::open_in_memory()?;
//! let events = store.record_check(&result, &transition)?;
//! println!("emitted {} event(s)", events.len());
//! # Ok(())
//! # }
//! ```

pub mod api;
pub mod config;
pub mod error;
pub mod incident;
pub mod mcp;
pub mod model;
pub mod notify;
pub mod probe;
pub mod scheduler;
pub mod storage;
pub mod ui;
pub mod watchdog;
pub mod writer;

pub use api::{ApiState, build_router};
pub use config::{
    ApiTokenConfig, DaemonConfig, RetentionConfig, StatusPageConfig, StatusPageEmailConfig,
    UpbeatConfig, WatchdogConfig,
};
pub use error::{Result, UpbeatError};
pub use incident::{MonitorStateMachine, Transition};
pub use mcp::{McpBackend, run_stdio};
pub use model::{
    ApiScope, EmailProviderKind, ErrorClass, Event, EventKind, HttpMethod, Incident, IncidentNote,
    IncidentPostmortem, IncidentState, IncidentUpdate, IncidentUpdatePhase, MaintenanceStatus,
    MaintenanceWindow, MonitorSpec, MonitorSummary, MonitorTarget, NotificationChannel,
    NotificationChannelKind, OutboxItem, OutboxStatus, ProbeResult, ProbeStatus, PublicIncident,
    PublicMonitorStatus, PublicStatusSnapshot, RemediationItem, RollupBucket, StatusPageTemplate,
    Subscriber, SubscriberKind, SubscriberOutboxItem, default_notification_events,
};
pub use notify::{Notifier, NotifierWorker, sign_webhook_payload};
pub use probe::Prober;
pub use scheduler::{Scheduler, SchedulerConfig, SchedulerHandle};
pub use storage::Storage;
pub use ui::{
    render_atom_feed, render_incident_page, render_rss_feed, render_status_css, render_status_page,
    render_status_page_for, render_subscription_notice_html, render_svg_badge,
};
pub use watchdog::{RetentionWorker, WatchdogClient, WatchdogSender};
pub use writer::StorageWriter;
