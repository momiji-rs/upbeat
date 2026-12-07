//! # upbeat
//!
//! Agent-native, high-performance uptime monitor and incident engine built with Rust and SQLite.
//!
//! ## Overview
//! - **Configuration**: Declarative multi-website TOML loader via [`UpbeatConfig`].
//! - **Probing**: Async HTTP(S) (methods, headers, status ranges, body assertions, TLS expiry) and TCP probes via [`Prober`].
//! - **Anti-flapping**: [`MonitorStateMachine`] turns consecutive failures and recoveries into structured incident [`Transition`]s.
//! - **Persistence**: [`Storage`] and batched [`StorageWriter`] write checks, incidents, notes, and cursor-addressable [`Event`]s to SQLite (WAL mode).
//! - **Scheduling**: [`Scheduler`] runs concurrent monitors with startup jitter, fast-retry confirmation, maintenance silence, and self-connectivity protection.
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

pub mod config;
pub mod error;
pub mod incident;
pub mod model;
pub mod probe;
pub mod scheduler;
pub mod storage;
pub mod writer;

pub use config::{DaemonConfig, UpbeatConfig};
pub use error::{Result, UpbeatError};
pub use incident::{MonitorStateMachine, Transition};
pub use model::{
    ErrorClass, Event, EventKind, HttpMethod, Incident, IncidentNote, IncidentState, MonitorSpec,
    MonitorTarget, ProbeResult, ProbeStatus,
};
pub use probe::Prober;
pub use scheduler::{Scheduler, SchedulerConfig, SchedulerHandle};
pub use storage::Storage;
pub use writer::StorageWriter;
