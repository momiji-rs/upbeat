//! # upbeat
//!
//! Agent-native, high-performance uptime monitor and incident engine built with Rust and SQLite.
//!
//! ## Overview
//! - **Probing**: Async HTTP(S) and TCP probes via [`Prober`].
//! - **Anti-flapping**: [`MonitorStateMachine`] turns consecutive failures into structured incident [`Transition`]s.
//! - **Persistence**: [`Storage`] writes checks, incidents, and cursor-addressable [`Event`]s to SQLite (WAL mode) atomically.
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

pub mod error;
pub mod incident;
pub mod model;
pub mod probe;
pub mod storage;

pub use error::{Result, UpbeatError};
pub use incident::{MonitorStateMachine, Transition};
pub use model::{
    Event, EventKind, Incident, IncidentState, MonitorSpec, MonitorTarget, ProbeResult, ProbeStatus,
};
pub use probe::Prober;
pub use storage::Storage;
