//! Anti-flapping state machine that turns probe outcomes into incident transitions.

use crate::model::{ProbeResult, ProbeStatus};

/// Result of observing a single [`ProbeResult`] against [`MonitorStateMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transition {
    /// No incident state change occurred (healthy, or awaiting failure/recovery confirmation).
    None,
    /// Failure threshold was reached and a new incident should be opened.
    Opened {
        /// Total consecutive failures that triggered the incident.
        failure_count: u32,
        /// Latest error message from the probe.
        last_error: Option<String>,
    },
    /// An already-open incident experienced another failed check.
    StillOpen {
        /// Updated consecutive failure count.
        failure_count: u32,
        /// Latest error message from the probe.
        last_error: Option<String>,
    },
    /// Target recovered for `confirm_recoveries` checks and an active incident should be resolved.
    Resolved {
        /// Number of consecutive failures recorded before recovery began.
        recovered_after_failures: u32,
    },
}

/// Per-monitor anti-flapping state machine.
#[derive(Debug, Clone)]
pub struct MonitorStateMachine {
    confirm_failures: u32,
    confirm_recoveries: u32,
    consecutive_failures: u32,
    consecutive_recoveries: u32,
    incident_open: bool,
    failures_before_recovery: u32,
}

impl MonitorStateMachine {
    /// Creates a new state machine requiring at least `confirm_failures` consecutive
    /// failures (clamped to `>= 1`) before opening an incident, and 1 healthy check to resolve.
    #[must_use]
    pub fn new(confirm_failures: u32) -> Self {
        Self::with_thresholds(confirm_failures, 1)
    }

    /// Creates a new state machine with explicit failure and recovery confirmation thresholds.
    #[must_use]
    pub fn with_thresholds(confirm_failures: u32, confirm_recoveries: u32) -> Self {
        Self::from_full_state(confirm_failures, confirm_recoveries, 0, false)
    }

    /// Reconstructs a state machine from persisted state (defaults `confirm_recoveries` to 1).
    #[must_use]
    pub fn from_state(
        confirm_failures: u32,
        consecutive_failures: u32,
        incident_open: bool,
    ) -> Self {
        Self::from_full_state(confirm_failures, 1, consecutive_failures, incident_open)
    }

    /// Reconstructs a state machine from persisted state with explicit thresholds.
    #[must_use]
    pub fn from_full_state(
        confirm_failures: u32,
        confirm_recoveries: u32,
        consecutive_failures: u32,
        incident_open: bool,
    ) -> Self {
        Self {
            confirm_failures: confirm_failures.max(1),
            confirm_recoveries: confirm_recoveries.max(1),
            consecutive_failures,
            consecutive_recoveries: 0,
            incident_open,
            failures_before_recovery: if incident_open {
                consecutive_failures
            } else {
                0
            },
        }
    }

    /// Returns whether an incident is currently considered active.
    #[must_use]
    pub const fn is_incident_open(&self) -> bool {
        self.incident_open
    }

    /// Returns whether failures have been observed and the monitor is awaiting `confirm_failures`.
    #[must_use]
    pub const fn is_pending_confirmation(&self) -> bool {
        !self.incident_open && self.consecutive_failures > 0
    }

    /// Returns the consecutive failure confirmation threshold.
    #[must_use]
    pub const fn confirm_failures(&self) -> u32 {
        self.confirm_failures
    }

    /// Returns the current consecutive failure counter.
    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Advances the state machine using a new [`ProbeResult`].
    pub fn observe(&mut self, result: &ProbeResult) -> Transition {
        match result.status {
            ProbeStatus::Down => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.consecutive_recoveries = 0;
                if !self.incident_open && self.consecutive_failures >= self.confirm_failures {
                    self.incident_open = true;
                    self.failures_before_recovery = self.consecutive_failures;
                    Transition::Opened {
                        failure_count: self.consecutive_failures,
                        last_error: result.error.clone(),
                    }
                } else if self.incident_open {
                    self.failures_before_recovery = self.consecutive_failures;
                    Transition::StillOpen {
                        failure_count: self.consecutive_failures,
                        last_error: result.error.clone(),
                    }
                } else {
                    Transition::None
                }
            }
            ProbeStatus::Up | ProbeStatus::Degraded => {
                if self.consecutive_failures > 0 {
                    self.failures_before_recovery = self.consecutive_failures;
                }
                self.consecutive_failures = 0;
                if self.incident_open {
                    self.consecutive_recoveries = self.consecutive_recoveries.saturating_add(1);
                    if self.consecutive_recoveries >= self.confirm_recoveries {
                        self.incident_open = false;
                        self.consecutive_recoveries = 0;
                        let recovered_after_failures = self.failures_before_recovery;
                        self.failures_before_recovery = 0;
                        Transition::Resolved {
                            recovered_after_failures,
                        }
                    } else {
                        Transition::None
                    }
                } else {
                    Transition::None
                }
            }
        }
    }
}
