//! Anti-flapping state machine that turns probe outcomes into incident transitions.

use crate::model::{ProbeResult, ProbeStatus};

/// Result of observing a single [`ProbeResult`] against [`MonitorStateMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transition {
    /// No incident state change occurred (either healthy, or still awaiting confirmation).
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
    /// Target recovered and an active incident should be resolved.
    Resolved {
        /// Number of consecutive failures before recovery.
        recovered_after_failures: u32,
    },
}

/// Per-monitor anti-flapping state machine.
#[derive(Debug, Clone)]
pub struct MonitorStateMachine {
    confirm_failures: u32,
    consecutive_failures: u32,
    incident_open: bool,
}

impl MonitorStateMachine {
    /// Creates a new state machine requiring at least `confirm_failures` consecutive
    /// failures (clamped to `>= 1`) before opening an incident.
    #[must_use]
    pub fn new(confirm_failures: u32) -> Self {
        Self::from_state(confirm_failures, 0, false)
    }

    /// Reconstructs a state machine from persisted state (e.g. after process restart).
    #[must_use]
    pub fn from_state(
        confirm_failures: u32,
        consecutive_failures: u32,
        incident_open: bool,
    ) -> Self {
        Self {
            confirm_failures: confirm_failures.max(1),
            consecutive_failures,
            incident_open,
        }
    }

    /// Returns whether an incident is currently considered active.
    #[must_use]
    pub const fn is_incident_open(&self) -> bool {
        self.incident_open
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
                if !self.incident_open && self.consecutive_failures >= self.confirm_failures {
                    self.incident_open = true;
                    Transition::Opened {
                        failure_count: self.consecutive_failures,
                        last_error: result.error.clone(),
                    }
                } else if self.incident_open {
                    Transition::StillOpen {
                        failure_count: self.consecutive_failures,
                        last_error: result.error.clone(),
                    }
                } else {
                    Transition::None
                }
            }
            ProbeStatus::Up => {
                let prev = self.consecutive_failures;
                self.consecutive_failures = 0;
                if self.incident_open {
                    self.incident_open = false;
                    Transition::Resolved {
                        recovered_after_failures: prev,
                    }
                } else {
                    Transition::None
                }
            }
        }
    }
}
