//! Error types for the `upbeat` crate.

use thiserror::Error;

/// Unified error type returned by `upbeat` operations.
#[derive(Debug, Error)]
pub enum UpbeatError {
    /// Target string could not be parsed as an HTTP(S) URL or `tcp://host:port`.
    #[error("invalid monitor target: {0}")]
    InvalidTarget(String),

    /// Configuration file parsing or validation error.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// HTTP client or request construction failure.
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    /// SQLite storage error.
    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),

    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Underlying I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Requested resource was not found or cannot transition in its current state.
    #[error("not found: {0}")]
    NotFound(String),

    /// Internal background task channel closed unexpectedly.
    #[error("background channel closed")]
    ChannelClosed,
}

/// Convenience `Result` alias using [`UpbeatError`].
pub type Result<T> = std::result::Result<T, UpbeatError>;
