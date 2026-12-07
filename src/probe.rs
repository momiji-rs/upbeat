//! Async HTTP(S) and TCP probe execution.

use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::net::TcpStream;

use crate::error::Result;
use crate::model::{MonitorTarget, ProbeResult, ProbeStatus};

/// Stateless probe runner for HTTP(S) and TCP targets.
#[derive(Debug, Clone)]
pub struct Prober {
    client: reqwest::Client,
}

impl Prober {
    /// Builds a new [`Prober`] with idle connection pooling disabled so each check
    /// verifies live reachability rather than reusing stale keep-alive sockets.
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .user_agent(concat!("upbeat/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { client })
    }

    /// Executes a single probe against `target` bounded by `timeout`.
    pub async fn check(
        &self,
        monitor_id: &str,
        target: &MonitorTarget,
        timeout: Duration,
    ) -> ProbeResult {
        let started = Instant::now();
        match target {
            MonitorTarget::Http {
                url,
                expected_status,
            } => self.check_http(monitor_id, url, *expected_status, timeout, started).await,
            MonitorTarget::Tcp { host, port } => {
                check_tcp(monitor_id, host, *port, timeout, started).await
            }
        }
    }

    async fn check_http(
        &self,
        monitor_id: &str,
        url: &str,
        expected_status: u16,
        timeout: Duration,
        started: Instant,
    ) -> ProbeResult {
        match self.client.get(url).timeout(timeout).send().await {
            Ok(resp) => {
                let latency_ms = elapsed_ms(started);
                let code = resp.status().as_u16();
                if code == expected_status {
                    ProbeResult {
                        monitor_id: monitor_id.to_owned(),
                        status: ProbeStatus::Up,
                        latency_ms,
                        http_status: Some(code),
                        error: None,
                        checked_at: Utc::now(),
                    }
                } else {
                    ProbeResult {
                        monitor_id: monitor_id.to_owned(),
                        status: ProbeStatus::Down,
                        latency_ms,
                        http_status: Some(code),
                        error: Some(format!(
                            "unexpected HTTP status {code} (expected {expected_status})"
                        )),
                        checked_at: Utc::now(),
                    }
                }
            }
            Err(err) => ProbeResult {
                monitor_id: monitor_id.to_owned(),
                status: ProbeStatus::Down,
                latency_ms: elapsed_ms(started),
                http_status: None,
                error: Some(err.to_string()),
                checked_at: Utc::now(),
            },
        }
    }
}

async fn check_tcp(
    monitor_id: &str,
    host: &str,
    port: u16,
    timeout: Duration,
    started: Instant,
) -> ProbeResult {
    match tokio::time::timeout(timeout, TcpStream::connect((host, port))).await {
        Ok(Ok(_stream)) => ProbeResult {
            monitor_id: monitor_id.to_owned(),
            status: ProbeStatus::Up,
            latency_ms: elapsed_ms(started),
            http_status: None,
            error: None,
            checked_at: Utc::now(),
        },
        Ok(Err(err)) => ProbeResult {
            monitor_id: monitor_id.to_owned(),
            status: ProbeStatus::Down,
            latency_ms: elapsed_ms(started),
            http_status: None,
            error: Some(err.to_string()),
            checked_at: Utc::now(),
        },
        Err(_) => ProbeResult {
            monitor_id: monitor_id.to_owned(),
            status: ProbeStatus::Down,
            latency_ms: elapsed_ms(started),
            http_status: None,
            error: Some("TCP connection timed out".to_owned()),
            checked_at: Utc::now(),
        },
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
