//! Dead-Man's-Switch cross-cloud watchdog sender and background retention worker.

use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use serde_json::json;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::config::{RetentionConfig, StatusPageConfig, WatchdogConfig};
use crate::error::{Result, UpbeatError};
use crate::notify::sign_webhook_payload;
use crate::storage::Storage;
use crate::writer::StorageWriter;

const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(5);

/// Client that builds a compact health snapshot from SQLite and pushes a signed
/// heartbeat to an external Dead-Man's-Switch watchdog (e.g. `upbeat-edge` on Cloudflare Workers).
#[derive(Debug, Clone)]
pub struct WatchdogClient {
    client: reqwest::Client,
    db_path: PathBuf,
    region: String,
    config: WatchdogConfig,
    status_page: StatusPageConfig,
}

impl WatchdogClient {
    /// Builds a new [`WatchdogClient`].
    pub fn new(db_path: PathBuf, region: impl Into<String>, config: WatchdogConfig) -> Result<Self> {
        Self::with_status_page(db_path, region, config, StatusPageConfig::default())
    }

    /// Builds a new [`WatchdogClient`] including public [`StatusPageConfig`] snapshots in heartbeats.
    pub fn with_status_page(
        db_path: PathBuf,
        region: impl Into<String>,
        config: WatchdogConfig,
        status_page: StatusPageConfig,
    ) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("upbeat-watchdog/", env!("CARGO_PKG_VERSION")))
            .timeout(WATCHDOG_TIMEOUT)
            .build()?;
        Ok(Self {
            client,
            db_path,
            region: region.into(),
            config,
            status_page,
        })
    }

    /// Reads current monitor summaries and public status snapshot from SQLite and sends one signed heartbeat POST.
    pub async fn send_once(&self) -> Result<()> {
        let payload = {
            let store = Storage::open(&self.db_path)?;
            let monitors = store.list_monitors()?;
            let open_incidents = store.list_incidents(false)?;
            let mut summaries = Vec::with_capacity(monitors.len());
            for m in &monitors {
                summaries.push(store.monitor_summary(&m.id, 24)?);
            }
            let public_status = store.public_status_snapshot(&self.status_page, &self.region)?;
            json!({
                "region": self.region,
                "version": env!("CARGO_PKG_VERSION"),
                "sent_at": Utc::now().to_rfc3339(),
                "monitor_count": summaries.len(),
                "open_incidents": open_incidents.len(),
                "monitors": summaries,
                "public_status": public_status,
            })
        };

        let body = serde_json::to_vec(&payload)?;
        let signature = sign_webhook_payload(&self.config.secret, &body);
        let url = format!("{}/heartbeat", self.config.url.trim_end_matches('/'));

        let resp = self
            .client
            .post(url)
            .bearer_auth(&self.config.secret)
            .header("Content-Type", "application/json")
            .header("X-Upbeat-Signature-256", signature)
            .body(body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(UpbeatError::Io(std::io::Error::other(format!(
                "watchdog returned HTTP {}",
                resp.status().as_u16()
            ))));
        }
        Ok(())
    }
}

/// Periodic Dead-Man's-Switch heartbeat background task.
#[derive(Debug)]
pub struct WatchdogSender;

impl WatchdogSender {
    /// Spawns the periodic heartbeat sender loop until `token` is cancelled.
    pub fn spawn(
        db_path: PathBuf,
        region: impl Into<String>,
        config: WatchdogConfig,
        token: CancellationToken,
    ) -> Result<JoinHandle<()>> {
        Self::spawn_with_status_page(
            db_path,
            region,
            config,
            StatusPageConfig::default(),
            token,
        )
    }

    /// Spawns the periodic heartbeat sender loop carrying public [`StatusPageConfig`] snapshots.
    pub fn spawn_with_status_page(
        db_path: PathBuf,
        region: impl Into<String>,
        config: WatchdogConfig,
        status_page: StatusPageConfig,
        token: CancellationToken,
    ) -> Result<JoinHandle<()>> {
        let interval_secs = config.interval_secs.max(5);
        let wd_client = WatchdogClient::with_status_page(db_path, region, config, status_page)?;
        Ok(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = ticker.tick() => {
                        let _ = wd_client.send_once().await;
                    }
                }
            }
        }))
    }
}

/// Periodic background task that computes hourly/daily rollups and prunes old raw checks.
#[derive(Debug)]
pub struct RetentionWorker;

impl RetentionWorker {
    /// Spawns the retention and rollup worker loop until `token` is cancelled.
    #[must_use]
    pub fn spawn(
        writer: StorageWriter,
        config: RetentionConfig,
        token: CancellationToken,
    ) -> JoinHandle<()> {
        let interval_secs = config.rollup_interval_secs.max(1);
        let raw_days = config.raw_days.max(1);

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
            // Skip immediate t=0 tick so startup stays lightweight.
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = ticker.tick() => {
                        if matches!(
                            writer.run_rollup_and_prune(raw_days).await,
                            Err(UpbeatError::ChannelClosed)
                        ) {
                            break;
                        }
                    }
                }
            }
        })
    }
}
