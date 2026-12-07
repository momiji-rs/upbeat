//! Outbound notification dispatcher backed by the SQLite outbox.

use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::StatusPageEmailConfig;
use crate::error::{Result, UpbeatError};
use crate::model::{
    EmailProviderKind, NotificationChannel, NotificationChannelKind, OutboxItem, Subscriber,
    SubscriberKind, SubscriberOutboxItem,
};
use crate::writer::StorageWriter;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Computes the `sha256=<hex>` HMAC signature for a webhook payload body.
#[must_use]
pub fn sign_webhook_payload(secret: &str, body: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any size");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(bytes))
}

/// HTTP notification transport supporting Webhook (HMAC), Telegram, Discord, and Slack.
#[derive(Debug, Clone)]
pub struct Notifier {
    client: reqwest::Client,
    telegram_api_base: String,
}

impl Notifier {
    /// Builds a new [`Notifier`] with a 10s delivery timeout.
    pub fn new() -> Result<Self> {
        Self::with_telegram_base(DEFAULT_TELEGRAM_API_BASE)
    }

    /// Builds a [`Notifier`] with a custom Telegram Bot API base URL (useful for testing).
    pub fn with_telegram_base(telegram_api_base: impl Into<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("upbeat/", env!("CARGO_PKG_VERSION")))
            .timeout(DELIVERY_TIMEOUT)
            .build()?;
        Ok(Self {
            client,
            telegram_api_base: telegram_api_base.into().trim_end_matches('/').to_owned(),
        })
    }

    /// Delivers a single [`OutboxItem`] to `channel`.
    pub async fn deliver(&self, channel: &NotificationChannel, item: &OutboxItem) -> Result<()> {
        match &channel.config {
            NotificationChannelKind::Webhook {
                url,
                secret,
                headers,
            } => {
                let body = serde_json::to_vec(&item.payload)?;
                let mut req = self
                    .client
                    .post(url)
                    .header("Content-Type", "application/json")
                    .header("X-Upbeat-Delivery-Id", item.id.to_string())
                    .header("X-Upbeat-Event-Seq", item.event_seq_id.to_string());

                if let Some(sec) = secret {
                    let sig = sign_webhook_payload(sec, &body);
                    req = req.header("X-Upbeat-Signature-256", sig);
                }
                for (k, v) in headers {
                    req = req.header(k.as_str(), v.as_str());
                }

                let resp = req.body(body).send().await?;
                if !resp.status().is_success() {
                    return Err(UpbeatError::Io(std::io::Error::other(format!(
                        "webhook returned HTTP {}",
                        resp.status().as_u16()
                    ))));
                }
                Ok(())
            }
            NotificationChannelKind::Discord { webhook_url } => {
                let summary = format_event_summary(&item.payload);
                let resp = self
                    .client
                    .post(webhook_url)
                    .header("Content-Type", "application/json")
                    .body(serde_json::to_vec(&serde_json::json!({
                        "content": summary,
                    }))?)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    return Err(UpbeatError::Io(std::io::Error::other(format!(
                        "discord webhook returned HTTP {}",
                        resp.status().as_u16()
                    ))));
                }
                Ok(())
            }
            NotificationChannelKind::Slack { webhook_url } => {
                let summary = format_event_summary(&item.payload);
                let resp = self
                    .client
                    .post(webhook_url)
                    .header("Content-Type", "application/json")
                    .body(serde_json::to_vec(&serde_json::json!({
                        "text": summary,
                    }))?)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    return Err(UpbeatError::Io(std::io::Error::other(format!(
                        "slack webhook returned HTTP {}",
                        resp.status().as_u16()
                    ))));
                }
                Ok(())
            }
            NotificationChannelKind::Telegram { bot_token, chat_id } => {
                let url = format!("{}/bot{bot_token}/sendMessage", self.telegram_api_base);
                let summary = format_event_summary(&item.payload);
                let resp = self
                    .client
                    .post(url)
                    .header("Content-Type", "application/json")
                    .body(serde_json::to_vec(&serde_json::json!({
                        "chat_id": chat_id,
                        "text": summary,
                    }))?)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    return Err(UpbeatError::Io(std::io::Error::other(format!(
                        "telegram API returned HTTP {}",
                        resp.status().as_u16()
                    ))));
                }
                Ok(())
            }
        }
    }

    /// Delivers a single [`SubscriberOutboxItem`] to `sub` via Email API, Webhook, Slack, or Discord.
    pub async fn deliver_subscriber(
        &self,
        sub: &Subscriber,
        item: &SubscriberOutboxItem,
        email_cfg: Option<&StatusPageEmailConfig>,
    ) -> Result<()> {
        match sub.kind {
            SubscriberKind::Email => {
                let Some(cfg) = email_cfg else {
                    return Err(UpbeatError::Config(
                        "status_page.email is not configured for email subscribers".to_owned(),
                    ));
                };
                let (subject, text_body, html_body) = format_subscriber_email(sub, item);
                match cfg.provider {
                    EmailProviderKind::Resend => {
                        let body = serde_json::to_vec(&serde_json::json!({
                            "from": cfg.from,
                            "to": [sub.target],
                            "subject": subject,
                            "html": html_body,
                            "text": text_body,
                        }))?;
                        let mut req = self
                            .client
                            .post(&cfg.api_url)
                            .header("Content-Type", "application/json");
                        if let Some(ref key) = cfg.api_key {
                            req = req.bearer_auth(key);
                        }
                        let resp = req.body(body).send().await?;
                        if !resp.status().is_success() {
                            return Err(UpbeatError::Io(std::io::Error::other(format!(
                                "resend email API returned HTTP {}",
                                resp.status().as_u16()
                            ))));
                        }
                        Ok(())
                    }
                    EmailProviderKind::Webhook => {
                        let body = serde_json::to_vec(&serde_json::json!({
                            "from": cfg.from,
                            "to": sub.target,
                            "subject": subject,
                            "html": html_body,
                            "text": text_body,
                            "event": item.event_kind,
                            "payload": item.payload,
                        }))?;
                        let mut req = self
                            .client
                            .post(&cfg.api_url)
                            .header("Content-Type", "application/json");
                        if let Some(ref key) = cfg.api_key {
                            req = req.header("X-Upbeat-Signature-256", sign_webhook_payload(key, &body));
                        }
                        let resp = req.body(body).send().await?;
                        if !resp.status().is_success() {
                            return Err(UpbeatError::Io(std::io::Error::other(format!(
                                "email webhook returned HTTP {}",
                                resp.status().as_u16()
                            ))));
                        }
                        Ok(())
                    }
                }
            }
            SubscriberKind::Webhook => {
                let body = serde_json::to_vec(&serde_json::json!({
                    "event": item.event_kind,
                    "subscriber_id": sub.id,
                    "payload": item.payload,
                }))?;
                let mut req = self
                    .client
                    .post(&sub.target)
                    .header("Content-Type", "application/json")
                    .header("X-Upbeat-Delivery-Id", item.id.to_string());
                if let Some(ref sec) = sub.secret {
                    req = req.header("X-Upbeat-Signature-256", sign_webhook_payload(sec, &body));
                }
                let resp = req.body(body).send().await?;
                if !resp.status().is_success() {
                    return Err(UpbeatError::Io(std::io::Error::other(format!(
                        "subscriber webhook returned HTTP {}",
                        resp.status().as_u16()
                    ))));
                }
                Ok(())
            }
            SubscriberKind::Slack => {
                let summary = format_subscriber_summary(&item.event_kind, &item.payload);
                let resp = self
                    .client
                    .post(&sub.target)
                    .header("Content-Type", "application/json")
                    .body(serde_json::to_vec(&serde_json::json!({ "text": summary }))?)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    return Err(UpbeatError::Io(std::io::Error::other(format!(
                        "subscriber slack webhook returned HTTP {}",
                        resp.status().as_u16()
                    ))));
                }
                Ok(())
            }
            SubscriberKind::Discord => {
                let summary = format_subscriber_summary(&item.event_kind, &item.payload);
                let resp = self
                    .client
                    .post(&sub.target)
                    .header("Content-Type", "application/json")
                    .body(serde_json::to_vec(&serde_json::json!({ "content": summary }))?)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    return Err(UpbeatError::Io(std::io::Error::other(format!(
                        "subscriber discord webhook returned HTTP {}",
                        resp.status().as_u16()
                    ))));
                }
                Ok(())
            }
        }
    }
}

/// Background worker that drains due outbox items with exponential backoff retries.
#[derive(Debug)]
pub struct NotifierWorker;

impl NotifierWorker {
    /// Spawns the outbox dispatcher loop until `token` is cancelled.
    #[must_use]
    pub fn spawn(
        notifier: Notifier,
        writer: StorageWriter,
        poll_interval: Duration,
        max_attempts: u32,
        token: CancellationToken,
    ) -> JoinHandle<()> {
        Self::spawn_with_email(notifier, writer, None, poll_interval, max_attempts, token)
    }

    /// Spawns the outbox dispatcher loop draining both channel and public subscriber outboxes.
    #[must_use]
    pub fn spawn_with_email(
        notifier: Notifier,
        writer: StorageWriter,
        email_cfg: Option<StatusPageEmailConfig>,
        poll_interval: Duration,
        max_attempts: u32,
        token: CancellationToken,
    ) -> JoinHandle<()> {
        let poll_interval = poll_interval.max(Duration::from_millis(20));
        let max_attempts = max_attempts.max(1);
        tokio::spawn(async move {
            loop {
                if token.is_cancelled() {
                    break;
                }

                match writer.claim_due_outbox(32).await {
                    Ok(items) => {
                        for item in items {
                            if token.is_cancelled() {
                                break;
                            }
                            let channel = match writer.get_notification_channel(&item.channel_id).await {
                                Ok(Some(ch)) if ch.enabled => ch,
                                Ok(_) => {
                                    let _ = writer
                                        .mark_outbox_failed(
                                            item.id,
                                            "channel missing or disabled",
                                            None,
                                        )
                                        .await;
                                    continue;
                                }
                                Err(_) => continue,
                            };

                            match notifier.deliver(&channel, &item).await {
                                Ok(()) => {
                                    let _ = writer.mark_outbox_delivered(item.id).await;
                                }
                                Err(err) => {
                                    let next_at = compute_retry_at(item.attempts, max_attempts);
                                    let _ = writer
                                        .mark_outbox_failed(item.id, &err.to_string(), next_at)
                                        .await;
                                }
                            }
                        }
                    }
                    Err(UpbeatError::ChannelClosed) => break,
                    Err(_) => {}
                }

                match writer.claim_due_subscriber_outbox(32).await {
                    Ok(sub_items) => {
                        for item in sub_items {
                            if token.is_cancelled() {
                                break;
                            }
                            let sub = match writer.get_subscriber(&item.subscriber_id).await {
                                Ok(Some(sub)) => sub,
                                Ok(None) => {
                                    let _ = writer
                                        .mark_subscriber_outbox_failed(
                                            item.id,
                                            "subscriber deleted",
                                            None,
                                        )
                                        .await;
                                    continue;
                                }
                                Err(_) => continue,
                            };

                            match notifier
                                .deliver_subscriber(&sub, &item, email_cfg.as_ref())
                                .await
                            {
                                Ok(()) => {
                                    let _ = writer.mark_subscriber_outbox_delivered(item.id).await;
                                }
                                Err(err) => {
                                    let next_at = compute_retry_at(item.attempts, max_attempts);
                                    let _ = writer
                                        .mark_subscriber_outbox_failed(
                                            item.id,
                                            &err.to_string(),
                                            next_at,
                                        )
                                        .await;
                                }
                            }
                        }
                    }
                    Err(UpbeatError::ChannelClosed) => break,
                    Err(_) => {}
                }

                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = tokio::time::sleep(poll_interval) => {}
                }
            }
        })
    }
}

fn compute_retry_at(attempts: u32, max_attempts: u32) -> Option<chrono::DateTime<Utc>> {
    let next_attempt_num = attempts.saturating_add(1);
    if next_attempt_num >= max_attempts {
        None
    } else {
        let backoff_secs = 2_i64.pow(next_attempt_num.min(10)).min(300);
        Some(Utc::now() + ChronoDuration::seconds(backoff_secs))
    }
}

fn format_subscriber_summary(event_kind: &str, payload: &serde_json::Value) -> String {
    match event_kind {
        "incident_opened" => {
            let mon = payload["monitor_id"].as_str().unwrap_or("service");
            let err = payload["last_error"].as_str().unwrap_or("probe failed");
            format!("[Status] Incident opened for {mon}: {err}")
        }
        "incident_updated" => {
            let inc = payload["incident_id"].as_i64().unwrap_or(0);
            let phase = payload["phase"].as_str().unwrap_or("update");
            let body = payload["body"].as_str().unwrap_or("");
            format!("[Status] Incident #{inc} ({phase}): {body}")
        }
        "incident_resolved" => {
            let mon = payload["monitor_id"].as_str().unwrap_or("service");
            format!("[Status] Incident resolved for {mon}")
        }
        "maintenance_scheduled" => {
            let title = payload["title"].as_str().unwrap_or("Scheduled maintenance");
            let start = payload["scheduled_start"].as_str().unwrap_or("");
            format!("[Status] Maintenance scheduled: {title} at {start}")
        }
        _ => format!("[Status] {event_kind}: {payload}"),
    }
}

fn format_subscriber_email(
    sub: &Subscriber,
    item: &SubscriberOutboxItem,
) -> (String, String, String) {
    let unsub_url = item.payload["unsubscribe_url"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| format!("/public/v1/unsubscribe/{}", sub.unsubscribe_token));

    if item.event_kind == "subscriber_confirm" {
        let confirm_url = item.payload["confirm_url"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("/public/v1/confirm/{}", sub.confirm_token));
        let subject = "Confirm your status page subscription".to_owned();
        let text = format!(
            "Please confirm your status page subscription by visiting:\n{confirm_url}\n\nTo unsubscribe anytime: {unsub_url}"
        );
        let html = format!(
            "<p>Please confirm your status page subscription:</p><p><a href=\"{confirm_url}\">Confirm Subscription</a></p><p><small>Unsubscribe: <a href=\"{unsub_url}\">{unsub_url}</a></small></p>"
        );
        return (subject, text, html);
    }

    let summary = format_subscriber_summary(&item.event_kind, &item.payload);
    let subject = summary.clone();
    let text = format!("{summary}\n\nUnsubscribe: {unsub_url}");
    let html = format!(
        "<p>{}</p><p><small>Unsubscribe anytime: <a href=\"{unsub_url}\">Unsubscribe</a></small></p>",
        summary
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    );
    (subject, text, html)
}

fn format_event_summary(event: &serde_json::Value) -> String {
    let kind = event["kind"].as_str().unwrap_or("event");
    let monitor = event["monitor_id"].as_str().unwrap_or("unknown");
    let seq = event["seq_id"].as_i64().unwrap_or(0);
    let incident = event["incident_id"]
        .as_i64()
        .map(|id| format!(" incident=#{id}"))
        .unwrap_or_default();
    let payload_str = event["payload"].to_string();
    format!("[upbeat #{seq}] {kind} monitor={monitor}{incident} {payload_str}")
}
