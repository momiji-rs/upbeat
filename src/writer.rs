//! Single-writer batched persistence pipeline for high-concurrency SQLite writes.

use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::MissedTickBehavior;

use crate::error::{Result, UpbeatError};
use crate::incident::Transition;
use crate::model::{
    Event, Incident, IncidentNote, IncidentPostmortem, IncidentUpdate, IncidentUpdatePhase,
    MaintenanceWindow, MonitorSpec, NotificationChannel, OutboxItem, ProbeResult, Subscriber,
    SubscriberKind, SubscriberOutboxItem,
};
use crate::storage::Storage;

const EVENT_BROADCAST_CAPACITY: usize = 1024;
const COMMAND_QUEUE_CAPACITY: usize = 1024;

type CheckEntry = (ProbeResult, Transition, Option<u32>);

enum WriteCommand {
    RecordCheck {
        item: CheckEntry,
        reply: oneshot::Sender<Result<Vec<Event>>>,
    },
    UpsertMonitor {
        spec: Box<MonitorSpec>,
        reply: oneshot::Sender<Result<()>>,
    },
    DeleteMonitor {
        monitor_id: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    SilenceMonitor {
        monitor_id: String,
        until: DateTime<Utc>,
        reply: oneshot::Sender<Result<Event>>,
    },
    RecordConnectivityGuard {
        monitor_id: String,
        baseline_errors: Vec<String>,
        reply: oneshot::Sender<Result<Event>>,
    },
    ActiveIncident {
        monitor_id: String,
        reply: oneshot::Sender<Result<Option<Incident>>>,
    },
    SilencedUntil {
        monitor_id: String,
        reply: oneshot::Sender<Result<Option<DateTime<Utc>>>>,
    },
    AckIncident {
        incident_id: i64,
        reply: oneshot::Sender<Result<(Incident, Event)>>,
    },
    AddIncidentNote {
        incident_id: i64,
        author: String,
        body: String,
        reply: oneshot::Sender<Result<(IncidentNote, Event)>>,
    },
    UpsertNotificationChannel {
        channel: Box<NotificationChannel>,
        reply: oneshot::Sender<Result<()>>,
    },
    GetNotificationChannel {
        id: String,
        reply: oneshot::Sender<Result<Option<NotificationChannel>>>,
    },
    DeleteNotificationChannel {
        id: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    ClaimDueOutbox {
        limit: usize,
        reply: oneshot::Sender<Result<Vec<OutboxItem>>>,
    },
    MarkOutboxDelivered {
        outbox_id: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    MarkOutboxFailed {
        outbox_id: i64,
        error: String,
        next_attempt_at: Option<DateTime<Utc>>,
        reply: oneshot::Sender<Result<()>>,
    },
    RecordPushPing {
        token: String,
        payload: Option<String>,
        reply: oneshot::Sender<Result<(String, ProbeResult, Vec<Event>)>>,
    },
    LastPushPing {
        monitor_id: String,
        reply: oneshot::Sender<Result<Option<DateTime<Utc>>>>,
    },
    RunRollupAndPrune {
        raw_days: u32,
        reply: oneshot::Sender<Result<(usize, usize)>>,
    },
    AddIncidentUpdate {
        incident_id: i64,
        phase: IncidentUpdatePhase,
        author: String,
        body: String,
        reply: oneshot::Sender<Result<IncidentUpdate>>,
    },
    UpdateIncidentDetails {
        incident_id: i64,
        title: Option<String>,
        severity: Option<String>,
        postmortem: Option<IncidentPostmortem>,
        reply: oneshot::Sender<Result<Incident>>,
    },
    UpsertMaintenance {
        window: Box<MaintenanceWindow>,
        reply: oneshot::Sender<Result<MaintenanceWindow>>,
    },
    DeleteMaintenance {
        id: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    CreateSubscriber {
        kind: SubscriberKind,
        target: String,
        secret: Option<String>,
        monitor_ids: Vec<String>,
        incident_id: Option<i64>,
        base_url: Option<String>,
        reply: oneshot::Sender<Result<Subscriber>>,
    },
    ConfirmSubscriber {
        confirm_token: String,
        reply: oneshot::Sender<Result<Option<Subscriber>>>,
    },
    UnsubscribeByToken {
        unsubscribe_token: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    DeleteSubscriber {
        id: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    GetSubscriber {
        id: String,
        reply: oneshot::Sender<Result<Option<Subscriber>>>,
    },
    ClaimDueSubscriberOutbox {
        limit: usize,
        reply: oneshot::Sender<Result<Vec<SubscriberOutboxItem>>>,
    },
    MarkSubscriberOutboxDelivered {
        outbox_id: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    MarkSubscriberOutboxFailed {
        outbox_id: i64,
        error: String,
        next_attempt_at: Option<DateTime<Utc>>,
        reply: oneshot::Sender<Result<()>>,
    },
    Flush {
        reply: oneshot::Sender<Result<()>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<()>>,
    },
}

enum DbThreadJob {
    RecordBatch {
        items: Vec<CheckEntry>,
        replies: Vec<oneshot::Sender<Result<Vec<Event>>>>,
    },
    UpsertMonitor {
        spec: Box<MonitorSpec>,
        reply: oneshot::Sender<Result<()>>,
    },
    DeleteMonitor {
        monitor_id: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    SilenceMonitor {
        monitor_id: String,
        until: DateTime<Utc>,
        reply: oneshot::Sender<Result<Event>>,
    },
    RecordConnectivityGuard {
        monitor_id: String,
        baseline_errors: Vec<String>,
        reply: oneshot::Sender<Result<Event>>,
    },
    ActiveIncident {
        monitor_id: String,
        reply: oneshot::Sender<Result<Option<Incident>>>,
    },
    SilencedUntil {
        monitor_id: String,
        reply: oneshot::Sender<Result<Option<DateTime<Utc>>>>,
    },
    AckIncident {
        incident_id: i64,
        reply: oneshot::Sender<Result<(Incident, Event)>>,
    },
    AddIncidentNote {
        incident_id: i64,
        author: String,
        body: String,
        reply: oneshot::Sender<Result<(IncidentNote, Event)>>,
    },
    UpsertNotificationChannel {
        channel: Box<NotificationChannel>,
        reply: oneshot::Sender<Result<()>>,
    },
    GetNotificationChannel {
        id: String,
        reply: oneshot::Sender<Result<Option<NotificationChannel>>>,
    },
    DeleteNotificationChannel {
        id: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    ClaimDueOutbox {
        limit: usize,
        reply: oneshot::Sender<Result<Vec<OutboxItem>>>,
    },
    MarkOutboxDelivered {
        outbox_id: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    MarkOutboxFailed {
        outbox_id: i64,
        error: String,
        next_attempt_at: Option<DateTime<Utc>>,
        reply: oneshot::Sender<Result<()>>,
    },
    RecordPushPing {
        token: String,
        payload: Option<String>,
        reply: oneshot::Sender<Result<(String, ProbeResult, Vec<Event>)>>,
    },
    LastPushPing {
        monitor_id: String,
        reply: oneshot::Sender<Result<Option<DateTime<Utc>>>>,
    },
    RunRollupAndPrune {
        raw_days: u32,
        reply: oneshot::Sender<Result<(usize, usize)>>,
    },
    AddIncidentUpdate {
        incident_id: i64,
        phase: IncidentUpdatePhase,
        author: String,
        body: String,
        reply: oneshot::Sender<Result<IncidentUpdate>>,
    },
    UpdateIncidentDetails {
        incident_id: i64,
        title: Option<String>,
        severity: Option<String>,
        postmortem: Option<IncidentPostmortem>,
        reply: oneshot::Sender<Result<Incident>>,
    },
    UpsertMaintenance {
        window: Box<MaintenanceWindow>,
        reply: oneshot::Sender<Result<MaintenanceWindow>>,
    },
    DeleteMaintenance {
        id: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    CreateSubscriber {
        kind: SubscriberKind,
        target: String,
        secret: Option<String>,
        monitor_ids: Vec<String>,
        incident_id: Option<i64>,
        base_url: Option<String>,
        reply: oneshot::Sender<Result<Subscriber>>,
    },
    ConfirmSubscriber {
        confirm_token: String,
        reply: oneshot::Sender<Result<Option<Subscriber>>>,
    },
    UnsubscribeByToken {
        unsubscribe_token: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    DeleteSubscriber {
        id: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    GetSubscriber {
        id: String,
        reply: oneshot::Sender<Result<Option<Subscriber>>>,
    },
    ClaimDueSubscriberOutbox {
        limit: usize,
        reply: oneshot::Sender<Result<Vec<SubscriberOutboxItem>>>,
    },
    MarkSubscriberOutboxDelivered {
        outbox_id: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    MarkSubscriberOutboxFailed {
        outbox_id: i64,
        error: String,
        next_attempt_at: Option<DateTime<Utc>>,
        reply: oneshot::Sender<Result<()>>,
    },
    Flush {
        reply: oneshot::Sender<Result<()>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<()>>,
    },
}

/// Cloneable handle to the single-writer SQLite batcher and live event broadcaster.
#[derive(Debug, Clone)]
pub struct StorageWriter {
    cmd_tx: mpsc::Sender<WriteCommand>,
    event_tx: broadcast::Sender<Event>,
}

impl StorageWriter {
    /// Spawns a dedicated SQLite writer thread and an async batch accumulator task.
    #[must_use]
    pub fn spawn(storage: Storage, batch_size: usize, flush_ms: u64) -> Self {
        let batch_size = batch_size.max(1);
        let flush_ms = flush_ms.max(10);

        let (cmd_tx, cmd_rx) = mpsc::channel::<WriteCommand>(COMMAND_QUEUE_CAPACITY);
        let (event_tx, _) = broadcast::channel::<Event>(EVENT_BROADCAST_CAPACITY);
        let (job_tx, job_rx) = std_mpsc::channel::<DbThreadJob>();

        let event_tx_for_thread = event_tx.clone();
        std::thread::Builder::new()
            .name("upbeat-sqlite-writer".to_owned())
            .spawn(move || run_db_thread(storage, job_rx, event_tx_for_thread))
            .expect("failed to spawn upbeat sqlite writer thread");

        tokio::spawn(run_batcher_task(cmd_rx, job_tx, batch_size, flush_ms));

        Self { cmd_tx, event_tx }
    }

    /// Subscribes to live [`Event`]s immediately after each SQLite transaction commits.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<Event> {
        self.event_tx.subscribe()
    }

    pub(crate) fn event_sender(&self) -> broadcast::Sender<Event> {
        self.event_tx.clone()
    }

    /// Queues a probe result and transition into the write batch and resolves once persisted.
    pub async fn record_check(
        &self,
        result: ProbeResult,
        transition: Transition,
        tls_warn_days: Option<u32>,
    ) -> Result<Vec<Event>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::RecordCheck {
                item: (result, transition, tls_warn_days),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Inserts or updates a monitor specification.
    pub async fn upsert_monitor(&self, spec: MonitorSpec) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::UpsertMonitor {
                spec: Box::new(spec),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Deletes a monitor specification by ID.
    pub async fn delete_monitor(&self, monitor_id: &str) -> Result<bool> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::DeleteMonitor {
                monitor_id: monitor_id.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Silences `monitor_id` until `until`.
    pub async fn silence_monitor(&self, monitor_id: &str, until: DateTime<Utc>) -> Result<Event> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::SilenceMonitor {
                monitor_id: monitor_id.to_owned(),
                until,
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Records a [`crate::model::EventKind::ConnectivityGuardTripped`] event.
    pub async fn record_connectivity_guard(
        &self,
        monitor_id: &str,
        baseline_errors: Vec<String>,
    ) -> Result<Event> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::RecordConnectivityGuard {
                monitor_id: monitor_id.to_owned(),
                baseline_errors,
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Queries the currently active incident for `monitor_id`.
    pub async fn active_incident(&self, monitor_id: &str) -> Result<Option<Incident>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::ActiveIncident {
                monitor_id: monitor_id.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Queries the maintenance silence expiry for `monitor_id`.
    pub async fn silenced_until(&self, monitor_id: &str) -> Result<Option<DateTime<Utc>>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::SilencedUntil {
                monitor_id: monitor_id.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Acknowledges an open incident through the single-writer thread.
    pub async fn ack_incident(&self, incident_id: i64) -> Result<(Incident, Event)> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::AckIncident {
                incident_id,
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Appends a timeline note to an incident through the single-writer thread.
    pub async fn add_incident_note(
        &self,
        incident_id: i64,
        author: &str,
        body: &str,
    ) -> Result<(IncidentNote, Event)> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::AddIncidentNote {
                incident_id,
                author: author.to_owned(),
                body: body.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Inserts or updates a notification channel through the single-writer thread.
    pub async fn upsert_notification_channel(&self, channel: NotificationChannel) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::UpsertNotificationChannel {
                channel: Box::new(channel),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Fetches a notification channel by ID through the single-writer thread.
    pub async fn get_notification_channel(&self, id: &str) -> Result<Option<NotificationChannel>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::GetNotificationChannel {
                id: id.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Deletes a notification channel by ID through the single-writer thread.
    pub async fn delete_notification_channel(&self, id: &str) -> Result<bool> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::DeleteNotificationChannel {
                id: id.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Claims up to `limit` due pending notification outbox items.
    pub async fn claim_due_outbox(&self, limit: usize) -> Result<Vec<OutboxItem>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::ClaimDueOutbox {
                limit,
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Marks an outbox item as delivered.
    pub async fn mark_outbox_delivered(&self, outbox_id: i64) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::MarkOutboxDelivered {
                outbox_id,
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Records a failed outbox delivery attempt.
    pub async fn mark_outbox_failed(
        &self,
        outbox_id: i64,
        error: &str,
        next_attempt_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::MarkOutboxFailed {
                outbox_id,
                error: error.to_owned(),
                next_attempt_at,
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Records a passive push heartbeat ping through the single-writer thread.
    pub async fn record_push_ping(
        &self,
        token: &str,
        payload: Option<String>,
    ) -> Result<(String, ProbeResult, Vec<Event>)> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::RecordPushPing {
                token: token.to_owned(),
                payload,
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Queries the last push heartbeat timestamp for `monitor_id`.
    pub async fn last_push_ping(&self, monitor_id: &str) -> Result<Option<DateTime<Utc>>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::LastPushPing {
                monitor_id: monitor_id.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Computes hourly/daily rollups and prunes raw checks older than `raw_days`.
    pub async fn run_rollup_and_prune(&self, raw_days: u32) -> Result<(usize, usize)> {
        self.rpc(|reply| WriteCommand::RunRollupAndPrune { raw_days, reply })
            .await
    }

    /// Appends a status-page update entry to an incident timeline.
    pub async fn add_incident_update(
        &self,
        incident_id: i64,
        phase: IncidentUpdatePhase,
        author: &str,
        body: &str,
    ) -> Result<IncidentUpdate> {
        self.rpc(|reply| WriteCommand::AddIncidentUpdate {
            incident_id,
            phase,
            author: author.to_owned(),
            body: body.to_owned(),
            reply,
        })
        .await
    }

    /// Updates public incident metadata (`title`, `severity`) and postmortem/RCA.
    pub async fn update_incident_details(
        &self,
        incident_id: i64,
        title: Option<String>,
        severity: Option<String>,
        postmortem: Option<IncidentPostmortem>,
    ) -> Result<Incident> {
        self.rpc(|reply| WriteCommand::UpdateIncidentDetails {
            incident_id,
            title,
            severity,
            postmortem,
            reply,
        })
        .await
    }

    /// Creates or updates a scheduled maintenance window.
    pub async fn upsert_maintenance(&self, window: MaintenanceWindow) -> Result<MaintenanceWindow> {
        self.rpc(|reply| WriteCommand::UpsertMaintenance {
            window: Box::new(window),
            reply,
        })
        .await
    }

    /// Deletes a maintenance window by ID.
    pub async fn delete_maintenance(&self, id: &str) -> Result<bool> {
        self.rpc(|reply| WriteCommand::DeleteMaintenance {
            id: id.to_owned(),
            reply,
        })
        .await
    }

    /// Registers a public status page subscriber (queues confirmation email for `Email`).
    pub async fn create_subscriber(
        &self,
        kind: SubscriberKind,
        target: &str,
        secret: Option<String>,
        monitor_ids: Vec<String>,
        incident_id: Option<i64>,
        base_url: Option<String>,
    ) -> Result<Subscriber> {
        self.rpc(|reply| WriteCommand::CreateSubscriber {
            kind,
            target: target.to_owned(),
            secret,
            monitor_ids,
            incident_id,
            base_url,
            reply,
        })
        .await
    }

    /// Confirms an email subscriber using `confirm_token`.
    pub async fn confirm_subscriber(&self, confirm_token: &str) -> Result<Option<Subscriber>> {
        self.rpc(|reply| WriteCommand::ConfirmSubscriber {
            confirm_token: confirm_token.to_owned(),
            reply,
        })
        .await
    }

    /// Removes a subscriber using `unsubscribe_token`.
    pub async fn unsubscribe_by_token(&self, unsubscribe_token: &str) -> Result<bool> {
        self.rpc(|reply| WriteCommand::UnsubscribeByToken {
            unsubscribe_token: unsubscribe_token.to_owned(),
            reply,
        })
        .await
    }

    /// Deletes a subscriber by ID.
    pub async fn delete_subscriber(&self, id: &str) -> Result<bool> {
        self.rpc(|reply| WriteCommand::DeleteSubscriber {
            id: id.to_owned(),
            reply,
        })
        .await
    }

    /// Fetches a subscriber by ID.
    pub async fn get_subscriber(&self, id: &str) -> Result<Option<Subscriber>> {
        self.rpc(|reply| WriteCommand::GetSubscriber {
            id: id.to_owned(),
            reply,
        })
        .await
    }

    /// Claims up to `limit` due subscriber outbox records.
    pub async fn claim_due_subscriber_outbox(
        &self,
        limit: usize,
    ) -> Result<Vec<SubscriberOutboxItem>> {
        self.rpc(|reply| WriteCommand::ClaimDueSubscriberOutbox { limit, reply })
            .await
    }

    /// Marks a subscriber outbox item as delivered.
    pub async fn mark_subscriber_outbox_delivered(&self, outbox_id: i64) -> Result<()> {
        self.rpc(|reply| WriteCommand::MarkSubscriberOutboxDelivered { outbox_id, reply })
            .await
    }

    /// Marks a subscriber outbox attempt as failed.
    pub async fn mark_subscriber_outbox_failed(
        &self,
        outbox_id: i64,
        error: &str,
        next_attempt_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        self.rpc(|reply| WriteCommand::MarkSubscriberOutboxFailed {
            outbox_id,
            error: error.to_owned(),
            next_attempt_at,
            reply,
        })
        .await
    }

    async fn rpc<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<T>>) -> WriteCommand,
    ) -> Result<T> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(make(reply_tx))
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Flushes any pending batched checks to SQLite.
    pub async fn flush(&self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::Flush { reply: reply_tx })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Flushes all pending writes and shuts down the background writer thread.
    pub async fn shutdown(self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WriteCommand::Shutdown { reply: reply_tx })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }
}

async fn run_batcher_task(
    mut cmd_rx: mpsc::Receiver<WriteCommand>,
    job_tx: std_mpsc::Sender<DbThreadJob>,
    batch_size: usize,
    flush_ms: u64,
) {
    let mut pending_items: Vec<CheckEntry> = Vec::with_capacity(batch_size);
    let mut pending_replies: Vec<oneshot::Sender<Result<Vec<Event>>>> =
        Vec::with_capacity(batch_size);

    let mut ticker = tokio::time::interval(Duration::from_millis(flush_ms));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                    break;
                };

                match cmd {
                    WriteCommand::RecordCheck { item, reply } => {
                        pending_items.push(item);
                        pending_replies.push(reply);
                        if pending_items.len() >= batch_size {
                            flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        }
                    }
                    WriteCommand::UpsertMonitor { spec, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx.send(DbThreadJob::UpsertMonitor { spec, reply }).is_err() {
                            break;
                        }
                    }
                    WriteCommand::DeleteMonitor { monitor_id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx.send(DbThreadJob::DeleteMonitor { monitor_id, reply }).is_err() {
                            break;
                        }
                    }
                    WriteCommand::SilenceMonitor { monitor_id, until, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx.send(DbThreadJob::SilenceMonitor { monitor_id, until, reply }).is_err() {
                            break;
                        }
                    }
                    WriteCommand::RecordConnectivityGuard { monitor_id, baseline_errors, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx.send(DbThreadJob::RecordConnectivityGuard { monitor_id, baseline_errors, reply }).is_err() {
                            break;
                        }
                    }
                    WriteCommand::ActiveIncident { monitor_id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx.send(DbThreadJob::ActiveIncident { monitor_id, reply }).is_err() {
                            break;
                        }
                    }
                    WriteCommand::SilencedUntil { monitor_id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx.send(DbThreadJob::SilencedUntil { monitor_id, reply }).is_err() {
                            break;
                        }
                    }
                    WriteCommand::AckIncident { incident_id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx.send(DbThreadJob::AckIncident { incident_id, reply }).is_err() {
                            break;
                        }
                    }
                    WriteCommand::AddIncidentNote {
                        incident_id,
                        author,
                        body,
                        reply,
                    } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::AddIncidentNote {
                                incident_id,
                                author,
                                body,
                                reply,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::UpsertNotificationChannel { channel, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::UpsertNotificationChannel { channel, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::GetNotificationChannel { id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::GetNotificationChannel { id, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::DeleteNotificationChannel { id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::DeleteNotificationChannel { id, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::ClaimDueOutbox { limit, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx.send(DbThreadJob::ClaimDueOutbox { limit, reply }).is_err() {
                            break;
                        }
                    }
                    WriteCommand::MarkOutboxDelivered { outbox_id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::MarkOutboxDelivered { outbox_id, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::MarkOutboxFailed {
                        outbox_id,
                        error,
                        next_attempt_at,
                        reply,
                    } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::MarkOutboxFailed {
                                outbox_id,
                                error,
                                next_attempt_at,
                                reply,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::RecordPushPing {
                        token,
                        payload,
                        reply,
                    } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::RecordPushPing {
                                token,
                                payload,
                                reply,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::LastPushPing { monitor_id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::LastPushPing { monitor_id, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::RunRollupAndPrune { raw_days, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::RunRollupAndPrune { raw_days, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::AddIncidentUpdate {
                        incident_id,
                        phase,
                        author,
                        body,
                        reply,
                    } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::AddIncidentUpdate {
                                incident_id,
                                phase,
                                author,
                                body,
                                reply,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::UpdateIncidentDetails {
                        incident_id,
                        title,
                        severity,
                        postmortem,
                        reply,
                    } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::UpdateIncidentDetails {
                                incident_id,
                                title,
                                severity,
                                postmortem,
                                reply,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::UpsertMaintenance { window, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::UpsertMaintenance { window, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::DeleteMaintenance { id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::DeleteMaintenance { id, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::CreateSubscriber {
                        kind,
                        target,
                        secret,
                        monitor_ids,
                        incident_id,
                        base_url,
                        reply,
                    } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::CreateSubscriber {
                                kind,
                                target,
                                secret,
                                monitor_ids,
                                incident_id,
                                base_url,
                                reply,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::ConfirmSubscriber {
                        confirm_token,
                        reply,
                    } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::ConfirmSubscriber {
                                confirm_token,
                                reply,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::UnsubscribeByToken {
                        unsubscribe_token,
                        reply,
                    } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::UnsubscribeByToken {
                                unsubscribe_token,
                                reply,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::DeleteSubscriber { id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::DeleteSubscriber { id, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::GetSubscriber { id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::GetSubscriber { id, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::ClaimDueSubscriberOutbox { limit, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::ClaimDueSubscriberOutbox { limit, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::MarkSubscriberOutboxDelivered { outbox_id, reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::MarkSubscriberOutboxDelivered { outbox_id, reply })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::MarkSubscriberOutboxFailed {
                        outbox_id,
                        error,
                        next_attempt_at,
                        reply,
                    } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx
                            .send(DbThreadJob::MarkSubscriberOutboxFailed {
                                outbox_id,
                                error,
                                next_attempt_at,
                                reply,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WriteCommand::Flush { reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        if job_tx.send(DbThreadJob::Flush { reply }).is_err() {
                            break;
                        }
                    }
                    WriteCommand::Shutdown { reply } => {
                        flush_pending(&mut pending_items, &mut pending_replies, &job_tx);
                        let _ = job_tx.send(DbThreadJob::Shutdown { reply });
                        break;
                    }
                }
            }
        }
    }
}

fn flush_pending(
    items: &mut Vec<CheckEntry>,
    replies: &mut Vec<oneshot::Sender<Result<Vec<Event>>>>,
    job_tx: &std_mpsc::Sender<DbThreadJob>,
) {
    if items.is_empty() {
        return;
    }
    let batch_items = std::mem::take(items);
    let batch_replies = std::mem::take(replies);
    if let Err(err) = job_tx.send(DbThreadJob::RecordBatch {
        items: batch_items,
        replies: batch_replies,
    }) && let DbThreadJob::RecordBatch { replies, .. } = err.0
    {
        for r in replies {
            let _ = r.send(Err(UpbeatError::ChannelClosed));
        }
    }
}

fn run_db_thread(
    mut storage: Storage,
    job_rx: std_mpsc::Receiver<DbThreadJob>,
    event_tx: broadcast::Sender<Event>,
) {
    while let Ok(job) = job_rx.recv() {
        match job {
            DbThreadJob::RecordBatch { items, replies } => match storage.record_check_batch(&items) {
                Ok(all_events) => {
                    for event in &all_events {
                        let _ = event_tx.send(event.clone());
                    }
                    let mut cursor = 0;
                    for (reply, (result, _, _)) in replies.into_iter().zip(items.iter()) {
                        let start = cursor;
                        if cursor < all_events.len()
                            && all_events[cursor].monitor_id == result.monitor_id
                        {
                            cursor += 1;
                            while cursor < all_events.len()
                                && all_events[cursor].monitor_id == result.monitor_id
                                && !matches!(
                                    all_events[cursor].kind,
                                    crate::model::EventKind::CheckPassed
                                        | crate::model::EventKind::CheckDegraded
                                        | crate::model::EventKind::CheckFailed
                                )
                            {
                                cursor += 1;
                            }
                        }
                        let _ = reply.send(Ok(all_events[start..cursor].to_vec()));
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    for reply in replies {
                        let _ = reply.send(Err(UpbeatError::Io(std::io::Error::other(
                            msg.clone(),
                        ))));
                    }
                }
            },
            DbThreadJob::UpsertMonitor { spec, reply } => {
                let _ = reply.send(storage.upsert_monitor(&spec));
            }
            DbThreadJob::DeleteMonitor { monitor_id, reply } => {
                let _ = reply.send(storage.delete_monitor(&monitor_id));
            }
            DbThreadJob::SilenceMonitor {
                monitor_id,
                until,
                reply,
            } => {
                let res = storage.silence_monitor(&monitor_id, until);
                if let Ok(ref event) = res {
                    let _ = event_tx.send(event.clone());
                }
                let _ = reply.send(res);
            }
            DbThreadJob::RecordConnectivityGuard {
                monitor_id,
                baseline_errors,
                reply,
            } => {
                let res = storage.record_connectivity_guard_tripped(&monitor_id, &baseline_errors);
                if let Ok(ref event) = res {
                    let _ = event_tx.send(event.clone());
                }
                let _ = reply.send(res);
            }
            DbThreadJob::ActiveIncident { monitor_id, reply } => {
                let _ = reply.send(storage.active_incident(&monitor_id));
            }
            DbThreadJob::SilencedUntil { monitor_id, reply } => {
                let _ = reply.send(storage.silenced_until(&monitor_id));
            }
            DbThreadJob::AckIncident { incident_id, reply } => {
                let res = storage.ack_incident(incident_id);
                if let Ok((_, ref event)) = res {
                    let _ = event_tx.send(event.clone());
                }
                let _ = reply.send(res);
            }
            DbThreadJob::AddIncidentNote {
                incident_id,
                author,
                body,
                reply,
            } => {
                let res = storage.add_incident_note(incident_id, &author, &body);
                if let Ok((_, ref event)) = res {
                    let _ = event_tx.send(event.clone());
                }
                let _ = reply.send(res);
            }
            DbThreadJob::UpsertNotificationChannel { channel, reply } => {
                let _ = reply.send(storage.upsert_notification_channel(&channel));
            }
            DbThreadJob::GetNotificationChannel { id, reply } => {
                let _ = reply.send(storage.get_notification_channel(&id));
            }
            DbThreadJob::DeleteNotificationChannel { id, reply } => {
                let _ = reply.send(storage.delete_notification_channel(&id));
            }
            DbThreadJob::ClaimDueOutbox { limit, reply } => {
                let _ = reply.send(storage.claim_due_outbox(limit));
            }
            DbThreadJob::MarkOutboxDelivered { outbox_id, reply } => {
                let _ = reply.send(storage.mark_outbox_delivered(outbox_id));
            }
            DbThreadJob::MarkOutboxFailed {
                outbox_id,
                error,
                next_attempt_at,
                reply,
            } => {
                let _ = reply.send(storage.mark_outbox_failed(outbox_id, &error, next_attempt_at));
            }
            DbThreadJob::RecordPushPing {
                token,
                payload,
                reply,
            } => {
                let res = storage.record_push_ping(&token, payload.as_deref());
                if let Ok((_, _, ref events)) = res {
                    for ev in events {
                        let _ = event_tx.send(ev.clone());
                    }
                }
                let _ = reply.send(res);
            }
            DbThreadJob::LastPushPing { monitor_id, reply } => {
                let _ = reply.send(storage.last_push_ping(&monitor_id));
            }
            DbThreadJob::RunRollupAndPrune { raw_days, reply } => {
                let res = (|| -> Result<(usize, usize)> {
                    let rolled = storage.compute_rollups()?;
                    let cutoff = Utc::now() - ChronoDuration::days(i64::from(raw_days.max(1)));
                    let pruned = storage.prune_old_checks(cutoff, 5000)?;
                    Ok((rolled, pruned))
                })();
                let _ = reply.send(res);
            }
            DbThreadJob::AddIncidentUpdate {
                incident_id,
                phase,
                author,
                body,
                reply,
            } => {
                let _ = reply.send(storage.add_incident_update(incident_id, phase, &author, &body));
            }
            DbThreadJob::UpdateIncidentDetails {
                incident_id,
                title,
                severity,
                postmortem,
                reply,
            } => {
                let _ = reply.send(storage.update_incident_details(
                    incident_id,
                    title,
                    severity,
                    postmortem,
                ));
            }
            DbThreadJob::UpsertMaintenance { window, reply } => {
                let _ = reply.send(storage.upsert_maintenance(&window));
            }
            DbThreadJob::DeleteMaintenance { id, reply } => {
                let _ = reply.send(storage.delete_maintenance(&id));
            }
            DbThreadJob::CreateSubscriber {
                kind,
                target,
                secret,
                monitor_ids,
                incident_id,
                base_url,
                reply,
            } => {
                let _ = reply.send(storage.create_subscriber(
                    kind,
                    &target,
                    secret,
                    monitor_ids,
                    incident_id,
                    base_url.as_deref(),
                ));
            }
            DbThreadJob::ConfirmSubscriber {
                confirm_token,
                reply,
            } => {
                let _ = reply.send(storage.confirm_subscriber(&confirm_token));
            }
            DbThreadJob::UnsubscribeByToken {
                unsubscribe_token,
                reply,
            } => {
                let _ = reply.send(storage.unsubscribe_by_token(&unsubscribe_token));
            }
            DbThreadJob::DeleteSubscriber { id, reply } => {
                let _ = reply.send(storage.delete_subscriber(&id));
            }
            DbThreadJob::GetSubscriber { id, reply } => {
                let _ = reply.send(storage.get_subscriber(&id));
            }
            DbThreadJob::ClaimDueSubscriberOutbox { limit, reply } => {
                let _ = reply.send(storage.claim_due_subscriber_outbox(limit));
            }
            DbThreadJob::MarkSubscriberOutboxDelivered { outbox_id, reply } => {
                let _ = reply.send(storage.mark_subscriber_outbox_delivered(outbox_id));
            }
            DbThreadJob::MarkSubscriberOutboxFailed {
                outbox_id,
                error,
                next_attempt_at,
                reply,
            } => {
                let _ = reply.send(storage.mark_subscriber_outbox_failed(
                    outbox_id,
                    &error,
                    next_attempt_at,
                ));
            }
            DbThreadJob::Flush { reply } => {
                let _ = reply.send(Ok(()));
            }
            DbThreadJob::Shutdown { reply } => {
                let _ = reply.send(Ok(()));
                break;
            }
        }
    }
}
