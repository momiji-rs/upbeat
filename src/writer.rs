//! Single-writer batched persistence pipeline for high-concurrency SQLite writes.

use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::MissedTickBehavior;

use crate::error::{Result, UpbeatError};
use crate::incident::Transition;
use crate::model::{Event, Incident, MonitorSpec, ProbeResult};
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
