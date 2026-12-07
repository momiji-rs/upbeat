//! Dynamic multi-monitor scheduler with startup jitter, bounded concurrency,
//! fast-retry confirmation, maintenance silencing, and self-connectivity protection.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, Utc};
use tokio::sync::{Mutex, Semaphore, broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::{Result, UpbeatError};
use crate::incident::{MonitorStateMachine, Transition};
use crate::model::{ErrorClass, Event, MonitorSpec, MonitorTarget, ProbeResult, ProbeStatus};
use crate::probe::Prober;
use crate::writer::StorageWriter;

const CONNECTIVITY_CACHE_TTL: Duration = Duration::from_secs(5);
const CONNECTIVITY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Runtime configuration for [`Scheduler`].
#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    /// Region label passed to [`Prober::check_with_region`].
    pub region: String,
    /// Global limit of concurrent in-flight probes across all monitors.
    pub max_concurrency: usize,
    /// Whether to stagger initial monitor ticks deterministically by monitor ID.
    pub enable_jitter: bool,
    /// Baseline endpoints probed when an incident is about to open to guard against host offline state.
    pub connectivity_check_targets: Vec<MonitorTarget>,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            region: "local".to_owned(),
            max_concurrency: 32,
            enable_jitter: true,
            connectivity_check_targets: Vec::new(),
        }
    }
}

enum SchedulerCommand {
    UpsertMonitor {
        spec: Box<MonitorSpec>,
        reply: oneshot::Sender<Result<()>>,
    },
    RemoveMonitor {
        monitor_id: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    TriggerCheck {
        monitor_id: String,
        reply: oneshot::Sender<Result<ProbeResult>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<()>>,
    },
}

struct ActiveMonitorTask {
    token: CancellationToken,
    trigger_tx: mpsc::Sender<oneshot::Sender<Result<ProbeResult>>>,
    join_handle: JoinHandle<()>,
}

#[derive(Debug, Clone)]
struct ConnectivityCache {
    checked_at: Instant,
    is_online: bool,
    errors: Vec<String>,
}

struct SharedRuntime {
    prober: Prober,
    writer: StorageWriter,
    semaphore: Arc<Semaphore>,
    region: String,
    enable_jitter: bool,
    connectivity_targets: Vec<MonitorTarget>,
    connectivity_cache: Mutex<Option<ConnectivityCache>>,
}

/// Entrypoint for spawning the dynamic multi-monitor scheduler.
#[derive(Debug)]
pub struct Scheduler;

impl Scheduler {
    /// Spawns the scheduler coordinator task and returns a cloneable [`SchedulerHandle`].
    #[must_use]
    pub fn spawn(prober: Prober, writer: StorageWriter, config: SchedulerConfig) -> SchedulerHandle {
        let (cmd_tx, cmd_rx) = mpsc::channel::<SchedulerCommand>(256);
        let event_tx = writer.event_sender();
        let runtime = Arc::new(SharedRuntime {
            prober,
            writer: writer.clone(),
            semaphore: Arc::new(Semaphore::new(config.max_concurrency.max(1))),
            region: config.region,
            enable_jitter: config.enable_jitter,
            connectivity_targets: config.connectivity_check_targets,
            connectivity_cache: Mutex::new(None),
        });

        tokio::spawn(run_coordinator(cmd_rx, runtime, writer));

        SchedulerHandle { cmd_tx, event_tx }
    }
}

/// Cloneable control handle for managing a running [`Scheduler`].
#[derive(Debug, Clone)]
pub struct SchedulerHandle {
    cmd_tx: mpsc::Sender<SchedulerCommand>,
    event_tx: broadcast::Sender<Event>,
}

impl SchedulerHandle {
    /// Inserts or updates a monitor in SQLite and starts/reloads its worker task.
    pub async fn upsert_monitor(&self, spec: MonitorSpec) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SchedulerCommand::UpsertMonitor {
                spec: Box::new(spec),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Cancels a monitor's worker task and deletes it from SQLite.
    pub async fn remove_monitor(&self, monitor_id: &str) -> Result<bool> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SchedulerCommand::RemoveMonitor {
                monitor_id: monitor_id.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Triggers an immediate probe execution for `monitor_id` through its worker loop.
    pub async fn trigger_check(&self, monitor_id: &str) -> Result<ProbeResult> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SchedulerCommand::TriggerCheck {
                monitor_id: monitor_id.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }

    /// Subscribes to live [`Event`]s emitted by the scheduler's storage writer.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<Event> {
        self.event_tx.subscribe()
    }

    /// Cancels all monitor tasks, flushes batched SQLite writes, and stops the scheduler.
    pub async fn shutdown(self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SchedulerCommand::Shutdown { reply: reply_tx })
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;
        reply_rx.await.map_err(|_| UpbeatError::ChannelClosed)?
    }
}

async fn run_coordinator(
    mut cmd_rx: mpsc::Receiver<SchedulerCommand>,
    runtime: Arc<SharedRuntime>,
    writer: StorageWriter,
) {
    let root_token = CancellationToken::new();
    let mut active: HashMap<String, ActiveMonitorTask> = HashMap::new();

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            SchedulerCommand::UpsertMonitor { spec, reply } => {
                let spec = *spec;
                let id = spec.id.clone();

                if let Some(prev) = active.remove(&id) {
                    prev.token.cancel();
                    let _ = prev.join_handle.await;
                }

                if let Err(err) = runtime.writer.upsert_monitor(spec.clone()).await {
                    let _ = reply.send(Err(err));
                    continue;
                }

                if !spec.paused {
                    let token = root_token.child_token();
                    let (trigger_tx, trigger_rx) = mpsc::channel(16);
                    let rt_clone = Arc::clone(&runtime);
                    let spec_clone = spec.clone();
                    let token_clone = token.clone();
                    let join_handle = tokio::spawn(run_monitor_worker(
                        spec_clone,
                        rt_clone,
                        token_clone,
                        trigger_rx,
                    ));
                    active.insert(
                        id,
                        ActiveMonitorTask {
                            token,
                            trigger_tx,
                            join_handle,
                        },
                    );
                }

                let _ = reply.send(Ok(()));
            }
            SchedulerCommand::RemoveMonitor { monitor_id, reply } => {
                if let Some(prev) = active.remove(&monitor_id) {
                    prev.token.cancel();
                    let _ = prev.join_handle.await;
                }
                let res = runtime.writer.delete_monitor(&monitor_id).await;
                let _ = reply.send(res);
            }
            SchedulerCommand::TriggerCheck { monitor_id, reply } => {
                if let Some(entry) = active.get(&monitor_id) {
                    let tx = entry.trigger_tx.clone();
                    tokio::spawn(async move {
                        let (worker_reply_tx, worker_reply_rx) = oneshot::channel();
                        if tx.send(worker_reply_tx).await.is_err() {
                            let _ = reply.send(Err(UpbeatError::ChannelClosed));
                            return;
                        }
                        match worker_reply_rx.await {
                            Ok(res) => {
                                let _ = reply.send(res);
                            }
                            Err(_) => {
                                let _ = reply.send(Err(UpbeatError::ChannelClosed));
                            }
                        }
                    });
                } else {
                    let _ = reply.send(Err(UpbeatError::NotFound(format!(
                        "active monitor `{monitor_id}` not found"
                    ))));
                }
            }
            SchedulerCommand::Shutdown { reply } => {
                root_token.cancel();
                for (_, task) in active.drain() {
                    let _ = task.join_handle.await;
                }
                drop(runtime);
                let res = writer.shutdown().await;
                let _ = reply.send(res);
                break;
            }
        }
    }
}

async fn run_monitor_worker(
    spec: MonitorSpec,
    runtime: Arc<SharedRuntime>,
    token: CancellationToken,
    mut trigger_rx: mpsc::Receiver<oneshot::Sender<Result<ProbeResult>>>,
) {
    if runtime.enable_jitter && spec.interval_secs > 1 {
        let jitter = deterministic_jitter(&spec.id, spec.interval_secs);
        if !jitter.is_zero() {
            tokio::select! {
                _ = token.cancelled() => return,
                _ = tokio::time::sleep(jitter) => {}
            }
        }
    }

    let mut machine = match runtime.writer.active_incident(&spec.id).await {
        Ok(Some(inc)) => MonitorStateMachine::from_full_state(
            spec.confirm_failures,
            spec.confirm_recoveries,
            inc.failure_count,
            true,
        ),
        _ => MonitorStateMachine::with_thresholds(spec.confirm_failures, spec.confirm_recoveries),
    };

    loop {
        if token.is_cancelled() {
            break;
        }

        let probe_res = execute_and_record(&spec, &runtime, &mut machine).await;
        if let Err(UpbeatError::ChannelClosed) = &probe_res {
            break;
        }

        let sleep_secs = if machine.is_pending_confirmation() {
            spec.retry_interval_secs.unwrap_or(spec.interval_secs)
        } else {
            spec.interval_secs
        }
        .max(1);

        let sleeper = tokio::time::sleep(Duration::from_secs(sleep_secs));
        tokio::pin!(sleeper);

        loop {
            tokio::select! {
                _ = token.cancelled() => return,
                Some(reply) = trigger_rx.recv() => {
                    let res = execute_and_record(&spec, &runtime, &mut machine).await;
                    let _ = reply.send(res);
                }
                _ = &mut sleeper => break,
            }
        }
    }
}

async fn execute_and_record(
    spec: &MonitorSpec,
    runtime: &Arc<SharedRuntime>,
    machine: &mut MonitorStateMachine,
) -> Result<ProbeResult> {
    let result = if let MonitorTarget::Push { grace_secs, .. } = &spec.target {
        if machine.is_incident_open()
            && runtime.writer.active_incident(&spec.id).await?.is_none()
        {
            *machine = MonitorStateMachine::with_thresholds(
                spec.confirm_failures,
                spec.confirm_recoveries,
            );
        }

        let max_age = ChronoDuration::seconds(
            i64::try_from(spec.interval_secs.saturating_add(*grace_secs)).unwrap_or(i64::MAX),
        );
        let overdue = match runtime.writer.last_push_ping(&spec.id).await? {
            Some(last_ping) => Utc::now() - last_ping > max_age,
            None => false,
        };

        if !overdue {
            return Ok(ProbeResult {
                monitor_id: spec.id.clone(),
                region: "push".to_owned(),
                status: ProbeStatus::Up,
                latency_ms: 0,
                http_status: None,
                error_class: None,
                error: None,
                response_headers: None,
                response_body_snippet: None,
                tls_expires_in_days: None,
                checked_at: Utc::now(),
            });
        }

        ProbeResult {
            monitor_id: spec.id.clone(),
            region: "push".to_owned(),
            status: ProbeStatus::Down,
            latency_ms: 0,
            http_status: None,
            error_class: Some(ErrorClass::Timeout),
            error: Some("push heartbeat overdue".to_owned()),
            response_headers: None,
            response_body_snippet: None,
            tls_expires_in_days: None,
            checked_at: Utc::now(),
        }
    } else {
        let permit = runtime
            .semaphore
            .acquire()
            .await
            .map_err(|_| UpbeatError::ChannelClosed)?;

        let probed = runtime
            .prober
            .check_with_region(
                &spec.id,
                &runtime.region,
                &spec.target,
                Duration::from_millis(spec.timeout_ms),
                spec.degraded_latency_ms,
            )
            .await;
        drop(permit);
        probed
    };

    let silenced = match runtime.writer.silenced_until(&spec.id).await? {
        Some(until) => Utc::now() < until,
        None => false,
    };

    if silenced {
        let _ = runtime
            .writer
            .record_check(result.clone(), Transition::None, spec.target.tls_warn_days())
            .await?;
        return Ok(result);
    }

    let would_open = result.status == ProbeStatus::Down
        && !machine.is_incident_open()
        && machine.consecutive_failures().saturating_add(1) >= machine.confirm_failures();

    if would_open && !runtime.connectivity_targets.is_empty() {
        let (is_online, baseline_errors) = check_self_connectivity(runtime).await;
        if !is_online {
            let _ = runtime
                .writer
                .record_check(result.clone(), Transition::None, spec.target.tls_warn_days())
                .await?;
            let _ = runtime
                .writer
                .record_connectivity_guard(&spec.id, baseline_errors)
                .await?;
            return Ok(result);
        }
    }

    let transition = machine.observe(&result);
    let _ = runtime
        .writer
        .record_check(result.clone(), transition, spec.target.tls_warn_days())
        .await?;

    Ok(result)
}

async fn check_self_connectivity(runtime: &Arc<SharedRuntime>) -> (bool, Vec<String>) {
    {
        let guard = runtime.connectivity_cache.lock().await;
        if let Some(cached) = guard.as_ref()
            && cached.checked_at.elapsed() < CONNECTIVITY_CACHE_TTL
        {
            return (cached.is_online, cached.errors.clone());
        }
    }

    let mut handles = Vec::with_capacity(runtime.connectivity_targets.len());
    for (idx, target) in runtime.connectivity_targets.iter().enumerate() {
        let prober = runtime.prober.clone();
        let target = target.clone();
        let id = format!("_connectivity_{idx}");
        handles.push(tokio::spawn(async move {
            prober
                .check(&id, &target, CONNECTIVITY_PROBE_TIMEOUT)
                .await
        }));
    }

    let mut any_up = false;
    let mut errors = Vec::new();
    for handle in handles {
        if let Ok(res) = handle.await {
            if matches!(res.status, ProbeStatus::Up | ProbeStatus::Degraded) {
                any_up = true;
            } else if let Some(err) = res.error {
                errors.push(err);
            }
        }
    }

    let mut guard = runtime.connectivity_cache.lock().await;
    *guard = Some(ConnectivityCache {
        checked_at: Instant::now(),
        is_online: any_up,
        errors: errors.clone(),
    });
    (any_up, errors)
}

fn deterministic_jitter(monitor_id: &str, interval_secs: u64) -> Duration {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    monitor_id.hash(&mut hasher);
    let offset = hasher.finish() % interval_secs;
    Duration::from_secs(offset)
}
