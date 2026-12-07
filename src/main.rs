use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use clap::{Parser, Subcommand};
use tokio::io::BufReader;
use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use upbeat::{
    ApiState, Event, HttpMethod, McpBackend, MonitorSpec, MonitorStateMachine, MonitorTarget,
    Notifier, NotifierWorker, ProbeStatus, Prober, Result, RetentionWorker, Scheduler,
    SchedulerConfig, Storage, StorageWriter, UpbeatConfig, UpbeatError, WatchdogSender,
    build_router, run_stdio,
};

#[derive(Debug, Parser)]
#[command(
    name = "upbeat",
    version,
    about = "Agent-native, high-performance uptime monitor and incident engine"
)]
struct Cli {
    /// Emit machine-readable JSON (or NDJSON for streaming commands).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a one-shot probe against an HTTP(S) URL or tcp://host:port target.
    Check {
        /// Target endpoint (e.g. https://example.com or tcp://127.0.0.1:5432).
        target: String,
        /// HTTP method for HTTP(S) targets (GET, HEAD, POST, PUT, DELETE, PATCH).
        #[arg(long, default_value = "GET")]
        method: String,
        /// Expected HTTP status code for HTTP(S) targets.
        #[arg(long, default_value_t = 200)]
        expected_status: u16,
        /// Optional substring that must appear in HTTP response body.
        #[arg(long)]
        body_contains: Option<String>,
        /// Optional latency threshold in ms above which a passing probe is marked degraded.
        #[arg(long)]
        degraded_ms: Option<u64>,
        /// Probe timeout in milliseconds.
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
    },
    /// Continuously monitor a single target and persist checks, incidents, and events to SQLite.
    Watch {
        /// Target endpoint (e.g. https://example.com or tcp://127.0.0.1:5432).
        target: String,
        /// Stable monitor ID (defaults to a sanitized form of target).
        #[arg(long)]
        id: Option<String>,
        /// Human-readable monitor name (defaults to id).
        #[arg(long)]
        name: Option<String>,
        /// Probe interval in seconds.
        #[arg(long, default_value_t = 30)]
        interval: u64,
        /// Consecutive failures required before opening an incident.
        #[arg(long, default_value_t = 2)]
        confirm_failures: u32,
        /// Probe timeout in milliseconds.
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        /// Expected HTTP status code for HTTP(S) targets.
        #[arg(long, default_value_t = 200)]
        expected_status: u16,
        /// Path to the SQLite database file.
        #[arg(long, default_value = "upbeat.db")]
        db: PathBuf,
    },
    /// Run the multi-website scheduler daemon (and optional HTTP/SSE/MCP server) from TOML config.
    Daemon {
        /// Path to the TOML configuration file.
        #[arg(long, default_value = "upbeat.toml")]
        config: PathBuf,
        /// Optional HTTP/SSE/MCP listen address overriding `daemon.listen` (e.g. 127.0.0.1:8080).
        #[arg(long)]
        listen: Option<String>,
    },
    /// Run a JSON-RPC 2.0 MCP server over stdio (backed by local SQLite or a remote daemon).
    Mcp {
        /// Path to the local SQLite database file (when `--endpoint` is not set).
        #[arg(long, default_value = "upbeat.db")]
        db: PathBuf,
        /// Optional remote `upbeat daemon` base URL (e.g. http://127.0.0.1:8080).
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional bearer API token for `--endpoint`.
        #[arg(long)]
        token: Option<String>,
    },
    /// Validate a TOML configuration file and print parsed monitors.
    ConfigCheck {
        /// Path to the TOML configuration file.
        #[arg(long, default_value = "upbeat.toml")]
        config: PathBuf,
    },
    /// List monitors stored in the SQLite database.
    Monitors {
        /// Path to the SQLite database file.
        #[arg(long, default_value = "upbeat.db")]
        db: PathBuf,
    },
    /// Place a monitor into maintenance silence for a duration in seconds.
    Silence {
        /// Monitor identifier to silence.
        monitor_id: String,
        /// Duration of maintenance silence in seconds.
        #[arg(long = "for")]
        duration_secs: i64,
        /// Path to the SQLite database file.
        #[arg(long, default_value = "upbeat.db")]
        db: PathBuf,
    },
    /// List incidents recorded in the SQLite store.
    Incidents {
        /// Path to the SQLite database file.
        #[arg(long, default_value = "upbeat.db")]
        db: PathBuf,
        /// Include resolved incidents in addition to open/acknowledged ones.
        #[arg(long)]
        all: bool,
    },
    /// Acknowledge an open incident.
    Ack {
        /// Incident ID to acknowledge.
        incident_id: i64,
        /// Path to the SQLite database file.
        #[arg(long, default_value = "upbeat.db")]
        db: PathBuf,
    },
    /// Append a timeline note to an incident.
    Note {
        /// Incident ID to annotate.
        incident_id: i64,
        /// Timeline message body.
        message: String,
        /// Author identifier (e.g. "cli" or agent name).
        #[arg(long, default_value = "cli")]
        author: String,
        /// Path to the SQLite database file.
        #[arg(long, default_value = "upbeat.db")]
        db: PathBuf,
    },
    /// Read (or follow) append-only events strictly after a sequence cursor.
    Events {
        /// Path to the SQLite database file (when `--endpoint` is not set).
        #[arg(long, default_value = "upbeat.db")]
        db: PathBuf,
        /// Return events with seq_id > since.
        #[arg(long, default_value_t = 0)]
        since: i64,
        /// Maximum number of events to return for non-streaming reads.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Optional remote `upbeat daemon` base URL (e.g. http://127.0.0.1:8080).
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional bearer API token for `--endpoint`.
        #[arg(long)]
        token: Option<String>,
        /// Keep streaming new events until interrupted.
        #[arg(long)]
        follow: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;

    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            if json {
                let err_json = serde_json::json!({ "error": err.to_string() });
                eprintln!("{err_json}");
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let json = cli.json;
    match cli.command {
        Command::Check {
            target,
            method,
            expected_status,
            body_contains,
            degraded_ms,
            timeout_ms,
        } => {
            let mut parsed = MonitorTarget::parse(&target, expected_status)?;
            let parsed_method = HttpMethod::from_str(&method)?;
            if let MonitorTarget::Http {
                method: target_method,
                body_contains: target_body_contains,
                ..
            } = &mut parsed
            {
                *target_method = parsed_method;
                *target_body_contains = body_contains;
            }

            let prober = Prober::new()?;
            let result = prober
                .check_with_region(
                    "adhoc",
                    "local",
                    &parsed,
                    Duration::from_millis(timeout_ms),
                    degraded_ms,
                )
                .await;

            if json {
                println!("{}", serde_json::to_string(&result)?);
            } else {
                let status_label = match result.status {
                    ProbeStatus::Up => "UP",
                    ProbeStatus::Degraded => "DEGRADED",
                    ProbeStatus::Down => "DOWN",
                };
                match &result.error {
                    Some(err) => println!(
                        "[{status_label}] {parsed} ({}ms) - {err}",
                        result.latency_ms
                    ),
                    None => println!("[{status_label}] {parsed} ({}ms)", result.latency_ms),
                }
            }

            Ok(match result.status {
                ProbeStatus::Up => ExitCode::SUCCESS,
                ProbeStatus::Down => ExitCode::FAILURE,
                ProbeStatus::Degraded => ExitCode::from(2),
            })
        }

        Command::Watch {
            target,
            id,
            name,
            interval,
            confirm_failures,
            timeout_ms,
            expected_status,
            db,
        } => {
            let parsed = MonitorTarget::parse(&target, expected_status)?;
            let monitor_id = id.unwrap_or_else(|| sanitize_id(&target));
            let monitor_name = name.unwrap_or_else(|| monitor_id.clone());

            let spec = MonitorSpec {
                id: monitor_id.clone(),
                name: monitor_name,
                group: None,
                tags: BTreeSet::new(),
                target: parsed,
                interval_secs: interval.max(1),
                retry_interval_secs: None,
                timeout_ms: timeout_ms.max(1),
                degraded_latency_ms: None,
                confirm_failures: confirm_failures.max(1),
                confirm_recoveries: 1,
                paused: false,
            };

            let mut store = Storage::open(&db)?;
            store.upsert_monitor(&spec)?;

            let mut machine = match store.active_incident(&monitor_id)? {
                Some(inc) => {
                    MonitorStateMachine::from_state(spec.confirm_failures, inc.failure_count, true)
                }
                None => MonitorStateMachine::new(spec.confirm_failures),
            };

            let prober = Prober::new()?;
            let mut ticker = tokio::time::interval(Duration::from_secs(spec.interval_secs));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

            if !json {
                eprintln!(
                    "watching {} (id={}, interval={}s, confirm_failures={}, db={})",
                    spec.target,
                    spec.id,
                    spec.interval_secs,
                    spec.confirm_failures,
                    db.display()
                );
            }

            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        if !json {
                            eprintln!("shutting down");
                        }
                        break;
                    }
                    _ = ticker.tick() => {
                        let result = prober
                            .check(&spec.id, &spec.target, Duration::from_millis(spec.timeout_ms))
                            .await;
                        let transition = machine.observe(&result);
                        let events = store.record_check(&result, &transition)?;
                        for event in events {
                            print_event(&event, json)?;
                        }
                    }
                }
            }

            Ok(ExitCode::SUCCESS)
        }

        Command::Daemon { config, listen } => {
            let cfg = UpbeatConfig::from_file(&config)?;
            let connectivity_targets = cfg.daemon.parsed_connectivity_targets()?;

            let store = Storage::open(&cfg.daemon.db)?;
            let writer = StorageWriter::spawn(
                store,
                cfg.daemon.write_batch_size,
                cfg.daemon.write_flush_ms,
            );
            for ch in cfg.notification_channels {
                writer.upsert_notification_channel(ch).await?;
            }

            let prober = Prober::new()?;
            let handle = Scheduler::spawn(
                prober,
                writer.clone(),
                SchedulerConfig {
                    region: cfg.daemon.region.clone(),
                    max_concurrency: cfg.daemon.max_concurrency,
                    enable_jitter: true,
                    connectivity_check_targets: connectivity_targets,
                },
            );

            let shutdown_token = CancellationToken::new();
            let notifier = Notifier::new()?;
            let notify_worker = NotifierWorker::spawn_with_email(
                notifier,
                writer.clone(),
                cfg.status_page.email.clone(),
                Duration::from_secs(1),
                5,
                shutdown_token.clone(),
            );
            let retention_worker = RetentionWorker::spawn(
                writer.clone(),
                cfg.daemon.retention.clone(),
                shutdown_token.clone(),
            );
            let watchdog_worker = if let Some(wd_cfg) = cfg.daemon.watchdog.clone() {
                Some(WatchdogSender::spawn_with_status_page(
                    cfg.daemon.db.clone(),
                    cfg.daemon.region.clone(),
                    wd_cfg,
                    cfg.status_page.clone(),
                    shutdown_token.clone(),
                )?)
            } else {
                None
            };

            let listen_addr = listen.or(cfg.daemon.listen);
            let http_server = if let Some(ref addr) = listen_addr {
                let tokens: HashMap<String, upbeat::ApiScope> = cfg
                    .daemon
                    .api_tokens
                    .into_iter()
                    .map(|t| (t.token, t.scope))
                    .collect();
                let state = ApiState::new(cfg.daemon.db.clone(), writer, handle.clone(), tokens)
                    .with_status_page(cfg.status_page)
                    .with_region(cfg.daemon.region.clone());
                let router = build_router(state);
                let listener = TcpListener::bind(addr).await?;
                let http_token = shutdown_token.clone();
                Some(tokio::spawn(async move {
                    let _ = axum::serve(listener, router)
                        .with_graceful_shutdown(async move {
                            http_token.cancelled().await;
                        })
                        .await;
                }))
            } else {
                None
            };

            let mut rx = handle.subscribe_events();
            let total = cfg.monitors.len();
            for spec in cfg.monitors {
                handle.upsert_monitor(spec).await?;
            }

            if !json {
                eprintln!(
                    "upbeat daemon running ({total} monitor(s), region={}, max_concurrency={}, db={}, listen={})",
                    cfg.daemon.region,
                    cfg.daemon.max_concurrency,
                    cfg.daemon.db.display(),
                    listen_addr.as_deref().unwrap_or("disabled")
                );
            }

            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        if !json {
                            eprintln!("shutting down daemon");
                        }
                        break;
                    }
                    recv = rx.recv() => match recv {
                        Ok(event) => print_event(&event, json)?,
                        Err(RecvError::Lagged(skipped)) => {
                            eprintln!("warning: event stream lagged, skipped {skipped} event(s)");
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }

            shutdown_token.cancel();
            let _ = notify_worker.await;
            let _ = retention_worker.await;
            if let Some(wd) = watchdog_worker {
                let _ = wd.await;
            }
            if let Some(srv) = http_server {
                let _ = srv.await;
            }
            handle.shutdown().await?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Mcp {
            db,
            endpoint,
            token,
        } => {
            let backend = match endpoint {
                Some(url) => McpBackend::remote(url, token)?,
                None => McpBackend::Local {
                    db_path: db,
                    writer: None,
                    scheduler: None,
                },
            };
            run_stdio(
                backend,
                BufReader::new(tokio::io::stdin()),
                tokio::io::stdout(),
            )
            .await?;
            Ok(ExitCode::SUCCESS)
        }

        Command::ConfigCheck { config } => {
            let cfg = UpbeatConfig::from_file(&config)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "valid": true,
                        "db": cfg.daemon.db,
                        "region": cfg.daemon.region,
                        "listen": cfg.daemon.listen,
                        "max_concurrency": cfg.daemon.max_concurrency,
                        "monitor_count": cfg.monitors.len(),
                        "notification_channel_count": cfg.notification_channels.len(),
                        "monitors": cfg.monitors,
                    }))?
                );
            } else {
                println!(
                    "config OK: {} monitor(s), {} notification channel(s), region={}, db={}",
                    cfg.monitors.len(),
                    cfg.notification_channels.len(),
                    cfg.daemon.region,
                    cfg.daemon.db.display()
                );
                for m in &cfg.monitors {
                    println!(
                        "  - {} ({}) interval={}s paused={}",
                        m.id, m.target, m.interval_secs, m.paused
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Monitors { db } => {
            let store = Storage::open(&db)?;
            let monitors = store.list_monitors()?;
            if json {
                println!("{}", serde_json::to_string(&monitors)?);
            } else if monitors.is_empty() {
                println!("no monitors found");
            } else {
                for m in monitors {
                    println!(
                        "{} [{}] group={} interval={}s paused={} target={}",
                        m.id,
                        m.name,
                        m.group.as_deref().unwrap_or("-"),
                        m.interval_secs,
                        m.paused,
                        m.target
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Silence {
            monitor_id,
            duration_secs,
            db,
        } => {
            let mut store = Storage::open(&db)?;
            let until = Utc::now() + ChronoDuration::seconds(duration_secs.max(1));
            let event = store.silence_monitor(&monitor_id, until)?;
            if json {
                println!("{}", serde_json::to_string(&event)?);
            } else {
                println!(
                    "silenced monitor `{monitor_id}` until {} (event_seq={})",
                    until.to_rfc3339(),
                    event.seq_id
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Incidents { db, all } => {
            let store = Storage::open(&db)?;
            let incidents = store.list_incidents(all)?;
            if json {
                println!("{}", serde_json::to_string(&incidents)?);
            } else if incidents.is_empty() {
                println!("no incidents found");
            } else {
                for inc in incidents {
                    println!(
                        "#{} [{}] monitor={} failures={} class={} opened_at={} resolved_at={} error={}",
                        inc.id,
                        inc.state,
                        inc.monitor_id,
                        inc.failure_count,
                        inc.error_class
                            .map(|c| c.as_str().to_owned())
                            .unwrap_or_else(|| "-".to_owned()),
                        inc.opened_at.to_rfc3339(),
                        inc.resolved_at
                            .map(|t| t.to_rfc3339())
                            .unwrap_or_else(|| "-".to_owned()),
                        inc.last_error.as_deref().unwrap_or("-")
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Ack { incident_id, db } => {
            let mut store = Storage::open(&db)?;
            let (incident, event) = store.ack_incident(incident_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "incident": incident,
                        "event": event,
                    }))?
                );
            } else {
                println!(
                    "acknowledged incident #{} (monitor={}, event_seq={})",
                    incident.id, incident.monitor_id, event.seq_id
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Note {
            incident_id,
            message,
            author,
            db,
        } => {
            let mut store = Storage::open(&db)?;
            let (note, event) = store.add_incident_note(incident_id, &author, &message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "note": note,
                        "event": event,
                    }))?
                );
            } else {
                println!(
                    "added note #{} to incident #{} by {} (event_seq={})",
                    note.id, note.incident_id, note.author, event.seq_id
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Events {
            db,
            since,
            limit,
            endpoint,
            token,
            follow,
        } => {
            if let Some(base) = endpoint {
                run_remote_events(&base, token.as_deref(), since, limit, follow, json).await?;
            } else {
                let mut cursor = since;
                let store = Storage::open(&db)?;
                let events = store.list_events_since(cursor, limit)?;
                if events.is_empty() && !json && !follow {
                    println!("no events after seq_id {cursor}");
                } else {
                    for event in events {
                        cursor = event.seq_id;
                        print_event(&event, json)?;
                    }
                }
                if follow {
                    loop {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => break,
                            _ = tokio::time::sleep(Duration::from_millis(500)) => {
                                let batch = store.list_events_since(cursor, limit)?;
                                for event in batch {
                                    cursor = event.seq_id;
                                    print_event(&event, json)?;
                                }
                            }
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_remote_events(
    base: &str,
    token: Option<&str>,
    since: i64,
    limit: usize,
    follow: bool,
    json: bool,
) -> Result<()> {
    let base = base.trim_end_matches('/');
    let client = reqwest::Client::new();

    if !follow {
        let mut req = client.get(format!("{base}/api/v1/events?since={since}&limit={limit}"));
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(UpbeatError::Io(std::io::Error::other(format!(
                "remote events API returned HTTP {}",
                resp.status().as_u16()
            ))));
        }
        let bytes = resp.bytes().await?;
        let events: Vec<Event> = serde_json::from_slice(&bytes)?;
        if events.is_empty() && !json {
            println!("no events after seq_id {since}");
        } else {
            for ev in events {
                print_event(&ev, json)?;
            }
        }
        return Ok(());
    }

    let mut req = client
        .get(format!("{base}/api/v1/events/stream?since={since}"))
        .header("Accept", "text/event-stream");
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    let mut resp = req.send().await?;
    if !resp.status().is_success() {
        return Err(UpbeatError::Io(std::io::Error::other(format!(
            "remote SSE stream returned HTTP {}",
            resp.status().as_u16()
        ))));
    }

    let mut buffer = String::new();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            chunk = resp.chunk() => match chunk? {
                Some(bytes) => {
                    buffer.push_str(&String::from_utf8_lossy(&bytes));
                    while let Some(pos) = buffer.find('\n') {
                        let line = buffer[..pos].trim_end_matches('\r').to_owned();
                        buffer.drain(..=pos);
                        if let Some(data) = line.strip_prefix("data:") {
                            let payload = data.trim();
                            if !payload.is_empty()
                                && let Ok(ev) = serde_json::from_str::<Event>(payload)
                            {
                                print_event(&ev, json)?;
                            }
                        }
                    }
                }
                None => break,
            }
        }
    }
    Ok(())
}

fn print_event(event: &Event, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string(event)?);
    } else {
        println!(
            "#{} [{}] {} monitor={} incident={:?} payload={}",
            event.seq_id,
            event.created_at.to_rfc3339(),
            event.kind,
            event.monitor_id,
            event.incident_id,
            event.payload
        );
    }
    Ok(())
}

fn sanitize_id(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_start_matches("tcp://");
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let clean = out.trim_matches('-').to_owned();
    if clean.is_empty() {
        "default".to_owned()
    } else {
        clean
    }
}
