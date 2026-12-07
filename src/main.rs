use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::time::MissedTickBehavior;
use upbeat::{
    MonitorSpec, MonitorStateMachine, MonitorTarget, ProbeStatus, Prober, Result, Storage,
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
        /// Expected HTTP status code for HTTP(S) targets.
        #[arg(long, default_value_t = 200)]
        expected_status: u16,
        /// Probe timeout in milliseconds.
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
    },
    /// Continuously monitor a target and persist checks, incidents, and events to SQLite.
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
    /// Read append-only events strictly after a sequence cursor.
    Events {
        /// Path to the SQLite database file.
        #[arg(long, default_value = "upbeat.db")]
        db: PathBuf,
        /// Return events with seq_id > since.
        #[arg(long, default_value_t = 0)]
        since: i64,
        /// Maximum number of events to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,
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
            expected_status,
            timeout_ms,
        } => {
            let parsed = MonitorTarget::parse(&target, expected_status)?;
            let prober = Prober::new()?;
            let result = prober
                .check("adhoc", &parsed, Duration::from_millis(timeout_ms))
                .await;

            if json {
                println!("{}", serde_json::to_string(&result)?);
            } else {
                let status_label = match result.status {
                    ProbeStatus::Up => "UP",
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
                target: parsed,
                interval_secs: interval.max(1),
                timeout_ms: timeout_ms.max(1),
                confirm_failures: confirm_failures.max(1),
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
                            if json {
                                println!("{}", serde_json::to_string(&event)?);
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
                        }
                    }
                }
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
                        "#{} [{}] monitor={} failures={} opened_at={} resolved_at={} error={}",
                        inc.id,
                        inc.state,
                        inc.monitor_id,
                        inc.failure_count,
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

        Command::Events { db, since, limit } => {
            let store = Storage::open(&db)?;
            let events = store.list_events_since(since, limit)?;
            if json {
                for event in events {
                    println!("{}", serde_json::to_string(&event)?);
                }
            } else if events.is_empty() {
                println!("no events after seq_id {since}");
            } else {
                for event in events {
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
            }
            Ok(ExitCode::SUCCESS)
        }
    }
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
