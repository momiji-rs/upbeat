# upbeat

Agent-native, high-performance uptime monitor and incident engine built with Rust and SQLite.

`upbeat` combines low-overhead async HTTP(S)/TCP probing, a dynamic multi-monitor scheduler, an anti-flapping incident state machine with diagnostics, WAL-mode single-writer batched SQLite persistence, and a cursor-addressable append-only event log designed for both humans and AI agents.

## Features (v0.2.0)

- **Multi-website declarative config (`upbeat.toml`)**: Monitor dozens or hundreds of HTTP(S) and TCP endpoints concurrently with groups, tags, and per-monitor thresholds.
- **Rich HTTP(S) & TLS probing**: Supports custom HTTP methods, headers, request bodies, status ranges (`200..=299`), `follow_redirects`, `body_contains` / `body_not_contains` assertions, latency `DEGRADED` thresholds, and X.509 TLS certificate expiry warnings (`tls_warn_days` -> `cert_expiring` events).
- **Stable dynamic scheduler**: Deterministic startup jitter, global concurrency `Semaphore`, fast-retry confirmation (`retry_interval_secs`), recovery anti-flapping (`confirm_recoveries`), maintenance silencing, and outbound self-connectivity protection.
- **Single-writer SQLite batcher**: Decouples probes from SQLite via an async batcher + dedicated writer thread (`WAL` + `synchronous = NORMAL`), eliminating `SQLITE_BUSY` under concurrent checks.
- **Agent-native CLI & incident diagnostics**: Captures structured failure classes (`timeout`, `dns`, `connect`, `tls`, `http_status`, `body_assertion`), truncated headers/body snippets, timeline notes, global `--json` / NDJSON streaming, and cursor replay via `upbeat events --since <seq_id>`.

## Installation

```bash
cargo install upbeat
```

Or build from source:

```bash
cargo build --release
```

## Multi-Website Daemon (`upbeat.toml`)

See [upbeat.example.toml](upbeat.example.toml) for a full configuration template.

```bash
# Validate configuration
upbeat config-check --config upbeat.example.toml --json

# Run the multi-monitor daemon (NDJSON live event stream)
upbeat daemon --config upbeat.example.toml --json
```

## CLI Usage

### One-shot probe

```bash
upbeat check https://example.com --body-contains "Example Domain" --degraded-ms 800
upbeat check tcp://127.0.0.1:5432 --timeout-ms 2000 --json
```

Exit codes: `0` = UP, `1` = DOWN, `2` = DEGRADED.

### Single-target watch

```bash
upbeat watch https://example.com \
  --id prod-web \
  --interval 30 \
  --confirm-failures 2 \
  --db upbeat.db \
  --json
```

### Incident management, maintenance silence & agent event cursor

```bash
# List configured monitors
upbeat monitors --db upbeat.db --json

# Silence a monitor during maintenance (e.g. 10 minutes)
upbeat silence prod-web --for 600 --db upbeat.db --json

# List active incidents (with diagnostics & error classification)
upbeat incidents --db upbeat.db --json

# Acknowledge an open incident
upbeat ack 1 --db upbeat.db --json

# Append a timeline note (e.g. from an AI responder)
upbeat note 1 "restarted ingress pod, verifying recovery" --author agent --db upbeat.db --json

# Replay append-only events strictly after sequence cursor 0
upbeat events --db upbeat.db --since 0 --limit 100 --json
```

## Library Usage

```rust
use std::time::Duration;
use upbeat::{MonitorStateMachine, MonitorTarget, Prober, Storage};

#[tokio::main]
async fn main() -> upbeat::Result<()> {
    let prober = Prober::new()?;
    let target = MonitorTarget::parse("https://example.com", 200)?;
    let result = prober.check("example", &target, Duration::from_secs(5)).await;

    let mut machine = MonitorStateMachine::new(2);
    let transition = machine.observe(&result);

    let mut store = Storage::open_in_memory()?;
    let events = store.record_check(&result, &transition)?;
    println!("emitted {} event(s)", events.len());
    Ok(())
}
```

## Roadmap

- `axum` REST API v1 (IaC-ready CRUD), SSE event stream (`Last-Event-ID`), Prometheus `/metrics`, and Outbox notifications
- Built-in MCP (`stdio` + Streamable HTTP) server for AI agent incident response
- Official Terraform / OpenTofu provider (`momiji-rs/terraform-provider-upbeat`)
- Cloudflare Workers edge watchdog (`upbeat-edge`) and optional Parquet cold archiving

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
