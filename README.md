# upbeat

Agent-native, high-performance uptime monitor and incident engine built with Rust and SQLite.

`upbeat` combines low-overhead async HTTP(S)/TCP probing, a dynamic multi-monitor scheduler, an anti-flapping incident state machine with diagnostics, WAL-mode single-writer batched SQLite persistence, reliable outbox notifications, an IaC-ready REST API + SSE event stream, and a built-in MCP server for AI agents.

## Features (v0.3.0)

- **Multi-website declarative config (`upbeat.toml`)**: Monitor dozens or hundreds of HTTP(S) and TCP endpoints concurrently with groups, tags, and per-monitor thresholds.
- **Rich HTTP(S) & TLS probing**: Supports custom HTTP methods, headers, request bodies, status ranges (`200..=299`), `follow_redirects`, `body_contains` / `body_not_contains` assertions, latency `DEGRADED` thresholds, and X.509 TLS certificate expiry warnings (`tls_warn_days` -> `cert_expiring` events).
- **Stable dynamic scheduler**: Deterministic startup jitter, global concurrency `Semaphore`, fast-retry confirmation (`retry_interval_secs`), recovery anti-flapping (`confirm_recoveries`), maintenance silencing, and outbound self-connectivity protection.
- **Single-writer SQLite batcher**: Decouples probes from SQLite via an async batcher + dedicated writer thread (`WAL` + `synchronous = NORMAL`), eliminating `SQLITE_BUSY` under concurrent checks.
- **Reliable outbox notifications**: Atomically enqueues alert events into SQLite (`notification_outbox`) and delivers with exponential backoff retries to **Webhook (HMAC-SHA256 `X-Upbeat-Signature-256`)**, **Telegram**, **Discord**, and **Slack**.
- **IaC-ready `axum` REST API v1, SSE & Prometheus**: Full CRUD for monitors & notification channels with scoped bearer tokens (`read_only`, `responder`, `admin`), `/healthz`, `/metrics`, and `GET /api/v1/events/stream` SSE with `Last-Event-ID` cursor replay.
- **Built-in MCP server (`stdio` & Streamable HTTP `/mcp`)**: Exposes 8 tools (`get_overview`, `list_monitors`, `list_incidents`, `inspect_incident`, `ack_incident`, `add_incident_note`, `trigger_check`, `silence_monitor`) and 3 JSON resources (`upbeat://overview`, `upbeat://incidents/active`, `upbeat://monitors`).

## Installation

```bash
cargo install upbeat
```

Or build from source:

```bash
cargo build --release
```

## Multi-Website Daemon + API / MCP (`upbeat.toml`)

See [upbeat.example.toml](upbeat.example.toml) for a full configuration template (including `listen`, `api_tokens`, and `[[notification_channels]]`).

```bash
# Validate configuration
upbeat config-check --config upbeat.example.toml --json

# Run daemon with HTTP/SSE/MCP server enabled
upbeat daemon --config upbeat.example.toml --listen 127.0.0.1:8080 --json
```

## Agent & MCP Integration

### Stdio MCP (Claude Desktop / Claude Code / Codex / OpenClaw)

```bash
# Direct local SQLite mode
upbeat mcp --db upbeat.db

# Or bridge stdio to a remote upbeat daemon over Streamable HTTP
upbeat mcp --endpoint http://127.0.0.1:8080 --token <RESPONDER_OR_READ_TOKEN>
```

### Live Event Streaming (CLI & SSE)

```bash
# Replay & follow events from a remote daemon via SSE
upbeat events --endpoint http://127.0.0.1:8080 --token <TOKEN> --since 0 --follow --json
```

## REST API v1 Endpoints

- `GET /healthz` & `GET /metrics` (Prometheus text format)
- `GET /api/v1/overview?window_hours=24`
- `GET|POST /api/v1/monitors`, `GET|PUT|DELETE /api/v1/monitors/{id}`
- `POST /api/v1/monitors/{id}/check`, `POST /api/v1/monitors/{id}/silence`
- `GET|POST /api/v1/notification-channels`, `GET|PUT|DELETE /api/v1/notification-channels/{id}`
- `GET /api/v1/incidents`, `GET /api/v1/incidents/{id}`, `POST /api/v1/incidents/{id}/ack`, `POST /api/v1/incidents/{id}/notes`
- `GET /api/v1/events?since=0&limit=50`, `GET /api/v1/events/stream` (SSE with `Last-Event-ID`)
- `POST /mcp` (Streamable HTTP JSON-RPC 2.0)

## CLI Usage

```bash
# One-shot probe (exit codes: 0 = UP, 1 = DOWN, 2 = DEGRADED)
upbeat check https://example.com --body-contains "Example Domain" --degraded-ms 800
upbeat check tcp://127.0.0.1:5432 --timeout-ms 2000 --json

# Single-target watch
upbeat watch https://example.com --id prod-web --interval 30 --db upbeat.db --json

# Maintenance silence, incident inspection, ack & notes
upbeat monitors --db upbeat.db --json
upbeat silence prod-web --for 600 --db upbeat.db --json
upbeat incidents --db upbeat.db --json
upbeat ack 1 --db upbeat.db --json
upbeat note 1 "restarted ingress pod" --author agent --db upbeat.db --json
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

- Official Terraform / OpenTofu provider (`momiji-rs/terraform-provider-upbeat`)
- Hourly/Daily Rollup retention, Push/Heartbeat endpoints, and embedded Web UI / Status Page
- Cloudflare Workers edge watchdog (`upbeat-edge`) + optional Parquet cold archiving

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
