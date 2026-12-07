# upbeat

Agent-native, high-performance uptime monitor and incident engine built with Rust and SQLite.

`upbeat` combines low-overhead async HTTP(S)/TCP probing, an anti-flapping incident state machine, WAL-mode SQLite persistence, and a cursor-addressable append-only event log designed for both humans and AI agents.

## Features (v0.1.0)

- **Fast, zero-dependency probing**: Async HTTP(S) and TCP probes via `tokio` + `reqwest` (`rustls`), with idle connection pooling disabled so every check verifies live reachability.
- **Anti-flapping incident engine**: Configurable consecutive failure threshold (`confirm_failures`) before opening an incident, with `open` -> `acknowledged` -> `resolved` lifecycle transitions.
- **SQLite WAL persistence**: Single-file embedded database with `WAL` mode, `synchronous = NORMAL`, and transactional check + incident + event writes.
- **Agent-native CLI & event stream**: Global `--json` output (and NDJSON streaming), predictable exit codes (`0` = UP, `1` = DOWN), and cursor replay via `upbeat events --since <seq_id>`.

## Installation

```bash
cargo install upbeat
```

Or build from source:

```bash
cargo build --release
```

## CLI Usage

### One-shot probe

```bash
upbeat check https://example.com
upbeat check tcp://127.0.0.1:5432 --timeout-ms 2000 --json
```

Returns exit code `0` when the target is UP and `1` when DOWN.

### Continuous watch (SQLite + event log)

```bash
upbeat watch https://example.com \
  --id prod-web \
  --interval 30 \
  --confirm-failures 2 \
  --db upbeat.db \
  --json
```

### Incident management & agent event cursor

```bash
# List active incidents
upbeat incidents --db upbeat.db --json

# Acknowledge an open incident
upbeat ack 1 --db upbeat.db --json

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

- Multi-monitor daemon scheduler with `axum` HTTP/SSE API
- Built-in MCP (`stdio` + Streamable HTTP) server for AI agent incident response
- Cloudflare Workers edge watchdog (`Dead Man's Switch`) and multi-region probe consensus

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
