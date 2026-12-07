# upbeat

Agent-native, high-performance uptime monitor and incident engine built with Rust and SQLite.

`upbeat` combines low-overhead async HTTP(S)/TCP/Push probing, a dynamic multi-monitor scheduler, an anti-flapping incident state machine with diagnostics, WAL-mode single-writer batched SQLite persistence with hourly/daily rollups, reliable outbox notifications, an IaC-ready REST API + SSE event stream, an embedded Status Page + SVG badges, a built-in MCP server for AI agents, and a Cloudflare Workers cross-cloud watchdog (`upbeat-edge`).

## Features (v0.4.0)

- **Multi-website & Push/Heartbeat monitoring (`upbeat.toml`)**: Monitor HTTP(S), TCP, and passive cronjob heartbeats (`push_token` via `GET/POST /api/v1/push/{token}`) with groups, tags, and per-monitor thresholds.
- **Rich HTTP(S) & TLS probing**: Supports custom HTTP methods, headers, request bodies, status ranges (`200..=299`), `follow_redirects`, `body_contains` / `body_not_contains` assertions, latency `DEGRADED` thresholds, and X.509 TLS certificate expiry warnings (`tls_warn_days` -> `cert_expiring` events).
- **Stable dynamic scheduler**: Deterministic startup jitter, global concurrency `Semaphore`, fast-retry confirmation (`retry_interval_secs`), recovery anti-flapping (`confirm_recoveries`), maintenance silencing, and outbound self-connectivity protection.
- **Tiered SQLite storage & rollups**: Single-writer batched WAL persistence with `rollups_hourly` / `rollups_daily` (exact p50/p95/p99/max latency) and automated raw check pruning (`PRAGMA incremental_vacuum`).
- **Embedded Status Page & SVG badges**: Zero-CDN live status UI at `/` & `/status` (powered by SSE) and shields.io-style uptime badges at `/badge/{id}.svg`.
- **Cross-cloud Dead-Man's-Switch (`edge/upbeat-edge`)**: Optional Cloudflare Workers Durable Object watchdog + edge `/probe` + cached `/status` fallback when your core VPS/cluster goes offline.
- **Reliable outbox notifications**: Atomically enqueues alert events into SQLite (`notification_outbox`) and delivers with exponential backoff retries to **Webhook (HMAC-SHA256 `X-Upbeat-Signature-256`)**, **Telegram**, **Discord**, and **Slack**.
- **IaC-ready REST API v1, SSE & MCP**: Full CRUD for monitors & notification channels (backed by [`terraform-provider-upbeat`](https://github.com/momiji-rs/terraform-provider-upbeat)), scoped bearer tokens, Prometheus `/metrics`, SSE `/api/v1/events/stream` (`Last-Event-ID`), and MCP over `stdio` & Streamable HTTP `/mcp`.

## Installation

```bash
cargo install upbeat
```

Or build from source:

```bash
cargo build --release
```

## Deployment Options

- **Docker + Litestream (R2/S3 continuous WAL backup)**: See [Dockerfile](Dockerfile), [deploy/docker-compose.yml](deploy/docker-compose.yml), and [deploy/litestream.yml](deploy/litestream.yml).
- **Hetzner / Linux VPS**: See [deploy/hetzner/upbeat.service](deploy/hetzner/upbeat.service) and [deploy/hetzner/cloud-init.yaml](deploy/hetzner/cloud-init.yaml).
- **GKE / Kubernetes**: See the single-replica StatefulSet Helm chart in [deploy/helm/upbeat](deploy/helm/upbeat/Chart.yaml).
- **Cloudflare Workers Edge Watchdog & Failover Status Page**: See [edge/upbeat-edge](edge/upbeat-edge/scripts/build.ts) (`bun run build && cf deploy --prebuilt`).

## Public Status Page (`[status_page]`)

`upbeat` ships 4 built-in preset templates backed by pre-compiled, offline-ready Tailwind CSS (`assets/status-page/status.css`, zero external CDN requests):

- `editorial`: Minimal single-column layout with Light/Dark toggle & collapsible groups
- `telemetry`: Obsidian dark SRE console with 24h SVG latency sparklines & inline sidebar
- `bento`: Warm SaaS Bento layout with tabbed views & slide-over Incident Drawer
- `matrix`: High-contrast Swiss matrix table with live search & group filtering

### Recommended Hosting Modes

- **Mode A (Standalone / Intranet)**: `upbeat daemon` serves `/`, `/status.css`, `/incidents/{id}`, `/public/v1/status.json`, `/rss.xml`, and `/atom.xml` out of the box with zero external dependencies.
- **Mode B (Single Binary + Cloudflare Orange Cloud / Tunnel — Recommended for most teams)**: Put your custom domain (e.g. `status.loopwise.com`) behind Cloudflare Proxy (Orange Cloud) or Cloudflare Tunnel. `upbeat` emits CDN-friendly headers (`s-maxage=15, stale-while-revalidate=60, stale-if-error=86400` for JSON/feeds/badges, `immutable` for `/status.css`, and `no-store` for `/public/v1/subscribe`) backed by a 5s in-memory snapshot cache. Add a Cloudflare WAF rate-limiting rule (e.g. 5 req/min per IP) on `POST /public/v1/subscribe`.
- **Mode C (Decoupled Edge on Cloudflare Workers — Maximum Availability)**: Point `status.loopwise.com` directly to `edge/upbeat-edge` (configured with the same 4 shared templates and `TEMPLATE` binding). `WatchdogSender` pushes full sanitized `PublicStatusSnapshot` state on every heartbeat, so your status page remains live across 300+ POPs even during a full core origin outage, while `CORE_ORIGIN_URL` optionally proxies new subscriptions back to Core.

## Multi-Website Daemon + API / MCP (`upbeat.toml`)

See [upbeat.example.toml](upbeat.example.toml) for a full configuration template.

```bash
# Validate configuration
upbeat config-check --config upbeat.example.toml --json

# Run daemon with HTTP/SSE/MCP/Status Page enabled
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

### Live Event Streaming & Push Heartbeats

```bash
# Replay & follow events from a remote daemon via SSE
upbeat events --endpoint http://127.0.0.1:8080 --token <TOKEN> --since 0 --follow --json

# Trigger a passive cronjob heartbeat ping
curl -fsS -X POST http://127.0.0.1:8080/api/v1/push/replace-with-cron-secret
```

## REST API v1 & Status Endpoints

- `GET /`, `GET /status` (Embedded live Status Page) & `GET /badge/{id}.svg` (SVG uptime badge)
- `GET /healthz` & `GET /metrics` (Prometheus text format)
- `GET|POST /api/v1/push/{token}` (Passive cronjob heartbeat endpoint)
- `GET /api/v1/overview?window_hours=24`
- `GET|POST /api/v1/monitors`, `GET|PUT|DELETE /api/v1/monitors/{id}`
- `GET /api/v1/monitors/{id}/rollups?granularity=hourly|daily&limit=90`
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

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
