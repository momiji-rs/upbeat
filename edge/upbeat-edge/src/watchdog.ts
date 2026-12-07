export interface EdgeEnv {
  WATCHDOG: DurableObjectNamespaceLike;
  WATCHDOG_SECRET?: string;
  ALERT_WEBHOOK_URL?: string;
  GRACE_SECS?: string;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> };
}

export interface DurableObjectStorageLike {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put<T = unknown>(key: string, value: T): Promise<void>;
  setAlarm(scheduledTime: number): Promise<void>;
}

export interface DurableObjectStateLike {
  storage: DurableObjectStorageLike;
}

export interface WatchdogSnapshot {
  region?: string;
  version?: string;
  sent_at?: string;
  monitor_count?: number;
  open_incidents?: number;
  monitors?: Array<{
    monitor_id: string;
    name: string;
    latest_status?: string | null;
    uptime_pct?: number | null;
    latest_latency_ms?: number | null;
  }>;
}

export interface WatchdogRecord {
  snapshot: WatchdogSnapshot;
  last_heartbeat_at: string;
  core_down: boolean;
  core_down_since?: string;
}

export function isAuthorized(req: Request, secret?: string): boolean {
  if (!secret || secret.trim() === "") {
    return true;
  }
  const auth = req.headers.get("Authorization") ?? "";
  return auth === `Bearer ${secret}`;
}

export class WatchdogDO {
  private readonly state: DurableObjectStateLike;
  private readonly env: EdgeEnv;

  constructor(state: DurableObjectStateLike, env: EdgeEnv) {
    this.state = state;
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "POST" && url.pathname === "/heartbeat") {
      if (!isAuthorized(request, this.env.WATCHDOG_SECRET)) {
        return jsonResponse({ error: "unauthorized" }, 401);
      }

      let snapshot: WatchdogSnapshot;
      try {
        snapshot = (await request.json()) as WatchdogSnapshot;
      } catch {
        return jsonResponse({ error: "invalid JSON body" }, 400);
      }

      const prev = await this.state.storage.get<WatchdogRecord>("state");
      const nowIso = new Date().toISOString();
      const wasDown = Boolean(prev?.core_down);

      const record: WatchdogRecord = {
        snapshot,
        last_heartbeat_at: nowIso,
        core_down: false,
      };
      await this.state.storage.put("state", record);

      const graceSecs = Math.max(10, Number(this.env.GRACE_SECS ?? "90") || 90);
      await this.state.storage.setAlarm(Date.now() + graceSecs * 1000);

      if (wasDown && this.env.ALERT_WEBHOOK_URL) {
        await sendAlert(this.env.ALERT_WEBHOOK_URL, {
          event: "watchdog.core_recovered",
          recovered_at: nowIso,
          region: snapshot.region ?? "unknown",
        });
      }

      return jsonResponse({ ok: true, last_heartbeat_at: nowIso, grace_secs: graceSecs }, 200);
    }

    if (request.method === "GET" && url.pathname === "/status.json") {
      const record = await this.state.storage.get<WatchdogRecord>("state");
      if (!record) {
        return jsonResponse({ core_down: false, status: "awaiting_first_heartbeat" }, 200);
      }
      return jsonResponse(record, 200);
    }

    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/status")) {
      const record = await this.state.storage.get<WatchdogRecord>("state");
      return new Response(renderEdgeStatusHtml(record), {
        status: record?.core_down ? 503 : 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    return jsonResponse({ error: "not found" }, 404);
  }

  async alarm(): Promise<void> {
    const prev = await this.state.storage.get<WatchdogRecord>("state");
    if (!prev || prev.core_down) {
      return;
    }

    const nowIso = new Date().toISOString();
    const updated: WatchdogRecord = {
      ...prev,
      core_down: true,
      core_down_since: nowIso,
    };
    await this.state.storage.put("state", updated);

    if (this.env.ALERT_WEBHOOK_URL) {
      await sendAlert(this.env.ALERT_WEBHOOK_URL, {
        event: "watchdog.core_down",
        detected_at: nowIso,
        last_heartbeat_at: prev.last_heartbeat_at,
        region: prev.snapshot.region ?? "unknown",
      });
    }
  }
}

async function sendAlert(webhookUrl: string, body: Record<string, unknown>): Promise<void> {
  try {
    await fetch(webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    // Best-effort outbound alert from edge alarm
  }
}

export function renderEdgeStatusHtml(record?: WatchdogRecord): string {
  if (!record) {
    return "<!doctype html><html><body><h1>upbeat Edge Status</h1><p>Awaiting first core heartbeat.</p></body></html>";
  }
  const banner = record.core_down
    ? `<p style="color:#cf222e"><strong>CORE UNREACHABLE</strong> since ${escapeHtml(record.core_down_since ?? "")}</p>`
    : `<p style="color:#2ea043"><strong>Core Online</strong> (last heartbeat: ${escapeHtml(record.last_heartbeat_at)})</p>`;

  const rows = (record.snapshot.monitors ?? [])
    .map(
      (m) =>
        `<li><strong>${escapeHtml(m.name)}</strong>: ${escapeHtml(m.latest_status ?? "unknown")} (24h: ${
          m.uptime_pct != null ? `${m.uptime_pct.toFixed(2)}%` : "n/a"
        })</li>`
    )
    .join("");

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><title>upbeat Edge Status</title></head>
<body style="font-family:sans-serif;max-width:720px;margin:2rem auto;background:#0d1117;color:#e6edf3">
<h1>upbeat Edge Cache (${escapeHtml(record.snapshot.region ?? "core")})</h1>
${banner}
<ul>${rows}</ul>
</body></html>`;
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}
