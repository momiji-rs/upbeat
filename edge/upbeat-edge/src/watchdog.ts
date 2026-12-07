import { INCIDENT_HTML, STATUS_CSS, TEMPLATES } from "./generated-assets.ts";

export interface EdgeEnv {
  WATCHDOG: DurableObjectNamespaceLike;
  WATCHDOG_SECRET?: string;
  ALERT_WEBHOOK_URL?: string;
  GRACE_SECS?: string;
  TEMPLATE?: string;
  CORE_ORIGIN_URL?: string;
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

export interface PublicIncidentLike {
  id: number;
  monitor_id: string;
  monitor_name: string;
  title?: string | null;
  severity?: string | null;
  state: string;
  opened_at: string;
  resolved_at?: string | null;
  last_error?: string | null;
  updates?: Array<{
    id: number;
    phase: string;
    author: string;
    body: string;
    created_at: string;
  }>;
  postmortem?: Record<string, unknown> | null;
}

export interface PublicMonitorLike {
  id: string;
  name: string;
  group?: string | null;
  latest_status?: string | null;
  uptime_pct_24h?: number | null;
  uptime_pct_90d?: number | null;
}

export interface PublicStatusSnapshotLike {
  title: string;
  domain?: string | null;
  description: string;
  template: keyof typeof TEMPLATES | string;
  region: string;
  generated_at: string;
  overall_uptime_pct_90d?: number | null;
  open_incidents: number;
  monitors: PublicMonitorLike[];
  incidents: PublicIncidentLike[];
  maintenances: Array<{
    id: string;
    title: string;
    description: string;
    status: string;
    scheduled_start: string;
    scheduled_end: string;
    updated_at: string;
  }>;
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
  public_status?: PublicStatusSnapshotLike;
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

    if (request.method === "GET" && url.pathname === "/status.css") {
      return new Response(STATUS_CSS, {
        status: 200,
        headers: {
          "Content-Type": "text/css; charset=utf-8",
          "Cache-Control": "public, max-age=3600, immutable",
        },
      });
    }

    if (request.method === "GET" && url.pathname === "/public/v1/status.json") {
      const record = await this.state.storage.get<WatchdogRecord>("state");
      if (!record || !record.snapshot.public_status) {
        return jsonResponse(
          {
            title: "upbeat Edge Status",
            description: "Awaiting first core snapshot",
            template: this.env.TEMPLATE ?? "editorial",
            region: record?.snapshot.region ?? "edge",
            generated_at: record?.last_heartbeat_at ?? new Date().toISOString(),
            overall_uptime_pct_90d: null,
            open_incidents: record?.snapshot.open_incidents ?? 0,
            monitors: [],
            incidents: [],
            maintenances: [],
            core_down: Boolean(record?.core_down),
            core_down_since: record?.core_down_since ?? null,
            last_heartbeat_at: record?.last_heartbeat_at ?? null,
            edge: true,
          },
          200,
          { "Cache-Control": "public, max-age=5, stale-while-revalidate=30" },
        );
      }
      return jsonResponse(
        {
          ...record.snapshot.public_status,
          core_down: record.core_down,
          core_down_since: record.core_down_since ?? null,
          last_heartbeat_at: record.last_heartbeat_at,
          edge: true,
        },
        200,
        { "Cache-Control": "public, max-age=5, stale-while-revalidate=30" },
      );
    }

    if (request.method === "GET" && url.pathname.startsWith("/public/v1/incidents/")) {
      const idNum = Number(url.pathname.slice("/public/v1/incidents/".length));
      const record = await this.state.storage.get<WatchdogRecord>("state");
      const inc = record?.snapshot.public_status?.incidents.find((i) => i.id === idNum);
      if (!inc) {
        return jsonResponse({ error: `incident ${idNum} not found` }, 404);
      }
      return jsonResponse(inc, 200, { "Cache-Control": "public, max-age=10, stale-while-revalidate=60" });
    }

    if (request.method === "GET" && url.pathname.startsWith("/incidents/")) {
      const record = await this.state.storage.get<WatchdogRecord>("state");
      const pub = record?.snapshot.public_status;
      const html = injectTemplateConfig(INCIDENT_HTML, pub, this.env.TEMPLATE ?? "editorial");
      return new Response(html, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "public, max-age=60, s-maxage=300",
        },
      });
    }

    if (request.method === "GET" && url.pathname.startsWith("/badge/")) {
      const rawId = url.pathname.slice("/badge/".length).replace(/\.svg$/, "");
      const record = await this.state.storage.get<WatchdogRecord>("state");
      const mon = record?.snapshot.public_status?.monitors.find((m) => m.id === rawId);
      if (!mon) {
        return jsonResponse({ error: `monitor ${rawId} not found` }, 404);
      }
      const svg = renderEdgeSvgBadge(mon.name, mon.latest_status ?? null, mon.uptime_pct_24h ?? null);
      return new Response(svg, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=10, stale-while-revalidate=60",
        },
      });
    }

    if (request.method === "GET" && (url.pathname === "/rss.xml" || url.pathname === "/atom.xml")) {
      const record = await this.state.storage.get<WatchdogRecord>("state");
      const pub = record?.snapshot.public_status;
      const isAtom = url.pathname === "/atom.xml";
      const xml = isAtom ? renderEdgeAtom(pub) : renderEdgeRss(pub);
      return new Response(xml, {
        status: 200,
        headers: {
          "Content-Type": isAtom ? "application/atom+xml; charset=utf-8" : "application/rss+xml; charset=utf-8",
          "Cache-Control": "public, max-age=10, stale-while-revalidate=60",
        },
      });
    }

    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/status")) {
      const record = await this.state.storage.get<WatchdogRecord>("state");
      const pub = record?.snapshot.public_status;
      if (pub) {
        const queryTpl = url.searchParams.get("template");
        const chosenKey = resolveTemplateKey(queryTpl ?? this.env.TEMPLATE ?? pub.template);
        const html = injectTemplateConfig(TEMPLATES[chosenKey], pub, chosenKey);
        return new Response(html, {
          status: record?.core_down ? 503 : 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "public, max-age=10, stale-while-revalidate=60",
          },
        });
      }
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

function resolveTemplateKey(raw?: string | null): keyof typeof TEMPLATES {
  if (raw === "telemetry" || raw === "bento" || raw === "matrix" || raw === "editorial") {
    return raw;
  }
  return "editorial";
}

function injectTemplateConfig(
  template: string,
  pub: PublicStatusSnapshotLike | undefined,
  templateKey: string,
): string {
  const title = pub?.title ?? "upbeat Status";
  const payload = JSON.stringify({
    title,
    domain: pub?.domain ?? null,
    description: pub?.description ?? "Real-time service status and incident history",
    support_url: null,
    logo_url: null,
    template: templateKey,
  }).replaceAll("<", "\\u003c");
  return template
    .replaceAll("__UPBEAT_TITLE__", escapeHtml(title))
    .replaceAll("__UPBEAT_CONFIG__", payload);
}

function renderEdgeSvgBadge(name: string, status: string | null, uptimePct: number | null): string {
  const color =
    status === "up" ? "#2ea043" : status === "degraded" ? "#d29922" : status === "down" ? "#cf222e" : "#6e7781";
  const label = status ? (uptimePct != null ? `${status} ${uptimePct.toFixed(1)}%` : status) : "unknown";
  const leftW = Math.max(48, name.length * 7 + 16);
  const rightW = Math.max(48, label.length * 7 + 16);
  const totalW = leftW + rightW;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="20" role="img"><rect width="${leftW}" height="20" fill="#555"/><rect x="${leftW}" width="${rightW}" height="20" fill="${color}"/><g fill="#fff" text-anchor="middle" font-family="Verdana,sans-serif" font-size="11"><text x="${Math.floor(leftW / 2)}" y="14">${escapeHtml(name)}</text><text x="${leftW + Math.floor(rightW / 2)}" y="14">${escapeHtml(label)}</text></g></svg>`;
}

function renderEdgeRss(pub?: PublicStatusSnapshotLike): string {
  const title = escapeHtml(pub?.title ?? "upbeat Edge Status");
  const desc = escapeHtml(pub?.description ?? "Service status feed");
  const link = escapeHtml(pub?.domain ? `https://${pub.domain}` : "/");
  const items = (pub?.incidents ?? [])
    .map(
      (inc) =>
        `  <item><title>${escapeHtml(inc.title ?? `[${inc.state}] ${inc.monitor_name}`)}</title><guid isPermaLink="false">incident-${inc.id}</guid><description>${escapeHtml(inc.updates?.[0]?.body ?? inc.last_error ?? inc.state)}</description></item>`,
    )
    .join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0">\n  <channel>\n    <title>${title}</title>\n    <link>${link}</link>\n    <description>${desc}</description>\n${items}\n  </channel>\n</rss>\n`;
}

function renderEdgeAtom(pub?: PublicStatusSnapshotLike): string {
  const title = escapeHtml(pub?.title ?? "upbeat Edge Status");
  const link = escapeHtml(pub?.domain ? `https://${pub.domain}` : "/");
  const updated = escapeHtml(pub?.generated_at ?? new Date().toISOString());
  const entries = (pub?.incidents ?? [])
    .map(
      (inc) =>
        `  <entry><title>${escapeHtml(inc.title ?? `[${inc.state}] ${inc.monitor_name}`)}</title><id>urn:upbeat:incident:${inc.id}</id><updated>${escapeHtml(inc.opened_at)}</updated><summary>${escapeHtml(inc.updates?.[0]?.body ?? inc.last_error ?? inc.state)}</summary></entry>`,
    )
    .join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom">\n  <title>${title}</title>\n  <id>${link}</id>\n  <updated>${updated}</updated>\n${entries}\n</feed>\n`;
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
        })</li>`,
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

export function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}
