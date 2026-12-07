import { describe, expect, test } from "bun:test";
import { handleEdgeFetch } from "./index.ts";
import { type DurableObjectStateLike, type EdgeEnv, WatchdogDO } from "./watchdog.ts";

function createMockState(): DurableObjectStateLike & { alarmAt?: number } {
  const map = new Map<string, unknown>();
  const state: DurableObjectStateLike & { alarmAt?: number } = {
    alarmAt: undefined,
    storage: {
      async get<T>(key: string): Promise<T | undefined> {
        return map.get(key) as T | undefined;
      },
      async put<T>(key: string, value: T): Promise<void> {
        map.set(key, value);
      },
      async setAlarm(scheduledTime: number): Promise<void> {
        state.alarmAt = scheduledTime;
      },
    },
  };
  return state;
}

describe("upbeat-edge WatchdogDO & probe handler", () => {
  test("heartbeat stores snapshot, alarm fires core_down, next heartbeat recovers", async () => {
    const alerts: Array<Record<string, unknown>> = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === "https://alerts.example.com/hook") {
        alerts.push(JSON.parse(String(init?.body)));
        return new Response("ok", { status: 200 });
      }
      return origFetch(input, init);
    }) as typeof fetch;

    try {
      const state = createMockState();
      const env: EdgeEnv = {
        WATCHDOG: {
          idFromName: () => "singleton",
          get: () => ({ fetch: (req) => watchdog.fetch(req as Request) }),
        },
        WATCHDOG_SECRET: "edge-secret",
        ALERT_WEBHOOK_URL: "https://alerts.example.com/hook",
        GRACE_SECS: "60",
      };
      const watchdog = new WatchdogDO(state, env);

      // Unauthorized rejected
      const unauth = await handleEdgeFetch(
        new Request("https://edge.test/heartbeat", { method: "POST", body: "{}" }),
        env
      );
      expect(unauth.status).toBe(401);

      // Authorized heartbeat saved and alarm scheduled
      const hb = await handleEdgeFetch(
        new Request("https://edge.test/heartbeat", {
          method: "POST",
          headers: {
            Authorization: "Bearer edge-secret",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            region: "eu-central",
            monitor_count: 1,
            open_incidents: 0,
            monitors: [{ monitor_id: "web", name: "Web", latest_status: "up", uptime_pct: 100 }],
          }),
        }),
        env
      );
      expect(hb.status).toBe(200);
      expect(state.alarmAt).toBeDefined();

      // Status JSON & HTML report Core Online
      const statusRes = await handleEdgeFetch(new Request("https://edge.test/status"), env);
      expect(statusRes.status).toBe(200);
      expect(await statusRes.text()).toContain("Core Online");

      // Alarm fires -> marks core_down & sends alert
      await watchdog.alarm();
      expect(alerts.length).toBe(1);
      expect(alerts[0].event).toBe("watchdog.core_down");

      const downStatus = await handleEdgeFetch(new Request("https://edge.test/status"), env);
      expect(downStatus.status).toBe(503);
      expect(await downStatus.text()).toContain("CORE UNREACHABLE");

      // Subsequent heartbeat recovers and sends recovery alert
      const recover = await handleEdgeFetch(
        new Request("https://edge.test/heartbeat", {
          method: "POST",
          headers: { Authorization: "Bearer edge-secret" },
          body: JSON.stringify({ region: "eu-central", monitor_count: 1, monitors: [] }),
        }),
        env
      );
      expect(recover.status).toBe(200);
      expect(alerts.length).toBe(2);
      expect(alerts[1].event).toBe("watchdog.core_recovered");
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  test("/probe executes edge check and /healthz responds ok", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async () => new Response("ok", { status: 200 })) as typeof fetch;

    try {
      const env: EdgeEnv = {
        WATCHDOG: {
          idFromName: () => "singleton",
          get: () => ({ fetch: async () => new Response("ok") }),
        },
        WATCHDOG_SECRET: "edge-secret",
      };

      const hz = await handleEdgeFetch(new Request("https://edge.test/healthz"), env);
      expect(hz.status).toBe(200);

      const probe = await handleEdgeFetch(
        new Request("https://edge.test/probe", {
          method: "POST",
          headers: { Authorization: "Bearer edge-secret" },
          body: JSON.stringify({ url: "https://target.example.com" }),
        }),
        env
      );
      expect(probe.status).toBe(200);
      const body = (await probe.json()) as { status: string; http_status: number };
      expect(body.status).toBe("up");
      expect(body.http_status).toBe(200);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  test("Mode C serves 4 shared templates, CSS, feeds, incidents, badges, and subscribe proxy", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      if (String(input) === "https://core.internal.example/public/v1/subscribe") {
        return new Response(
          JSON.stringify({ id: "sub_1", kind: "webhook", confirmed: true, message: "Subscribed!" }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      return origFetch(input);
    }) as typeof fetch;

    try {
      const state = createMockState();
      const env: EdgeEnv = {
        WATCHDOG: {
          idFromName: () => "singleton",
          get: () => ({ fetch: (req) => watchdog.fetch(req as Request) }),
        },
        WATCHDOG_SECRET: "edge-secret",
        TEMPLATE: "bento",
        CORE_ORIGIN_URL: "https://core.internal.example",
      };
      const watchdog = new WatchdogDO(state, env);

      const hb = await handleEdgeFetch(
        new Request("https://status.loopwise.com/heartbeat", {
          method: "POST",
          headers: { Authorization: "Bearer edge-secret", "Content-Type": "application/json" },
          body: JSON.stringify({
            region: "hetzner-fsn1",
            monitor_count: 1,
            open_incidents: 1,
            monitors: [{ monitor_id: "api", name: "Public API", latest_status: "degraded", uptime_pct: 99.8 }],
            public_status: {
              title: "Loopwise Status",
              domain: "status.loopwise.com",
              description: "Global platform health",
              template: "bento",
              region: "hetzner-fsn1",
              generated_at: "2026-12-07T20:00:00Z",
              overall_uptime_pct_90d: 99.98,
              open_incidents: 1,
              monitors: [
                {
                  id: "api",
                  name: "Public API",
                  group: "Core",
                  latest_status: "degraded",
                  uptime_pct_24h: 99.8,
                  uptime_pct_90d: 99.98,
                },
              ],
              incidents: [
                {
                  id: 42,
                  monitor_id: "api",
                  monitor_name: "Public API",
                  title: "Elevated API latency",
                  severity: "major",
                  state: "open",
                  opened_at: "2026-12-07T19:50:00Z",
                  last_error: "HTTP 503",
                  updates: [
                    { id: 1, phase: "investigating", author: "SRE", body: "Looking into EU gateway", created_at: "2026-12-07T19:55:00Z" },
                  ],
                },
              ],
              maintenances: [
                {
                  id: "MAINT-1",
                  title: "DB Upgrade",
                  description: "Zero-downtime patch",
                  status: "scheduled",
                  scheduled_start: "2026-12-10T04:00:00Z",
                  scheduled_end: "2026-12-10T05:00:00Z",
                  updated_at: "2026-12-07T19:00:00Z",
                },
              ],
            },
          }),
        }),
        env,
      );
      expect(hb.status).toBe(200);

      // CSS & all 4 templates
      const cssRes = await handleEdgeFetch(new Request("https://status.loopwise.com/status.css"), env);
      expect(cssRes.status).toBe(200);
      expect(await cssRes.text()).toContain("bg-emerald-500");

      for (const tpl of ["editorial", "telemetry", "bento", "matrix"]) {
        const res = await handleEdgeFetch(new Request(`https://status.loopwise.com/?template=${tpl}`), env);
        expect(res.status).toBe(200);
        const html = await res.text();
        expect(html).toContain("Loopwise Status");
        expect(html).not.toContain("cdn.tailwindcss.com");
      }

      // Trigger core_down -> status returns 503 and /public/v1/status.json exposes core_down=true
      await watchdog.alarm();
      const downPage = await handleEdgeFetch(new Request("https://status.loopwise.com/"), env);
      expect(downPage.status).toBe(503);

      const pubJsonRes = await handleEdgeFetch(new Request("https://status.loopwise.com/public/v1/status.json"), env);
      expect(pubJsonRes.status).toBe(200);
      const pubJson = (await pubJsonRes.json()) as { core_down: boolean; edge: boolean; title: string };
      expect(pubJson.core_down).toBe(true);
      expect(pubJson.edge).toBe(true);
      expect(pubJson.title).toBe("Loopwise Status");

      // Incident detail, badge, RSS, Atom, subscribe proxy
      const incHtml = await handleEdgeFetch(new Request("https://status.loopwise.com/incidents/42"), env);
      expect(incHtml.status).toBe(200);
      const incJson = await handleEdgeFetch(new Request("https://status.loopwise.com/public/v1/incidents/42"), env);
      expect(incJson.status).toBe(200);

      const badge = await handleEdgeFetch(new Request("https://status.loopwise.com/badge/api.svg"), env);
      expect(badge.status).toBe(200);
      expect(await badge.text()).toContain("<svg");

      const rss = await handleEdgeFetch(new Request("https://status.loopwise.com/rss.xml"), env);
      expect(rss.status).toBe(200);
      expect(await rss.text()).toContain("Elevated API latency");

      const atom = await handleEdgeFetch(new Request("https://status.loopwise.com/atom.xml"), env);
      expect(atom.status).toBe(200);
      expect(await atom.text()).toContain("urn:upbeat:incident:42");

      const subRes = await handleEdgeFetch(
        new Request("https://status.loopwise.com/public/v1/subscribe", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ kind: "webhook", target: "https://hooks.example.com/status" }),
        }),
        env,
      );
      expect(subRes.status).toBe(201);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
