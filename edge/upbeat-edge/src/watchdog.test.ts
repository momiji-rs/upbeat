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
});
