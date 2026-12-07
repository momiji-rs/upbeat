import { type EdgeEnv, WatchdogDO, isAuthorized, jsonResponse } from "./watchdog.ts";

export { WatchdogDO };

interface ProbeRequest {
  url: string;
  method?: string;
  expected_status_min?: number;
  expected_status_max?: number;
  timeout_ms?: number;
}

export async function handleEdgeFetch(request: Request, env: EdgeEnv): Promise<Response> {
  const url = new URL(request.url);

  if (request.method === "GET" && url.pathname === "/healthz") {
    return jsonResponse({ status: "ok", edge: true }, 200);
  }

  if (request.method === "POST" && url.pathname === "/probe") {
    if (!isAuthorized(request, env.WATCHDOG_SECRET)) {
      return jsonResponse({ error: "unauthorized" }, 401);
    }

    let body: ProbeRequest;
    try {
      body = (await request.json()) as ProbeRequest;
    } catch {
      return jsonResponse({ error: "invalid JSON body" }, 400);
    }
    if (!body.url) {
      return jsonResponse({ error: "missing `url`" }, 400);
    }

    const started = Date.now();
    const timeoutMs = Math.max(100, body.timeout_ms ?? 5000);
    const minStatus = body.expected_status_min ?? 200;
    const maxStatus = body.expected_status_max ?? 299;
    const cf = (request as Request & { cf?: { colo?: string } }).cf;

    try {
      const resp = await fetch(body.url, {
        method: body.method ?? "GET",
        signal: AbortSignal.timeout(timeoutMs),
      });
      const latencyMs = Date.now() - started;
      const ok = resp.status >= minStatus && resp.status <= maxStatus;
      return jsonResponse({
        status: ok ? "up" : "down",
        http_status: resp.status,
        latency_ms: latencyMs,
        colo: cf?.colo ?? "edge",
        error: ok ? null : `unexpected HTTP status ${resp.status}`,
      });
    } catch (err) {
      return jsonResponse({
        status: "down",
        http_status: null,
        latency_ms: Date.now() - started,
        colo: cf?.colo ?? "edge",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  if (
    url.pathname === "/heartbeat" ||
    url.pathname === "/status" ||
    url.pathname === "/status.json" ||
    url.pathname === "/"
  ) {
    const id = env.WATCHDOG.idFromName("singleton");
    const stub = env.WATCHDOG.get(id);
    return stub.fetch(request);
  }

  return jsonResponse({ error: "not found" }, 404);
}

export default {
  fetch: handleEdgeFetch,
};
