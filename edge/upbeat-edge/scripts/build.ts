import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = process.cwd();
const outputRoot = join(root, ".cloudflare", "output", "v1");
const workerDir = join(outputRoot, "workers", "default");
const bundleDir = join(workerDir, "bundle");

rmSync(join(root, ".cloudflare", "output"), { recursive: true, force: true });
mkdirSync(bundleDir, { recursive: true });

const buildResult = await Bun.build({
  entrypoints: [join(root, "src", "index.ts")],
  outdir: bundleDir,
  target: "browser",
  format: "esm",
  naming: "index.js",
});

if (!buildResult.success) {
  for (const log of buildResult.logs) {
    console.error(log);
  }
  process.exit(1);
}

const workerName = process.env.WORKER_NAME || "upbeat-edge";
const graceSecs = process.env.GRACE_SECS || "90";

writeFileSync(
  join(outputRoot, "config.json"),
  JSON.stringify(
    {
      producer: { name: "upbeat-edge-build", version: "0.1.0" },
      buildContext: { isPreview: false },
    },
    null,
    2,
  ) + "\n",
);

writeFileSync(
  join(workerDir, "worker.config.json"),
  JSON.stringify(
    {
      name: workerName,
      compatibilityDate: "2025-03-01",
      workersDev: true,
      env: {
        GRACE_SECS: { type: "text", value: graceSecs },
        WATCHDOG: {
          type: "durable-object",
          worker: workerName,
          exportName: "WatchdogDO",
        },
      },
      exports: {
        WatchdogDO: {
          type: "durable-object",
          state: "created",
          storage: "sqlite",
        },
      },
      manifest: {
        type: "complete",
        mainModule: "index.js",
        modules: {
          "index.js": { type: "esm" },
        },
      },
    },
    null,
    2,
  ) + "\n",
);
