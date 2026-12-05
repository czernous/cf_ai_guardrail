import { resolve } from "node:path";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { unstable_getMiniflareWorkerOptions } from "wrangler";

// Derive the runtime's bindings, SQLite migration and assets from Wrangler.
// The HTTP listener serves the exact dry-run bundle without Wrangler's Bun-incompatible proxy.
export function localRuntime(port: number, persistence: string) {
  const { workerOptions, externalWorkers } =
    unstable_getMiniflareWorkerOptions("wrangler.jsonc");
  // Module rules apply to source discovery. Wrangler has already bundled the entry point.
  const { modulesRules: _modulesRules, ...bundledWorker } = workerOptions;
  return new Miniflare(
    convertV4MiniflareOptions({
      host: "127.0.0.1",
      port,
      cf: false,
      resourcePersistencePath: resolve(persistence),
      workers: [
        {
          ...bundledWorker,
          name: "cf-ai-guardrail",
          modules: true,
          scriptPath: resolve("dist/worker/worker.js"),
        },
        ...externalWorkers,
      ],
    }),
  );
}
