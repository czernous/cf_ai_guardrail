import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc", environment: "live" },
      remoteBindings: false,
      miniflare: { bindings: { DEPLOYMENT_MODE: "local", AI_MODE: "off" } },
    }),
  ],
  test: { include: ["tests/*.spec.ts"] },
});
