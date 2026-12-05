import { localRuntime } from "./local-runtime";

const port = Number(Bun.env.GUARDRAIL_PORT ?? 8787);
if (!Number.isInteger(port) || port < 1024 || port > 65535)
  throw new Error("Expected GUARDRAIL_PORT in 1024–65535.");
const runtime = localRuntime(port, ".wrangler/local-demo");
const close = Promise.withResolvers<void>();
process.once("SIGINT", () => close.resolve());
process.once("SIGTERM", () => close.resolve());
try {
  const url = await runtime.ready;
  console.log(
    `Guardrail is listening at ${url.origin} (local SQLite, template advice)`,
  );
  await close.promise;
} finally {
  await runtime.dispose();
}
