import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { failing } from "../fixtures/snapshots";
import { DemoClient } from "./demo-client";
import { localRuntime } from "./local-runtime";

const directory = await mkdtemp(join(tmpdir(), "guardrail-runtime-"));
let server = localRuntime(0, directory);
try {
  const url = await server.ready;
  const { origin } = url;
  const port = Number(url.port);
  const client = new DemoClient(origin);
  const ui = await fetch(`${origin}/`);
  assert.equal(ui.status, 200);
  assert.match(
    ui.headers.get("content-security-policy") ?? "",
    /script-src 'self'/u,
  );
  const html = await ui.text();
  assert.match(html, /id="audit"/u);
  assert.match(html, /Scope: this gate covers only the loaded files/u);
  assert.equal((await fetch(`${origin}/app.js`)).status, 200);
  assert.equal((await fetch(`${origin}/style.css`)).status, 200);

  const fresh = await client.start();
  const loaded = await client.snapshot(failing, fresh.revision);
  const audited = await client.audit(loaded.revision);
  const auditTurn = audited.chat.at(-1);
  assert.equal(auditTurn?.kind, "audit");
  assert.equal(auditTurn?.runId, audited.audit?.runId);
  assert.equal(auditTurn?.snapshotVersion, audited.snapshotVersion);
  assert.equal(auditTurn?.response.status, "template");
  const cli = Bun.spawn(
    [process.execPath, "src/cli/main.ts", "--fixture", "failing"],
    { stdout: "pipe" },
  );
  const [exit, report] = await Promise.all([
    cli.exited,
    new Response(cli.stdout).json(),
  ]);
  assert.equal(exit, 1);
  assert.deepEqual(audited.audit?.report, report);
  const pending = await client.requestException(
    audited.revision,
    audited.audit!.report.findings[0]!.id,
  );

  await server.dispose();
  server = localRuntime(port, directory);
  await server.ready;
  const reloaded = await client.state();
  assert.deepEqual(reloaded.snapshot, loaded.snapshot);
  assert.deepEqual(reloaded.audit, audited.audit);
  assert.deepEqual(reloaded.chat, audited.chat);
  assert.deepEqual(reloaded.exceptions, pending.exceptions);
  assert.equal((await new DemoClient(origin).start()).audit, null);
  await client.reset(reloaded.revision);
  await assert.rejects(client.state(), /401/u);
  console.log(
    "The Wrangler bundle in workerd served the UI with CSP, matched the CLI report, retained SQLite state across process restart, isolated sessions and reset state.",
  );
} finally {
  await server.dispose();
  await rm(directory, { recursive: true, force: true });
}
