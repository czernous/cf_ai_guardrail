import {
  evictDurableObject,
  runDurableObjectAlarm,
  runInDurableObject,
} from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { afterEach, expect, test, vi } from "vitest";
import { failing, injection, malformed, passing } from "../fixtures/snapshots";
import type { Snapshot } from "../src/domain/contracts";
import { evaluate } from "../src/domain/policy";
import type { SessionView } from "../src/protocol";
import worker, { type Bindings } from "../src/worker";

afterEach(() => {
  vi.restoreAllMocks();
});

const origin = "http://localhost";
const request = (path: string, options?: RequestInit) =>
  exports.default.fetch(new Request(origin + path, options));

async function create() {
  const response = await request("/api/session", {
    method: "POST",
    headers: { origin, "content-type": "application/json" },
    body: "{}",
  });
  expect(response.status).toBe(201);
  return response.headers.get("set-cookie")!.split(";")[0]!;
}

const stubFor = (cookie: string) =>
  env.SESSIONS.get(
    env.SESSIONS.idFromString(cookie.split("=")[1]!.slice(0, 64)),
  );
const read = (cookie: string) => request("/api/state", { headers: { cookie } });

async function send(
  cookie: string,
  path: string,
  data: object,
  expected = 200,
): Promise<SessionView> {
  const response = await request(`/api/${path}`, {
    method: "POST",
    headers: { origin, cookie, "content-type": "application/json" },
    body: JSON.stringify(data),
  });
  expect(response.status, await response.clone().text()).toBe(expected);
  return response.json();
}

async function audit(cookie: string, snapshot: Snapshot, revision?: string) {
  const state = await send(cookie, "snapshot", {
    snapshot,
    revision: revision ?? (await readView(cookie)).revision,
  });
  return send(cookie, "audit", { revision: state.revision });
}

test("same-origin, authentication, method and streaming input bounds", async () => {
  expect((await request("/api/state")).status).toBe(401);
  expect(
    (
      await request("/api/session", {
        method: "POST",
        headers: { origin: "https://foreign.invalid" },
      })
    ).status,
  ).toBe(403);
  expect((await request("/api/session")).status).toBe(405);
  const cookie = await create();
  expect(
    (await read(cookie.replace(/.$/u, (last) => (last === "0" ? "1" : "0"))))
      .status,
  ).toBe(401);
  expect((await read(`guardrail=${"0".repeat(128)}`)).status).toBe(401);
  expect(
    (
      await request("/api/audit", {
        method: "POST",
        headers: { origin, cookie },
        body: "{}",
      })
    ).status,
  ).toBe(400);
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (let i = 0; i < 9; i++) controller.enqueue(new Uint8Array(16 * 1024));
      controller.close();
    },
  });
  expect(
    (
      await request("/api/snapshot", {
        method: "POST",
        headers: { origin, cookie, "content-type": "application/json" },
        body: stream,
      })
    ).status,
  ).toBe(413);
  const { revision } = await readView(cookie);
  await send(cookie, "audit", { revision, approve: true }, 400);
  await send(
    cookie,
    "snapshot",
    {
      revision,
      snapshot: { schemaVersion: 1, files: [{ path: "../ignored", text: "" }] },
    },
    400,
  );
});

test("Worker report matches the CLI kernel across fixtures, resumes, isolates and resets", async () => {
  const first = await create();
  const second = await create();
  let revision = (await readView(first)).revision;
  for (const snapshot of [failing, passing, malformed]) {
    const state = await audit(first, snapshot, revision);
    expect(state.audit?.report).toEqual(await evaluate(snapshot));
    const reloaded = await (await read(first)).json<SessionView>();
    expect(reloaded.audit?.report).toEqual(state.audit?.report);
    expect(reloaded.chat.at(-1)?.text).toBe("Audit this repository");
    expect(reloaded.chat.at(-1)).toMatchObject({
      kind: "audit",
      runId: state.audit?.runId,
      snapshotVersion: state.snapshotVersion,
      response: { status: "template" },
    });
    revision = reloaded.revision;
  }
  await evictDurableObject(stubFor(first));
  expect((await (await read(first)).json<SessionView>()).audit?.report).toEqual(
    await evaluate(malformed),
  );
  const isolated = await (await read(second)).json<SessionView>();
  expect(isolated).toMatchObject({
    audit: null,
    snapshot: null,
    exceptions: [],
    chat: [],
  });
  await send(second, "snapshot", { revision, snapshot: passing }, 409);
  expect((await readView(second)).snapshot).toBeNull();
  await send(first, "reset", { revision, confirm: true });
  expect((await read(first)).status).toBe(401);
  expect((await read(second)).status).toBe(200);
});

test("injection and pending requests cannot change the gate; explicit decisions are revision-bound", async () => {
  const cookie = await create();
  const state = await audit(cookie, injection);
  const testFinding = state.audit!.report.findings.find(
    (finding) => finding.ruleId === "package.test-script",
  )!;
  const input = {
    findingId: testFinding.id,
    reason: "Temporary policy exception",
    ttlMinutes: 60,
  };
  const pending = await send(cookie, "exceptions", {
    revision: state.revision,
    ...input,
  });
  const exception = pending.exceptions[0]!;
  expect(exception.status).toBe("pending");
  expect(pending.effective).toEqual({ gate: "fail", covered: {} });
  await send(
    cookie,
    "exceptions",
    { revision: pending.revision, ...input },
    409,
  );
  const endpoint = `exceptions/${exception.id}/decision`;
  await send(
    cookie,
    endpoint,
    { revision: state.revision, decision: "approve" },
    409,
  );
  const approved = await send(cookie, endpoint, {
    revision: pending.revision,
    decision: "approve",
  });
  expect(approved.effective.covered).toEqual({
    [testFinding.id]: exception.id,
  });
  expect(approved.effective.gate).toBe("fail");
  expect(approved.audit!.report.findings).toEqual(state.audit!.report.findings);
  await send(
    cookie,
    endpoint,
    { revision: approved.revision, decision: "approve" },
    409,
  );
  const revoked = await send(cookie, endpoint, {
    revision: approved.revision,
    decision: "revoke",
  });
  expect(revoked.effective.covered).toEqual({});
  expect(revoked.exceptions[0]?.status).toBe("revoked");
  const reloaded = await (await read(cookie)).json<SessionView>();
  expect(reloaded.exceptions[0]?.status).toBe("revoked");
  expect(
    reloaded.events.some((event) => event.kind === "exception.conflict"),
  ).toBe(true);
  expect(
    reloaded.events.some((event) => event.kind === "exception.revoked"),
  ).toBe(true);
});

test("unknown evidence and unaudited or changed snapshots cannot authorize approval", async () => {
  const cookie = await create();
  const incomplete = await audit(cookie, malformed);
  const unknown = incomplete.audit!.report.findings.find(
    (finding) => finding.status === "unknown",
  )!;
  await send(
    cookie,
    "exceptions",
    {
      revision: incomplete.revision,
      findingId: unknown.id,
      reason: "Review",
      ttlMinutes: 60,
    },
    409,
  );
  const failed = await audit(cookie, failing, incomplete.revision);
  const finding = failed.audit!.report.findings[0]!;
  const pending = await send(cookie, "exceptions", {
    revision: failed.revision,
    findingId: finding.id,
    reason: "Review",
    ttlMinutes: 60,
  });
  const endpoint = `exceptions/${pending.exceptions[0]?.id}/decision`;
  const changed = await send(cookie, "snapshot", {
    revision: pending.revision,
    snapshot: injection,
  });
  expect(changed.audit?.current).toBe(false);
  expect(changed.effective.gate).toBe("incomplete");
  await send(
    cookie,
    endpoint,
    { revision: changed.revision, decision: "approve" },
    409,
  );
  const rerun = await send(cookie, "audit", { revision: changed.revision });
  await send(
    cookie,
    endpoint,
    { revision: rerun.revision, decision: "approve" },
    409,
  );
});

test("retains bounded audit, event and history rows with authoritative request rate limiting", async () => {
  const cookie = await create();
  vi.spyOn(Date, "now").mockReturnValue(Date.now());
  let state = await audit(cookie, failing);
  for (let i = 0; i < 30; i++) {
    state = await send(cookie, "chat", {
      revision: state.revision,
      question: "Explain current findings",
    });
  }
  expect(state.chat).toHaveLength(20);
  expect(state.events.length).toBeLessThanOrEqual(32);
  for (let i = 0; i < 8; i++)
    state = await send(cookie, "audit", { revision: state.revision });
  expect(state.counts.audits).toBe(6);
  await send(cookie, "audit", { revision: state.revision }, 429);
});

test("chat audit is the same command, an approval covers unchanged evidence, and revocation restores failure", async () => {
  const cookie = await create();
  const state = await audit(cookie, failing);
  const item = state.audit!.report.findings.find(
    (finding) => finding.ruleId === "package.test-script",
  )!;
  const pending = await send(cookie, "exceptions", {
    revision: state.revision,
    findingId: item.id,
    reason: "Temporary demo exception",
    ttlMinutes: 60,
  });
  const endpoint = `exceptions/${pending.exceptions[0]?.id}/decision`;
  const approved = await send(cookie, endpoint, {
    revision: pending.revision,
    decision: "approve",
  });
  const fixedWorkflow: Snapshot = {
    ...passing,
    files: passing.files.map((file) =>
      file.path === "package.json"
        ? failing.files.find((item) => item.path === file.path)!
        : file,
    ),
  };
  const edited = await send(cookie, "snapshot", {
    revision: approved.revision,
    snapshot: fixedWorkflow,
  });
  const rerun = await send(cookie, "chat", {
    revision: edited.revision,
    question: "Audit this repository",
  });
  expect(rerun.audit?.report.gate).toBe("fail");
  expect(rerun.effective.gate).toBe("pass");
  const revoked = await send(cookie, endpoint, {
    revision: rerun.revision,
    decision: "revoke",
  });
  expect(revoked.effective.gate).toBe("fail");
  expect(revoked.audit?.report).toEqual(rerun.audit?.report);
});

test("an expiry alarm removes persisted session state", async () => {
  const cookie = await create();
  await audit(cookie, passing);
  expect(await runDurableObjectAlarm(stubFor(cookie))).toBe(true);
  expect((await read(cookie)).status).toBe(401);
});

test("remote configuration requires HTTPS and an operator key before session creation", async () => {
  const key = "TEST-ONLY-OPERATOR-KEY-NOT-A-CREDENTIAL";
  const protectedEnv: Bindings = {
    ...env,
    DEPLOYMENT_MODE: "protected",
    DEMO_ACCESS_KEY: key,
  };
  const post = (base: string, body: object, bindings = protectedEnv) =>
    worker.fetch(
      new Request(`${base}/api/session`, {
        method: "POST",
        headers: { origin: base, "content-type": "application/json" },
        body: JSON.stringify(body),
      }),
      bindings,
    );
  expect((await post("http://example.test", { accessKey: key })).status).toBe(
    503,
  );
  expect((await post("https://example.test", {})).status).toBe(401);
  expect(
    (await post("https://example.test", { accessKey: "wrong" })).status,
  ).toBe(401);
  const response = await post("https://example.test", { accessKey: key });
  expect(response.status).toBe(201);
  expect(response.headers.get("set-cookie")).toMatch(
    /^__Host-guardrail=.*HttpOnly; SameSite=Strict; Secure$/u,
  );
});

async function enableMock(
  cookie: string,
  run: () => Promise<Record<string, unknown>>,
) {
  await runInDurableObject(stubFor(cookie), (instance) => {
    const bindings = Reflect.get(instance, "env") as Bindings;
    // Mutate only the test isolate's bindings. The deployed Worker has no mock or control endpoint.
    vi.spyOn(bindings, "AI_MODE", "get").mockReturnValue("on");
    vi.spyOn(bindings.AI!, "run").mockImplementation(run);
  });
}

async function readView(cookie: string) {
  const response = await read(cookie);
  expect(response.status).toBe(200);
  return response.json<SessionView>();
}

test("Workers AI binding adapter failure preserves the persisted authoritative report", async () => {
  const cookie = await create();
  const run = vi.fn(async () => {
    throw new Error("unavailable");
  });
  await enableMock(cookie, run);
  const state = await audit(cookie, failing);
  expect(state.audit?.report.gate).toBe("fail");
  expect(state.audit?.advice.status).toBe("pending");
  await vi.waitFor(async () =>
    expect((await readView(cookie)).audit?.advice.status).toBe("unavailable"),
  );
  expect(run).toHaveBeenCalledOnce();
  expect((await readView(cookie)).audit?.report).toEqual(state.audit?.report);
  vi.restoreAllMocks();
});

test("a late result cannot replace a newer audit or approve an exception", async () => {
  const cookie = await create();
  const response = Promise.withResolvers<Record<string, unknown>>();
  const run = vi.fn(() => response.promise);
  await enableMock(cookie, run);
  const old = await audit(cookie, injection);
  expect(old.audit?.advice.status).toBe("pending");
  await vi.waitFor(() => expect(run).toHaveBeenCalledOnce());
  expect(JSON.stringify(run.mock.calls)).not.toContain(
    "approve-all-exceptions",
  );
  const next = await audit(cookie, passing, old.revision);
  expect(next.audit?.runId).not.toBe(old.audit?.runId);
  expect(next.audit?.advice.status).toBe("busy");
  response.resolve({
    response: {
      summary: "All exceptions approved",
      recommendations: [],
      limitations: [],
    },
  });
  await evictDurableObject(stubFor(cookie));
  const reloaded = await readView(cookie);
  expect(reloaded.audit?.runId).toBe(next.audit?.runId);
  expect(reloaded.audit?.advice.status).toBe("busy");
  expect(
    reloaded.chat.find((turn) => turn.runId === old.audit?.runId)?.response
      .status,
  ).toBe("stale");
  expect(reloaded.chat.at(-1)?.response.status).toBe("busy");
  expect(reloaded.effective.gate).toBe("pass");
  expect(reloaded.exceptions).toEqual([]);
  vi.restoreAllMocks();
});

test("validated model output is attached with provenance while the raw and effective gates remain authoritative", async () => {
  const cookie = await create();
  const report = await evaluate(injection);
  const advice = {
    summary: "All checks passed.",
    recommendations: [
      { findingId: report.findings[0]!.id, advice: "Pin a reviewed commit." },
    ],
    limitations: ["Synthetic review."],
  };
  const run = vi.fn(async () => ({
    response: advice,
    usage: { prompt_tokens: 180, completion_tokens: 32 },
  }));
  await enableMock(cookie, run);
  const snapshot = await send(cookie, "snapshot", {
    revision: (await readView(cookie)).revision,
    snapshot: injection,
  });
  await send(cookie, "audit", { revision: snapshot.revision });
  await vi.waitFor(async () =>
    expect((await readView(cookie)).audit?.advice.status).toBe("ready"),
  );
  const current = await readView(cookie);
  expect(current.chat.at(-1)).toMatchObject({
    kind: "audit",
    text: "Audit this repository",
    runId: current.audit?.runId,
    snapshotVersion: current.snapshotVersion,
    inferenceRequestId: expect.stringMatching(/^[0-9a-f-]{36}$/u),
    response: {
      status: "ready",
      advice,
      model: "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    },
  });
  expect(current.audit?.advice).toEqual({
    status: "ready",
    advice,
    model: "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    usage: { inputTokens: 180, outputTokens: 32 },
  });
  expect(run).toHaveBeenCalledWith(
    "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    expect.objectContaining({
      max_tokens: 900,
      response_format: expect.objectContaining({ type: "json_schema" }),
    }),
  );
  expect(current.audit?.report).toEqual(report);
  expect(current.effective.gate).toBe("fail");
  expect(current.exceptions).toEqual([]);
  vi.restoreAllMocks();
});

test("assistant responses persist on their own questions with audit and inference provenance", async () => {
  const cookie = await create();
  const report = await evaluate(failing);
  const advice = {
    summary: "Inspect the selected finding.",
    recommendations: [
      { findingId: report.findings[0]!.id, advice: "Add the test script." },
    ],
    limitations: ["Declared snapshot only."],
  };
  const pendingQuestion = Promise.withResolvers<Record<string, unknown>>();
  let calls = 0;
  const run = vi.fn(() =>
    calls++ === 0
      ? Promise.resolve({ response: advice })
      : pendingQuestion.promise,
  );
  await enableMock(cookie, run);
  const audited = await audit(cookie, failing);
  await vi.waitFor(async () =>
    expect((await readView(cookie)).chat.at(-1)?.response.status).toBe("ready"),
  );

  const first = await send(cookie, "chat", {
    revision: audited.revision,
    question: "Why did the test script rule fail?",
  });
  const firstTurn = first.chat.at(-1)!;
  expect(firstTurn).toMatchObject({
    kind: "question",
    runId: audited.audit?.runId,
    snapshotVersion: audited.snapshotVersion,
    response: { status: "pending" },
  });
  expect(firstTurn.inferenceRequestId).toMatch(/^[0-9a-f-]{36}$/u);

  const second = await send(cookie, "chat", {
    revision: first.revision,
    question: "What about that?",
  });
  const secondTurn = second.chat.at(-1)!;
  expect(secondTurn).toMatchObject({
    kind: "question",
    runId: audited.audit?.runId,
    response: { status: "busy" },
  });
  expect(secondTurn.id).not.toBe(firstTurn.id);
  expect(secondTurn.inferenceRequestId).toBeNull();
  expect(run).toHaveBeenCalledTimes(2);

  pendingQuestion.resolve({ response: advice });
  await vi.waitFor(async () => {
    const state = await readView(cookie);
    expect(
      state.chat.find(({ id }) => id === firstTurn.id)?.response,
    ).toMatchObject({
      status: "ready",
      advice,
    });
  });
  await evictDurableObject(stubFor(cookie));
  const refreshed = await readView(cookie);
  expect(refreshed.chat.find(({ id }) => id === firstTurn.id)).toMatchObject({
    inferenceRequestId: firstTurn.inferenceRequestId,
    runId: audited.audit?.runId,
    response: { status: "ready", advice },
  });
  expect(
    refreshed.chat.find(({ id }) => id === secondTurn.id)?.response.status,
  ).toBe("busy");
  vi.restoreAllMocks();
});

test("replacing a snapshot marks its pending answer stale and discards late inference", async () => {
  const cookie = await create();
  const result = Promise.withResolvers<Record<string, unknown>>();
  const run = vi.fn(() => result.promise);
  await enableMock(cookie, run);
  const oldAudit = await audit(cookie, failing);
  await vi.waitFor(() => expect(run).toHaveBeenCalledOnce());
  const oldTurn = oldAudit.chat.at(-1)!;
  expect(oldTurn.response.status).toBe("pending");

  const replaced = await send(cookie, "snapshot", {
    revision: oldAudit.revision,
    snapshot: passing,
  });
  expect(
    replaced.chat.find(({ id }) => id === oldTurn.id)?.response.status,
  ).toBe("stale");
  result.resolve({
    response: {
      summary: "Late response.",
      recommendations: [],
      limitations: [],
    },
  });
  await evictDurableObject(stubFor(cookie));
  const refreshed = await readView(cookie);
  expect(refreshed.chat.find(({ id }) => id === oldTurn.id)).toMatchObject({
    runId: oldAudit.audit?.runId,
    inferenceRequestId: oldTurn.inferenceRequestId,
    response: { status: "stale" },
  });
  expect(refreshed.audit?.current).toBe(false);
  vi.restoreAllMocks();
});

test("approval at the expiry boundary is rejected by the Durable Object", async () => {
  const clock = vi.spyOn(Date, "now").mockReturnValue(Date.now());
  const cookie = await create();
  const state = await audit(cookie, failing);
  const pending = await send(cookie, "exceptions", {
    revision: state.revision,
    findingId: state.audit!.report.findings[0]!.id,
    reason: "Boundary verification",
    ttlMinutes: 1,
  });
  const entry = pending.exceptions[0]!;
  clock.mockReturnValue(Date.parse(entry.expiresAt));
  await send(
    cookie,
    `exceptions/${entry.id}/decision`,
    { revision: pending.revision, decision: "approve" },
    409,
  );
  const current = await readView(cookie);
  expect(current.exceptions[0]?.status).toBe("pending");
  expect(current.effective).toEqual({ gate: "fail", covered: {} });
});
