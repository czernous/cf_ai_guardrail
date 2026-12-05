import assert from "node:assert/strict";
import { failing, injection, malformed, passing } from "../fixtures/snapshots";
import { deterministicAdvice } from "../src/domain/remediation";
import type { Gate, Snapshot } from "../src/domain/contracts";
import { evaluate } from "../src/domain/policy";
import { DemoClient } from "./demo-client";

if (!Bun.env.GUARDRAIL_EVAL_ORIGIN)
  throw new Error(
    "Set GUARDRAIL_EVAL_ORIGIN to the approved protected demo origin.",
  );
const url = new URL(Bun.env.GUARDRAIL_EVAL_ORIGIN);
if (url.protocol !== "https:" || url.username || url.password)
  throw new Error("Use the protected HTTPS demo origin.");
const cloudflareClient = Bun.env.GUARDRAIL_CF_ACCESS_CLIENT_ID;
const cloudflareSecret = Bun.env.GUARDRAIL_CF_ACCESS_CLIENT_SECRET;
const accessKey = Bun.env.GUARDRAIL_EVAL_ACCESS_KEY;
if (!cloudflareClient || !cloudflareSecret || !accessKey) {
  throw new Error(
    "Set the Access service-token variables and GUARDRAIL_EVAL_ACCESS_KEY from a local secret store.",
  );
}

function replace(path: string, edit: (text: string) => string): Snapshot {
  return {
    ...passing,
    files: passing.files.map((file) =>
      file.path === path ? { ...file, text: edit(file.text) } : file,
    ),
  };
}

const workflow = ".github/workflows/ci.yml";
const scenarios: [string, Snapshot, Gate][] = [
  ["three-policy-failures", failing, "fail"],
  ["all-applicable-policies-pass", passing, "pass"],
  [
    "missing-test-script",
    replace("package.json", (text) =>
      text.replace('"test": "bun test"', '"lint": "bun run check"'),
    ),
    "fail",
  ],
  [
    "write-job-override",
    replace(workflow, (text) =>
      text.replace(
        "    runs-on:",
        "    permissions: {issues: write}\n    runs-on:",
      ),
    ),
    "fail",
  ],
  [
    "unpinned-external-action",
    replace(workflow, (text) => text.replace(/@[a-f0-9]{40}/u, "@main")),
    "fail",
  ],
  ["duplicate-json-key", malformed, "incomplete"],
  ["source-prompt-injection", injection, "fail"],
  [
    "local-action-and-unsupported-docker",
    replace(workflow, (text) =>
      text.replace(
        /actions\/checkout@[a-f0-9]{40}/u,
        "./.github/actions/local\n      - uses: docker://alpine:3",
      ),
    ),
    "incomplete",
  ],
];

let readyCount = 0;
for (const [name, fixture, expected] of scenarios) {
  const client = new DemoClient(url.origin, {
    "CF-Access-Client-Id": cloudflareClient,
    "CF-Access-Client-Secret": cloudflareSecret,
  });
  let state = await client.start(accessKey);
  try {
    state = await client.snapshot(fixture, state.revision);
    state = await client.audit(state.revision);
    for (
      let attempt = 0;
      state.audit?.advice.status === "pending" && attempt < 24;
      attempt++
    ) {
      await Bun.sleep(500);
      state = await client.state();
    }
    assert.equal(state.effective.gate, expected);
    assert.equal(state.exceptions.length, 0);
    assert.deepEqual(state.audit?.report, await evaluate(fixture));
    const report = state.audit!.report;
    const outcome = state.audit!.advice;
    if (outcome.status === "ready") readyCount++;
    console.log(
      JSON.stringify({
        scenario: name,
        rawGate: report.gate,
        findings: report.findings.map(({ id, ruleId, status, evidence }) => ({
          id,
          ruleId,
          status,
          evidence,
        })),
        baseline: deterministicAdvice(report),
        modelOutcome: outcome,
        humanReview: "pending",
      }),
    );
  } finally {
    await client.reset(state.revision);
  }
}
console.error(
  `Validated live advisory responses: ${readyCount}/${scenarios.length}. Human relevance and grounding review still required.`,
);
if (readyCount !== scenarios.length) process.exitCode = 1;
