import { describe, expect, test } from "bun:test";
import { evaluate, effectiveGate, parseSnapshot } from "../src/domain/policy";
import { failing, passing } from "../fixtures/snapshots";
import type { Exception, Snapshot } from "../src/domain/contracts";

const workflowPath = ".github/workflows/ci.yml";
const workflow = passing.files.find((file) => file.path === workflowPath)!.text;
const repo = (
  yaml: string,
  pkg = '{"scripts":{"test":"bun test"}}',
): Snapshot => ({
  schemaVersion: 1,
  files: [
    { path: workflowPath, text: yaml },
    { path: "package.json", text: pkg },
  ],
});

describe("policy v1", () => {
  test("fixture findings have exact independent evidence", async () => {
    const audit = await evaluate(failing);
    expect(audit.gate).toBe("fail");
    expect(
      audit.findings.map(({ ruleId, status, evidence }) => [
        ruleId,
        status,
        evidence.pointer,
      ]),
    ).toEqual([
      ["workflow.action-pin", "fail", "/jobs/check/steps/0/uses"],
      ["workflow.permissions", "fail", "/permissions/contents"],
      ["package.test-script", "fail", "/scripts/test"],
    ]);
    expect(audit.findings[0]?.evidence.detail).toContain("@v4");
    expect((await evaluate(passing)).gate).toBe("pass");
  });

  test.each([
    ["package.test-script", workflow, '{"scripts":{"test":"  "}}'],
    [
      "workflow.permissions",
      workflow.replace("contents: read", "issues: write"),
      undefined,
    ],
    [
      "workflow.action-pin",
      workflow.replace(/@[a-f0-9]{40}/, "@main"),
      undefined,
    ],
  ] as const)("fails %s independently", async (rule, yaml, pkg) => {
    const report = await evaluate(repo(yaml, pkg));
    expect(
      report.findings
        .filter((finding) => finding.status === "fail")
        .map((finding) => finding.ruleId),
    ).toEqual([rule]);
  });

  test.each([
    `${workflow.replace("jobs:", "jobs: &jobs")}other: *jobs\n`,
    workflow.replace("contents: read", "contents: !!str read"),
    workflow.replace("contents: read", "<<: {contents: read}"),
    workflow.replace("contents: read", "contents: read\n  contents: write"),
    `${workflow}---\n{}`,
    `%YAML 1.1\n---\n${workflow}`,
    `${workflow}env: ${"[".repeat(80)}x${"]".repeat(80)}`,
  ])("rejects unsupported YAML before rule evaluation", async (yaml) => {
    const report = await evaluate(repo(yaml));
    expect(report.gate).toBe("incomplete");
    expect(
      report.findings
        .filter(({ ruleId }) => ruleId.startsWith("workflow."))
        .map(({ status, evidence }) => [status, evidence.pointer]),
    ).toEqual([
      ["unknown", ""],
      ["unknown", ""],
    ]);
  });

  test.each([
    "permissions: read-all\njobs: {x: {runs-on: linux, steps: {uses: actions/checkout@v4}}}",
    "permissions: read-all\njobs: {x: {runs-on: linux, steps: []}}",
    "permissions: {unrecognized: read}\njobs: {x: {runs-on: linux, steps: [{run: test}]}}",
    "permissions: read-all\njobs: {x: {runs-on: linux, steps: [{name: empty}]}}",
  ])("marks unsupported workflow shapes incomplete", async (yaml) => {
    expect((await evaluate(repo(yaml))).gate).toBe("incomplete");
  });

  test.each([
    '{"scripts":{"test":"yes","test":"also"}}',
    '{"scripts":{"test":"yes","te\\u0073t":"also"}}',
    '{"scripts":{"test":"yes"},}',
    '{"scripts": null}',
    '{"scripts":{"test":"yes"}} /*comment*/',
  ])("marks invalid JSON incomplete", async (pkg) => {
    expect((await evaluate(repo(workflow, pkg))).gate).toBe("incomplete");
  });

  test("classifies job overrides, reusable workflow targets, local and unsupported uses", async () => {
    const report = await evaluate(
      repo(`permissions: {}
jobs:
  override:
    runs-on: linux
    permissions: {contents: write, issues: write}
    steps:
      - uses: ./local/action
      - uses: docker://example/action
      - uses: '${"$"}{{ inputs.ref }}'
      - uses: bad@0000000000000000000000000000000000000000
  reusable:
    uses: owner/repo/.github/workflows/shared.yml@main
`),
    );
    const results = Object.fromEntries(
      report.findings.map((finding) => [
        finding.evidence.pointer,
        finding.status,
      ]),
    );
    expect(results).toMatchObject({
      "/jobs/override/permissions/contents": "fail",
      "/jobs/override/permissions/issues": "fail",
      "/jobs/override/steps/0/uses": "not-applicable",
      "/jobs/override/steps/1/uses": "unknown",
      "/jobs/override/steps/2/uses": "unknown",
      "/jobs/override/steps/3/uses": "unknown",
      "/jobs/reusable/uses": "fail",
    });
    expect(report.gate).toBe("fail");
  });

  test("gate requires both supported inputs and is independent of file ordering", async () => {
    expect((await evaluate({ schemaVersion: 1, files: [] })).gate).toBe(
      "incomplete",
    );
    expect(
      (await evaluate({ schemaVersion: 1, files: passing.files.slice(0, 1) }))
        .gate,
    ).toBe("incomplete");
    expect(
      await evaluate({ schemaVersion: 1, files: [...passing.files].reverse() }),
    ).toEqual(await evaluate(passing));
  });

  test("rejects noncanonical paths, duplicate paths and budgets in UTF-8 bytes", () => {
    for (const path of [
      "../x",
      "/x",
      "a\\b",
      "a//b",
      "a/./b",
      "a/..",
      "bad\u0001",
      "",
      "e\u0301",
    ]) {
      expect(() =>
        parseSnapshot({ schemaVersion: 1, files: [{ path, text: "" }] }),
      ).toThrow();
    }
    expect(() =>
      parseSnapshot({
        schemaVersion: 1,
        files: [passing.files[0], passing.files[0]],
      }),
    ).toThrow();
    expect(() =>
      parseSnapshot({
        schemaVersion: 1,
        files: [{ path: "x", text: "é".repeat(8193) }],
      }),
    ).toThrow();
    expect(() =>
      parseSnapshot({
        schemaVersion: 1,
        files: Array.from({ length: 7 }, (_, i) => ({
          path: `f${i}`,
          text: "x".repeat(16 * 1024),
        })),
      }),
    ).toThrow();
    expect(() =>
      parseSnapshot({
        schemaVersion: 1,
        files: Array.from({ length: 25 }, (_, i) => ({
          path: `f${i}`,
          text: "",
        })),
      }),
    ).toThrow();
  });

  test("only active, exact exceptions cover failures and expiry is exclusive", async () => {
    const report = await evaluate(repo(workflow, "{}"));
    const item = report.findings.find((finding) => finding.status === "fail")!;
    const expiresAt = "2026-12-05T10:00:00.000Z";
    const entry = {
      id: "x",
      ruleId: item.ruleId,
      ruleVersion: 1,
      fingerprint: item.fingerprint,
      target: item.target,
      reason: "temporary",
      expiresAt,
      requestedBy: "operator",
    } as const;
    const approved: Exception = {
      ...entry,
      status: "approved",
      decidedAt: "2026-12-05T09:00:00.000Z",
      decidedBy: "operator",
    };
    const cutoff = Date.parse(expiresAt);
    expect(effectiveGate(report.findings, [approved], cutoff - 1).gate).toBe(
      "pass",
    );
    expect(effectiveGate(report.findings, [approved], cutoff).gate).toBe(
      "fail",
    );
    expect(
      effectiveGate(
        report.findings,
        [{ ...entry, status: "pending" }],
        cutoff - 1,
      ).gate,
    ).toBe("fail");
    expect(
      effectiveGate(
        report.findings,
        [{ ...approved, status: "revoked" }],
        cutoff - 1,
      ).gate,
    ).toBe("fail");
    expect(
      effectiveGate(
        report.findings,
        [{ ...approved, ruleVersion: 2 as 1 }],
        cutoff - 1,
      ).gate,
    ).toBe("fail");
    expect(
      effectiveGate(
        (await evaluate(repo(workflow, "{ }"))).findings,
        [approved],
        cutoff - 1,
      ).gate,
    ).toBe("fail");
    expect(
      effectiveGate(
        (await evaluate(repo(workflow, "{"))).findings,
        [approved],
        cutoff - 1,
      ).gate,
    ).toBe("incomplete");
    expect(item.status).toBe("fail");
  });
});

test("invalid job and step forms cannot establish compliance", async () => {
  const reusable =
    "owner/repo/.github/workflows/shared.yml@0123456789abcdef0123456789abcdef01234567";
  for (const yaml of [
    "permissions: read-all\njobs: {x: {steps: [{run: test}]}}",
    "permissions: read-all\njobs: {x: {runs-on: {}, steps: [{run: test}]}}",
    `permissions: read-all\njobs: {x: {uses: ${reusable}, env: {GATE: pass}}}`,
    workflow.replace("      - uses:", "      - shell: bash\n        uses:"),
    `%TAG !x! tag:example.invalid,2026:\n---\n${workflow}`,
    `\uFEFF%YAML 1.1\n---\n${workflow.replace("on:", '"on":')}`,
    workflow.replace("    runs-on:", "    secrets: inherit\n    runs-on:"),
    workflow.replace("    runs-on:", "    with: {demo: true}\n    runs-on:"),
    "permissions: read-all\njobs: {x: {runs-on: linux, steps: [{run: test, with: {demo: true}}]}}",
    "permissions: read-all\njobs: {x: {runs-on: linux, steps: [{run: test, timeout-minutes: []}]}}",
  ]) {
    expect((await evaluate(repo(yaml))).gate).toBe("incomplete");
  }
});

test("findings beyond the report budget cannot silently produce a pass", async () => {
  const yaml = `permissions: {}\njobs:\n  check:\n    runs-on: linux\n    steps:\n${"      - run: test\n".repeat(200)}`;
  const report = await evaluate(repo(yaml));
  expect(report.gate).toBe("incomplete");
  expect(report.findings).toHaveLength(161);
  expect(
    report.findings.some(
      ({ target, status }) => target === "report#limit" && status === "unknown",
    ),
  ).toBe(true);
});
