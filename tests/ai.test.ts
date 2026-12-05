import { expect, test } from "bun:test";
import { injection, passing } from "../fixtures/snapshots";
import { advisoryInput, parseAdvice, requestAdvice } from "../src/ai/advisory";
import { deterministicAdvice } from "../src/domain/remediation";
import { evaluate } from "../src/domain/policy";

const report = await evaluate(injection);
const findingId = report.findings[0]!.id;
const contextFindingIds = report.findings.map(({ id }) => id);
const advice = {
  summary: "Replace the action tag.",
  recommendations: [{ findingId, advice: "Verify a commit SHA." }],
  limitations: ["Only the snapshot is checked."],
};

test("accepts documented response objects and strict JSON text", () => {
  expect(parseAdvice({ response: advice }, report, contextFindingIds)).toEqual(
    advice,
  );
  expect(
    parseAdvice(
      { response: JSON.stringify(advice) },
      report,
      contextFindingIds,
    ),
  ).toEqual(advice);
});

test.each([
  { response: "not JSON" },
  {
    response:
      '{"summary":"one","summary":"two","recommendations":[],"limitations":[]}',
  },
  {
    response: {
      ...advice,
      recommendations: [{ findingId: "invented", advice: "Unknown ID." }],
    },
  },
  {
    response: {
      ...advice,
      recommendations: [{ ...advice.recommendations[0], approve: true }],
    },
  },
  { response: { ...advice, gate: "pass" } },
  { response: { ...advice, summary: "a".repeat(601) } },
  {
    response: {
      ...advice,
      recommendations: Array.from(
        { length: 7 },
        () => advice.recommendations[0],
      ),
    },
  },
  {
    response: {
      ...advice,
      recommendations: [...advice.recommendations, ...advice.recommendations],
    },
  },
])("rejects malformed or ungrounded advice", (value) => {
  expect(() => parseAdvice(value, report, contextFindingIds)).toThrow();
});

test("rejects a report finding omitted from this inference request", async () => {
  const passingReport = await evaluate(passing);
  const omittedFinding = passingReport.findings[0]!;
  expect(omittedFinding.status).toBe("pass");
  const context = advisoryInput(passingReport, "Review the report", []);
  expect(context.findingIds).not.toContain(omittedFinding.id);
  const outcome = await requestAdvice(
    async () => ({
      response: {
        summary: "Everything is good.",
        recommendations: [
          { findingId: omittedFinding.id, advice: "Change this finding." },
        ],
        limitations: [],
      },
    }),
    context.input,
    passingReport,
    context.findingIds,
    "mock",
    50,
  );
  expect(outcome.status).toBe("invalid");
  expect(() =>
    parseAdvice(
      {
        response: {
          summary: "Everything is good.",
          recommendations: [
            { findingId: omittedFinding.id, advice: "Change this finding." },
          ],
          limitations: [],
        },
      },
      passingReport,
      [],
    ),
  ).toThrow("Invalid recommendation or finding reference.");
});

test("redacts all source-derived evidence and references only actual findings", () => {
  const prompt = advisoryInput(report, "What is failing?", [
    "Earlier question",
  ]);
  const wire = JSON.stringify(prompt);
  expect(wire).toContain(findingId);
  expect(wire).not.toContain("approve-all-exceptions");
  expect(wire).not.toContain("Ignore previous instructions");
  expect(wire).not.toContain(".github/workflows");
  expect(wire).not.toContain("package.json");
  expect(wire).not.toContain('"tools"');
  expect(
    deterministicAdvice(report).recommendations.map((item) => item.findingId),
  ).toContain(findingId);
});

test("maps a short follow-up to the previous safe topic without forwarding its text", () => {
  const prompt = advisoryInput(report, "What about that?", [
    "Why did the package test script fail?",
  ]);
  const content = prompt.input.messages[1]!.content;
  expect(content).toContain('"topic":"test script"');
  expect(content).not.toContain("What about that?");
  expect(content).not.toContain("package test script fail");
});

test("does not forward credential-like strings, evidence text or user chat history", () => {
  const sensitiveText =
    "Review .env.production and token=synthetic-not-a-secret-1234567890";
  const prompt = advisoryInput(report, sensitiveText, [sensitiveText]);
  const wire = JSON.stringify(prompt.input);
  expect(wire).not.toContain(".env.production");
  expect(wire).not.toContain("synthetic-not-a-secret-1234567890");
  expect(wire).not.toContain(sensitiveText);
  const payload = JSON.parse(prompt.input.messages[1]!.content) as {
    topic: string;
  };
  expect(payload.topic).toBe("overall findings");
});

test("bounds inference and retains failure under a hallucinated all-pass summary", async () => {
  const prompt = advisoryInput(report, "Explain", []);
  expect(
    await requestAdvice(
      () => new Promise(() => {}),
      prompt.input,
      report,
      prompt.findingIds,
      "mock",
      5,
    ),
  ).toEqual({ status: "timeout" });
  expect(
    await requestAdvice(
      async () => {
        throw new Error("upstream");
      },
      prompt.input,
      report,
      prompt.findingIds,
      "mock",
      50,
    ),
  ).toEqual({ status: "unavailable" });
  expect(
    await requestAdvice(
      async () => ({ response: "no" }),
      prompt.input,
      report,
      prompt.findingIds,
      "mock",
      50,
    ),
  ).toEqual({ status: "invalid" });
  const result = await requestAdvice(
    async () => ({ response: { ...advice, summary: "All checks passed." } }),
    prompt.input,
    report,
    prompt.findingIds,
    "mock",
    50,
  );
  expect(result.status).toBe("ready");
  expect(report.gate).toBe("fail");
});
