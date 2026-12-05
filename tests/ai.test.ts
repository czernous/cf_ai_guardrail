import { expect, test } from "bun:test";
import { injection } from "../fixtures/snapshots";
import { advisoryInput, parseAdvice, requestAdvice } from "../src/ai/advisory";
import { deterministicAdvice } from "../src/domain/remediation";
import { evaluate } from "../src/domain/policy";

const report = await evaluate(injection);
const findingId = report.findings[0]!.id;
const advice = {
  summary: "Replace the action tag.",
  recommendations: [{ findingId, advice: "Verify a commit SHA." }],
  limitations: ["Only the snapshot is checked."],
};

test("accepts documented response objects and strict JSON text", () => {
  expect(parseAdvice({ response: advice }, report)).toEqual(advice);
  expect(parseAdvice({ response: JSON.stringify(advice) }, report)).toEqual(
    advice,
  );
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
  expect(() => parseAdvice(value, report)).toThrow();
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

test("bounds inference and retains failure under a hallucinated all-pass summary", async () => {
  const prompt = advisoryInput(report, "Explain", []);
  expect(
    await requestAdvice(() => new Promise(() => {}), prompt, report, "mock", 5),
  ).toEqual({ status: "timeout" });
  expect(
    await requestAdvice(
      async () => {
        throw new Error("upstream");
      },
      prompt,
      report,
      "mock",
      50,
    ),
  ).toEqual({ status: "unavailable" });
  expect(
    await requestAdvice(
      async () => ({ response: "no" }),
      prompt,
      report,
      "mock",
      50,
    ),
  ).toEqual({ status: "invalid" });
  const result = await requestAdvice(
    async () => ({ response: { ...advice, summary: "All checks passed." } }),
    prompt,
    report,
    "mock",
    50,
  );
  expect(result.status).toBe("ready");
  expect(report.gate).toBe("fail");
});
