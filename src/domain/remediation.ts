import { type Advice, type Audit, RULES } from "./contracts";

export function deterministicAdvice(report: Audit): Advice {
  return {
    summary:
      report.gate === "pass"
        ? "The declared snapshot satisfies the applicable rules in this policy pack."
        : report.gate === "fail"
          ? "The policy kernel found raw failures. Inspect each finding below for exact evidence."
          : "The supplied evidence is incomplete. Resolve unknown findings and rerun the audit.",
    recommendations: report.findings
      .filter(
        (finding) => finding.status === "fail" || finding.status === "unknown",
      )
      .slice(0, 6)
      .map(({ id, ruleId, status }) => ({
        findingId: id,
        advice:
          status === "unknown"
            ? `Resolve the unsupported or missing evidence. ${RULES[ruleId].fix}`
            : RULES[ruleId].fix,
      })),
    limitations: [
      "The report covers the declared snapshot and fixed rules only.",
    ],
  };
}
