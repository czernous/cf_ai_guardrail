export const POLICY_VERSION = "guardrail/v1";
export const RULES = {
  "package.test-script": {
    label: "Package test script",
    fix: "Add a nonblank scripts.test entry that runs your project's test suite.",
  },
  "workflow.permissions": {
    label: "Read-only workflow permissions",
    fix: "Set explicit workflow permissions to read-all, {}, or supported read/none scopes. Apply the same restriction to job overrides.",
  },
  "workflow.action-pin": {
    label: "Pin external actions",
    fix: "Use a literal, independently verified 40-character commit SHA for each external action or reusable workflow reference.",
  },
} as const;

export type Snapshot = {
  schemaVersion: 1;
  files: readonly { path: string; text: string }[];
};
export type RuleId = keyof typeof RULES;
export type Status = "pass" | "fail" | "not-applicable" | "unknown";
export type Gate = "pass" | "fail" | "incomplete";
export type Evidence = { path: string; pointer: string; detail: string };
export type Finding = {
  id: string;
  ruleId: RuleId;
  ruleVersion: 1;
  target: string;
  evidence: Evidence;
  fingerprint: string;
  status: Status;
};
export type Audit = {
  schemaVersion: 1;
  id: string;
  policyVersion: typeof POLICY_VERSION;
  snapshotDigest: string;
  findings: readonly Finding[];
  gate: Gate;
};
type ExceptionIdentity = {
  id: string;
  ruleId: RuleId;
  ruleVersion: 1;
  fingerprint: string;
  target: string;
  requestedBy: string;
  reason: string;
  expiresAt: string;
};
export type Exception = ExceptionIdentity &
  (
    | { status: "pending" }
    | {
        status: "approved" | "rejected" | "revoked";
        decidedBy: string;
        decidedAt: string;
      }
  );

export type Advice = {
  summary: string;
  recommendations: { findingId: string; advice: string }[];
  limitations: string[];
};

export const LIMITS = {
  files: 24,
  fileBytes: 16 * 1024,
  snapshotBytes: 96 * 1024,
  bodyBytes: 128 * 1024,
  pathBytes: 240,
  findings: 160,
  depth: 40,
  nodes: 2048,
  question: 400,
  reason: 320,
} as const;

export const utf8 = new TextEncoder();
export const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
export const own = (value: object, key: PropertyKey) =>
  Object.hasOwn(value, key);
export const exactKeys = (
  value: Record<string, unknown>,
  keys: readonly string[],
) =>
  Object.keys(value).length === keys.length &&
  keys.every((key) => own(value, key));
export const limitedText = (value: unknown, limit: number): value is string =>
  typeof value === "string" &&
  value.isWellFormed() &&
  value.trim().length > 0 &&
  utf8.encode(value).length <= limit;
export const order = (first: string, second: string) =>
  first < second ? -1 : first > second ? 1 : 0;
