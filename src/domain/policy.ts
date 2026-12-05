import {
  type Audit,
  type Exception,
  type Finding,
  type Gate,
  LIMITS,
  limitedText,
  order,
  own,
  POLICY_VERSION,
  record,
  type RuleId,
  type Status,
  utf8,
} from "./contracts";
import { parseSnapshot, strictJson, strictWorkflow } from "./parse";

export { parseSnapshot };

const packageRule = "package.test-script";
const permissionsRule = "workflow.permissions";
const pinRule = "workflow.action-pin";
export const workflowPath = /^\.github\/workflows\/[^/]+\.ya?ml$/u;
const scopes = new Set([
  "actions",
  "artifact-metadata",
  "attestations",
  "checks",
  "code-quality",
  "contents",
  "copilot-requests",
  "deployments",
  "discussions",
  "id-token",
  "issues",
  "models",
  "packages",
  "pages",
  "pull-requests",
  "repository-projects",
  "security-events",
  "statuses",
]);
const writeOnly = new Set(["id-token", "copilot-requests"]);
const readOnly = new Set(["models"]);
const escaped = (key: string) =>
  key.replaceAll("~", "~0").replaceAll("/", "~1");

type LocalFinding = Pick<Finding, "ruleId" | "status"> & {
  pointer: string;
  detail: string;
};
type Emit = (
  rule: RuleId,
  pointer: string,
  status: Status,
  detail: string,
) => void;

function testScript(text: string, emit: Emit) {
  let pkg: unknown;
  try {
    pkg = strictJson(text);
  } catch {
    emit(
      packageRule,
      "",
      "unknown",
      "Invalid package JSON, duplicate keys, or structure limit exceeded.",
    );
    return;
  }
  if (!record(pkg)) {
    emit(packageRule, "", "unknown", "Expected a JSON object.");
    return;
  }
  if (own(pkg, "scripts") && !record(pkg.scripts)) {
    emit(
      packageRule,
      "/scripts",
      "unknown",
      "Expected scripts to be an object.",
    );
    return;
  }
  const test =
    record(pkg.scripts) && own(pkg.scripts, "test")
      ? pkg.scripts.test
      : undefined;
  const ok = typeof test === "string" && test.trim().length > 0;
  emit(
    packageRule,
    "/scripts/test",
    ok ? "pass" : "fail",
    ok ? "Found a nonblank test script." : "Expected a nonblank test script.",
  );
}

function permissions(value: unknown, pointer: string, emit: Emit) {
  if (value === "read-all") {
    emit(permissionsRule, pointer, "pass", "Explicit read-all.");
  } else if (value === "write-all" || value === undefined) {
    emit(
      permissionsRule,
      pointer,
      "fail",
      value === undefined
        ? "Explicit top-level permissions are required."
        : "Found write-all.",
    );
  } else if (!record(value)) {
    emit(
      permissionsRule,
      pointer,
      "unknown",
      "Unsupported permissions declaration.",
    );
  } else {
    let valid = true;
    for (const [scope, access] of Object.entries(value)) {
      const at = `${pointer}/${escaped(scope)}`;
      if (
        !scopes.has(scope) ||
        (access !== "none" &&
          !(access === "read" && !writeOnly.has(scope)) &&
          !(access === "write" && !readOnly.has(scope)))
      ) {
        valid = false;
        emit(
          permissionsRule,
          at,
          "unknown",
          "Unsupported permission scope or access level.",
        );
      } else if (access === "write") {
        valid = false;
        emit(permissionsRule, at, "fail", "Found write access.");
      }
    }
    if (valid)
      emit(
        permissionsRule,
        pointer,
        "pass",
        "Explicit map grants only supported read or none access.",
      );
  }
}

const pathPart = /^[A-Za-z0-9_.-]+$/u;
const owner = /^[A-Za-z\d](?:[A-Za-z\d-]{0,37}[A-Za-z\d])?$/u;
const ref = /^[A-Za-z\d_][A-Za-z\d._/-]*$/u;

function pin(value: unknown, pointer: string, reusable: boolean, emit: Emit) {
  if (
    typeof value !== "string" ||
    !value.isWellFormed() ||
    value.length > 256 ||
    /\s|\$\{\{/u.test(value)
  ) {
    emit(
      pinRule,
      pointer,
      "unknown",
      "Expected a bounded literal uses reference.",
    );
    return;
  }
  const validPath = (parts: string[]) =>
    parts.every((part) => pathPart.test(part) && part !== "." && part !== "..");
  if (value.startsWith("./")) {
    const path = value.slice(2);
    const valid =
      validPath(path.split("/")) && (!reusable || workflowPath.test(path));
    emit(
      pinRule,
      pointer,
      valid ? "not-applicable" : "unknown",
      valid ? `Local reference ${value}.` : "Unsupported local reference.",
    );
    return;
  }
  const [location = "", revision, extra] = value.split("@");
  const [org = "", repo = "", ...path] = location.split("/");
  if (
    extra !== undefined ||
    !revision ||
    !ref.test(revision) ||
    revision.includes("..") ||
    revision.endsWith(".") ||
    revision.endsWith("/") ||
    revision.includes("//") ||
    !owner.test(org) ||
    !validPath([repo, ...path]) ||
    (reusable && !workflowPath.test(path.join("/")))
  ) {
    emit(pinRule, pointer, "unknown", "Unsupported external uses reference.");
    return;
  }
  const pinned = /^[\dA-Fa-f]{40}$/u.test(revision);
  emit(
    pinRule,
    pointer,
    pinned ? "pass" : "fail",
    `Found ${value}. ${pinned ? "Literal commit SHA." : "A literal 40-character commit SHA is required."}`,
  );
}

const workflowKeys = new Set([
  "name",
  "run-name",
  "on",
  "permissions",
  "env",
  "defaults",
  "concurrency",
  "jobs",
]);
const jobKeys = new Set([
  "name",
  "permissions",
  "needs",
  "if",
  "runs-on",
  "environment",
  "concurrency",
  "outputs",
  "env",
  "defaults",
  "steps",
  "timeout-minutes",
  "strategy",
  "continue-on-error",
  "container",
  "services",
]);
const stepKeys = new Set([
  "id",
  "if",
  "name",
  "env",
  "continue-on-error",
  "timeout-minutes",
]);
const actionStepKeys = new Set([...stepKeys, "uses", "with"]);
const runStepKeys = new Set([...stepKeys, "run", "working-directory", "shell"]);
const reusableKeys = new Set([
  "name",
  "uses",
  "with",
  "secrets",
  "strategy",
  "needs",
  "if",
  "concurrency",
  "permissions",
]);

function runnerLabel(value: unknown) {
  return limitedText(value, 240);
}

function runnerLabels(value: unknown) {
  return (
    runnerLabel(value) ||
    (Array.isArray(value) && value.length > 0 && value.every(runnerLabel))
  );
}

function validRunner(value: unknown) {
  if (runnerLabels(value)) return true;
  return (
    record(value) &&
    Object.keys(value).length > 0 &&
    Object.entries(value).every(
      ([key, field]) =>
        (key === "group" && runnerLabel(field)) ||
        (key === "labels" && runnerLabels(field)),
    )
  );
}

function workflow(text: string, emit: Emit) {
  let doc: unknown;
  try {
    doc = strictWorkflow(text);
  } catch {
    doc = undefined;
  }
  if (!record(doc)) {
    emit(
      permissionsRule,
      "",
      "unknown",
      "Invalid or unsupported workflow YAML.",
    );
    emit(pinRule, "", "unknown", "Invalid or unsupported workflow YAML.");
    return;
  }

  function unknownKeys(
    object: Record<string, unknown>,
    known: Set<string>,
    pointer: string,
  ) {
    for (const key of Object.keys(object)) {
      if (!known.has(key))
        emit(
          pinRule,
          `${pointer}/${escaped(key)}`,
          "unknown",
          "Unsupported workflow field.",
        );
    }
  }

  function checkTimeout(object: Record<string, unknown>, pointer: string) {
    if (!own(object, "timeout-minutes")) return;
    const timeout = object["timeout-minutes"];
    if (
      (typeof timeout === "number" &&
        Number.isSafeInteger(timeout) &&
        timeout > 0) ||
      (typeof timeout === "string" && /^\$\{\{.+\}\}$/su.test(timeout))
    )
      return;
    emit(
      pinRule,
      `${pointer}/timeout-minutes`,
      "unknown",
      "Expected a positive timeout or a workflow expression.",
    );
  }

  unknownKeys(doc, workflowKeys, "");
  permissions(
    own(doc, "permissions") ? doc.permissions : undefined,
    "/permissions",
    emit,
  );
  if (!record(doc.jobs) || !Object.keys(doc.jobs).length) {
    emit(pinRule, "/jobs", "unknown", "Expected a nonempty jobs map.");
    return;
  }
  for (const [id, job] of Object.entries(doc.jobs)) {
    const at = `/jobs/${escaped(id)}`;
    if (!/^[A-Za-z_][A-Za-z\d_-]*$/u.test(id) || !record(job)) {
      emit(pinRule, at, "unknown", "Unsupported job ID or job structure.");
      continue;
    }
    if (own(job, "permissions"))
      permissions(job.permissions, `${at}/permissions`, emit);
    if (own(job, "uses")) {
      unknownKeys(job, reusableKeys, at);
      if (own(job, "with") && !record(job.with)) {
        emit(
          pinRule,
          `${at}/with`,
          "unknown",
          "Expected a reusable workflow input map.",
        );
      }
      if (
        own(job, "secrets") &&
        job.secrets !== "inherit" &&
        !record(job.secrets)
      ) {
        emit(
          pinRule,
          `${at}/secrets`,
          "unknown",
          "Expected a secrets map or inherit.",
        );
      }
      pin(job.uses, `${at}/uses`, true, emit);
      continue;
    }
    unknownKeys(job, jobKeys, at);
    checkTimeout(job, at);
    if (!validRunner(job["runs-on"]))
      emit(
        pinRule,
        `${at}/runs-on`,
        "unknown",
        "Expected a supported job runner declaration.",
      );
    if (!Array.isArray(job.steps) || !job.steps.length) {
      emit(
        pinRule,
        `${at}/steps`,
        "unknown",
        "Expected a nonempty steps list.",
      );
      continue;
    }
    job.steps.forEach((step: unknown, index: number) => {
      const stepAt = `${at}/steps/${index}`;
      if (!record(step) || own(step, "uses") === own(step, "run")) {
        emit(
          pinRule,
          stepAt,
          "unknown",
          "Expected a step with either uses or run.",
        );
        return;
      }
      checkTimeout(step, stepAt);
      if (own(step, "uses")) {
        unknownKeys(step, actionStepKeys, stepAt);
        if (own(step, "with") && !record(step.with)) {
          emit(
            pinRule,
            `${stepAt}/with`,
            "unknown",
            "Expected an action input map.",
          );
        }
        pin(step.uses, `${stepAt}/uses`, false, emit);
      } else if (typeof step.run === "string" && step.run.trim()) {
        unknownKeys(step, runStepKeys, stepAt);
        emit(
          pinRule,
          `${stepAt}/run`,
          "not-applicable",
          "Run step has no external uses reference.",
        );
      } else {
        emit(
          pinRule,
          `${stepAt}/run`,
          "unknown",
          "Expected nonblank run text.",
        );
      }
    });
  }
}

async function sha256(text: string) {
  const digest = await crypto.subtle.digest("SHA-256", utf8.encode(text));
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

export function effectiveGate(
  findings: readonly Finding[],
  exceptions: readonly Exception[],
  now: number,
): { gate: Gate; covered: Record<string, string> } {
  const covered: Record<string, string> = {};
  let fail = false;
  let unknown = false;
  for (const finding of findings) {
    if (finding.status === "unknown") unknown = true;
    if (finding.status !== "fail") continue;
    const matching = exceptions.find(
      (item) =>
        item.status === "approved" &&
        item.ruleId === finding.ruleId &&
        item.ruleVersion === finding.ruleVersion &&
        item.fingerprint === finding.fingerprint &&
        now < Date.parse(item.expiresAt),
    );
    if (matching) covered[finding.id] = matching.id;
    else fail = true;
  }
  return {
    gate: fail ? "fail" : unknown || !findings.length ? "incomplete" : "pass",
    covered,
  };
}

export async function evaluate(input: unknown): Promise<Audit> {
  const { files } = parseSnapshot(input);
  const snapshotDigest = await sha256(
    JSON.stringify(files.map(({ path, text }) => [path, text])),
  );
  const findings: Finding[] = [];
  let exceeded = false;
  async function add(path: string, text: string, check: (emit: Emit) => void) {
    const local: LocalFinding[] = [];
    check((ruleId, pointer, status, detail) => {
      if (findings.length + local.length >= LIMITS.findings) {
        exceeded = true;
        return;
      }
      local.push({ ruleId, pointer, status, detail });
    });
    const digest = await sha256(text);
    findings.push(
      ...(await Promise.all(
        local.map(
          async ({ ruleId, pointer, status, detail }): Promise<Finding> => {
            const target = `${path}#${pointer}`;
            const fingerprint = await sha256(
              JSON.stringify([ruleId, 1, path, pointer, digest]),
            );
            return {
              id: fingerprint,
              ruleId,
              ruleVersion: 1,
              target,
              evidence: { path, pointer, detail },
              fingerprint,
              status,
            };
          },
        ),
      )),
    );
  }
  const workflows = files.filter((file) => workflowPath.test(file.path));
  const pkg = files.find((file) => file.path === "package.json");
  if (!pkg)
    await add("package.json", "", (emit) =>
      emit(packageRule, "", "unknown", "Required package.json is absent."),
    );
  else await add(pkg.path, pkg.text, (emit) => testScript(pkg.text, emit));
  if (!workflows.length) {
    await add(".github/workflows", "", (emit) => {
      emit(
        permissionsRule,
        "",
        "unknown",
        "At least one workflow file is required.",
      );
      emit(pinRule, "", "unknown", "At least one workflow file is required.");
    });
  }
  for (const file of workflows)
    await add(file.path, file.text, (emit) => workflow(file.text, emit));
  if (exceeded) {
    const fingerprint = await sha256(
      JSON.stringify([pinRule, 1, snapshotDigest, "findings-limit"]),
    );
    findings.push({
      id: fingerprint,
      ruleId: pinRule,
      ruleVersion: 1,
      target: "report#limit",
      fingerprint,
      status: "unknown",
      evidence: {
        path: ".github/workflows",
        pointer: "",
        detail: "Finding budget exceeded. Reduce the input to continue.",
      },
    });
  }
  findings.sort(
    (a, b) =>
      order(a.evidence.path, b.evidence.path) ||
      order(a.evidence.pointer, b.evidence.pointer) ||
      order(a.ruleId, b.ruleId),
  );
  return {
    schemaVersion: 1,
    id: `${POLICY_VERSION}:${snapshotDigest}`,
    policyVersion: POLICY_VERSION,
    snapshotDigest,
    findings,
    gate: effectiveGate(findings, [], 0).gate,
  };
}
