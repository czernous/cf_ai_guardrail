import {
  type Advice,
  type Audit,
  type Exception,
  exactKeys,
  type Gate,
  LIMITS,
  limitedText,
  record,
  type Snapshot,
} from "./domain/contracts";
import { InputError, parseSnapshot } from "./domain/parse";

export const AUDIT_COMMAND = "Audit this repository";
export const MAX_TTL_MINUTES = 7 * 24 * 60;
export const SESSION_TTL = 8 * 24 * 60 * 60 * 1000;

export type Decision = "approve" | "reject" | "revoke";
export type Mutation = { revision: string } & (
  | { kind: "snapshot"; snapshot: Snapshot }
  | { kind: "audit" }
  | { kind: "chat"; question: string }
  | { kind: "exception"; findingId: string; reason: string; ttlMinutes: number }
  | { kind: "decision"; id: string; decision: Decision }
  | { kind: "reset" }
);
export type Route =
  | {
      kind:
        | "initialize"
        | "state"
        | "snapshot"
        | "audit"
        | "chat"
        | "exception"
        | "reset";
    }
  | { kind: "decision"; id: string };

export const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const findingPattern = /^[0-9a-f]{64}$/u;
const revisionPattern = /^[0-9a-f]{64}:(?:0|[1-9][0-9]{0,14})$/u;

export function apiRoute(path: string): Route | undefined {
  switch (path) {
    case "/api/session":
      return { kind: "initialize" };
    case "/api/state":
      return { kind: "state" };
    case "/api/snapshot":
      return { kind: "snapshot" };
    case "/api/audit":
      return { kind: "audit" };
    case "/api/chat":
      return { kind: "chat" };
    case "/api/exceptions":
      return { kind: "exception" };
    case "/api/reset":
      return { kind: "reset" };
    default: {
      const id = /^\/api\/exceptions\/([^/]+)\/decision$/u.exec(path)?.[1];
      return id && uuidPattern.test(id) ? { kind: "decision", id } : undefined;
    }
  }
}

export function mutation(
  route: Exclude<Route, { kind: "initialize" | "state" }>,
  data: unknown,
): Mutation {
  if (
    !record(data) ||
    typeof data.revision !== "string" ||
    !revisionPattern.test(data.revision)
  ) {
    throw new InputError("The current session revision is required.");
  }
  const { revision } = data;
  switch (route.kind) {
    case "snapshot":
      if (exactKeys(data, ["revision", "snapshot"]))
        return {
          kind: "snapshot",
          revision,
          snapshot: parseSnapshot(data.snapshot),
        };
      break;
    case "audit":
      if (exactKeys(data, ["revision"])) return { kind: "audit", revision };
      break;
    case "chat":
      if (
        exactKeys(data, ["revision", "question"]) &&
        limitedText(data.question, LIMITS.question)
      ) {
        const question = data.question.trim();
        return question.toLowerCase() === AUDIT_COMMAND.toLowerCase()
          ? { kind: "audit", revision }
          : { kind: "chat", revision, question };
      }
      break;
    case "exception":
      if (
        exactKeys(data, ["revision", "findingId", "reason", "ttlMinutes"]) &&
        typeof data.findingId === "string" &&
        findingPattern.test(data.findingId) &&
        limitedText(data.reason, LIMITS.reason) &&
        typeof data.ttlMinutes === "number" &&
        Number.isInteger(data.ttlMinutes) &&
        data.ttlMinutes >= 1 &&
        data.ttlMinutes <= MAX_TTL_MINUTES
      ) {
        return {
          kind: "exception",
          revision,
          findingId: data.findingId,
          reason: data.reason.trim(),
          ttlMinutes: data.ttlMinutes,
        };
      }
      break;
    case "decision":
      if (
        exactKeys(data, ["revision", "decision"]) &&
        (data.decision === "approve" ||
          data.decision === "reject" ||
          data.decision === "revoke")
      ) {
        return {
          kind: "decision",
          revision,
          id: route.id,
          decision: data.decision,
        };
      }
      break;
    case "reset":
      if (exactKeys(data, ["revision", "confirm"]) && data.confirm === true)
        return { kind: "reset", revision };
  }
  throw new InputError("Invalid command fields or values.");
}

export type AdviceStatus =
  | {
      status:
        | "off"
        | "pending"
        | "busy"
        | "quota"
        | "timeout"
        | "invalid"
        | "unavailable";
    }
  | {
      status: "ready";
      advice: Advice;
      model: string;
      usage?: { inputTokens: number; outputTokens: number };
    };

export type AssistantResponse = {
  status:
    | "template"
    | "pending"
    | "busy"
    | "quota"
    | "timeout"
    | "invalid"
    | "unavailable"
    | "stale"
    | "ready";
  advice: Advice;
  model?: string;
  usage?: { inputTokens: number; outputTokens: number };
};

export type ChatTurn = {
  id: string;
  kind: "audit" | "question";
  text: string;
  at: string;
  runId: string | null;
  snapshotVersion: number | null;
  inferenceRequestId: string | null;
  response: AssistantResponse;
};

export type SessionView = {
  schemaVersion: 1;
  revision: string;
  snapshotVersion: number;
  snapshot: Snapshot | null;
  audit: {
    runId: string;
    report: Audit;
    auditedAt: string;
    snapshotVersion: number;
    current: boolean;
    advice: AdviceStatus;
  } | null;
  effective: { gate: Gate; covered: Record<string, string> };
  exceptions: Exception[];
  chat: ChatTurn[];
  events: {
    kind: string;
    at: string;
    actor: string;
    reference: string | null;
    durationMs: number | null;
  }[];
  counts: { audits: number; modelCalls: number };
  expiresAt: string;
};

export type ApiError = { error: string };
export type Reply =
  | { status: 200 | 201; body: SessionView }
  | { status: 200; body: { reset: true } }
  | { status: 401 | 409 | 429 | 503; body: ApiError };
