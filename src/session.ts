import { DurableObject } from "cloudflare:workers";
import {
  ADVICE_DEADLINE,
  advisoryInput,
  DEFAULT_MODEL,
  requestAdvice,
} from "./ai/advisory";
import type { Audit, Exception, Finding, Snapshot } from "./domain/contracts";
import { effectiveGate, evaluate } from "./domain/policy";
import { deterministicAdvice } from "./domain/remediation";
import {
  type AdviceStatus,
  type AssistantResponse,
  AUDIT_COMMAND,
  type Mutation,
  type Reply,
  SESSION_TTL,
  type SessionView,
} from "./protocol";
import type { Bindings } from "./worker";

export const STORAGE_LIMITS = {
  audits: 6,
  chat: 20,
  exceptions: 24,
  events: 32,
  mutationsPerMinute: 40,
  modelPerSession: 8,
};
const actor = "demo-operator";
const minute = 60_000;
const day = 24 * 60 * minute;
const iso = (time: number) => new Date(time).toISOString();

type Meta = {
  credential: ArrayBuffer;
  expires_at: number;
  revision: number;
  snapshot_version: number;
  rate_window: number;
  rate_count: number;
  model_calls: number;
};
type AuditRow = {
  run_id: string;
  snapshot_version: number;
  report: string;
  created_at: number;
  advice: string;
  advice_started_at: number;
  ticket: string | null;
};
type ModelWork = {
  runId: string;
  turnId: string;
  requestId: string;
  snapshotVersion: number;
  kind: "audit" | "question";
  report: Audit;
  fallback: AssistantResponse["advice"];
  question: string;
  history: string[];
};
const problem = (status: 401 | 409 | 429 | 503, error: string): Reply => ({
  status,
  body: { error },
});
const asJson = <T>(value: string): T => JSON.parse(value) as T;
const credentialDigest = (proof: string) =>
  crypto.subtle.digest("SHA-256", new TextEncoder().encode(proof));
const matches = (item: Exception, finding: Finding) =>
  finding.status === "fail" &&
  item.ruleId === finding.ruleId &&
  item.ruleVersion === finding.ruleVersion &&
  item.fingerprint === finding.fingerprint;

export class GuardrailBudget extends DurableObject<Bindings> {
  reserve(kind: "session" | "model") {
    const sql = this.ctx.storage.sql;
    const bucket = Math.floor(Date.now() / day);
    const max = kind === "session" ? 240 : 60;
    return this.ctx.storage.transactionSync(() => {
      sql.exec(
        "CREATE TABLE IF NOT EXISTS quota (kind TEXT PRIMARY KEY, bucket INTEGER NOT NULL, used INTEGER NOT NULL)",
      );
      const count =
        sql
          .exec<{ used: number }>(
            "SELECT used FROM quota WHERE kind = ? AND bucket = ?",
            kind,
            bucket,
          )
          .toArray()[0]?.used ?? 0;
      if (count >= max) return false;
      sql.exec(
        "INSERT OR REPLACE INTO quota VALUES (?, ?, ?)",
        kind,
        bucket,
        count + 1,
      );
      return true;
    });
  }
}

export class GuardrailSession extends DurableObject<Bindings> {
  #modelInFlight = false;

  constructor(ctx: DurableObjectState, env: Bindings) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      if (this.#meta()) this.#migrateChat();
    });
  }

  get #sql() {
    return this.ctx.storage.sql;
  }

  #initializeSchema() {
    this.#sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        version INTEGER NOT NULL CHECK (version = 1),
        credential BLOB NOT NULL, expires_at INTEGER NOT NULL, revision INTEGER NOT NULL,
        snapshot_version INTEGER NOT NULL, rate_window INTEGER NOT NULL, rate_count INTEGER NOT NULL, model_calls INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS snapshot (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), document TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS audits (
        seq INTEGER PRIMARY KEY, run_id TEXT NOT NULL UNIQUE, snapshot_version INTEGER NOT NULL,
        report TEXT NOT NULL, created_at INTEGER NOT NULL, advice TEXT NOT NULL,
        advice_started_at INTEGER NOT NULL, ticket TEXT
      );
      CREATE TABLE IF NOT EXISTS chat (
        seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, text TEXT NOT NULL, at INTEGER NOT NULL,
        id TEXT, run_id TEXT, snapshot_version INTEGER, inference_request_id TEXT, response TEXT
      );
      CREATE TABLE IF NOT EXISTS exceptions (seq INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, document TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS events (
        seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, at INTEGER NOT NULL, actor TEXT NOT NULL,
        reference TEXT, duration_ms INTEGER
      );
    `);
    this.#migrateChat();
  }

  #migrateChat() {
    const columns = new Set(
      this.#sql
        .exec<{ name: string }>("PRAGMA table_info(chat)")
        .toArray()
        .map(({ name }) => name),
    );
    const additions = [
      ["id", "TEXT"],
      ["run_id", "TEXT"],
      ["snapshot_version", "INTEGER"],
      ["inference_request_id", "TEXT"],
      ["response", "TEXT"],
    ] as const;
    for (const [name, type] of additions) {
      if (!columns.has(name))
        this.#sql.exec(`ALTER TABLE chat ADD COLUMN ${name} ${type}`);
    }
    this.#sql.exec("UPDATE chat SET id = 'legacy-' || seq WHERE id IS NULL");
    this.#sql.exec(
      "CREATE UNIQUE INDEX IF NOT EXISTS chat_turn_id ON chat(id)",
    );
    this.#sql.exec(
      "UPDATE chat SET response = ? WHERE response IS NULL",
      JSON.stringify({
        status: "stale",
        advice: {
          summary: "This saved message predates per-question advice records.",
          recommendations: [],
          limitations: ["No assistant response was stored for this message."],
        },
      }),
    );
  }

  #meta(): Meta | undefined {
    // Unissued ids do not create session tables or rows.
    if (
      !this.#sql
        .exec(
          "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
        )
        .toArray().length
    )
      return;
    return this.#sql
      .exec<Meta>("SELECT * FROM meta WHERE singleton = 1")
      .toArray()[0];
  }

  #authorized(proof: ArrayBuffer, now: number) {
    const meta = this.#meta();
    return meta &&
      now < meta.expires_at &&
      crypto.subtle.timingSafeEqual(proof, meta.credential)
      ? meta
      : undefined;
  }

  async initialize(proof: string): Promise<Reply> {
    const digest = await credentialDigest(proof);
    const now = Date.now();
    await this.ctx.blockConcurrencyWhile(async () => {
      if (this.#meta()) return;
      await this.ctx.storage.setAlarm(now + SESSION_TTL);
      this.ctx.storage.transactionSync(() => {
        this.#initializeSchema();
        this.#sql.exec(
          "INSERT INTO meta VALUES (1, 1, ?, ?, 0, 0, 0, 0, 0)",
          digest,
          now + SESSION_TTL,
        );
        this.#event("session.created", now);
      });
    });
    const meta = this.#authorized(digest, now);
    return meta
      ? { status: 201, body: this.#view(meta, now) }
      : problem(409, "Session already exists.");
  }

  async state(proof: string): Promise<Reply> {
    const digest = await credentialDigest(proof);
    const now = Date.now();
    const meta = this.#authorized(digest, now);
    return meta
      ? { status: 200, body: this.#view(meta, now) }
      : problem(401, "Session is invalid or expired.");
  }

  #snapshot() {
    const row = this.#sql
      .exec<{ document: string }>(
        "SELECT document FROM snapshot WHERE singleton = 1",
      )
      .toArray()[0];
    return row ? asJson<Snapshot>(row.document) : null;
  }

  #latest() {
    return this.#sql
      .exec<AuditRow>("SELECT * FROM audits ORDER BY seq DESC LIMIT 1")
      .toArray()[0];
  }

  #exceptions() {
    return this.#sql
      .exec<{ document: string }>(
        "SELECT document FROM exceptions ORDER BY seq DESC",
      )
      .toArray()
      .map(({ document }) => asJson<Exception>(document));
  }

  #chat() {
    return this.#sql
      .exec<{
        id: string;
        text: string;
        kind: "audit" | "question";
        at: number;
        run_id: string | null;
        snapshot_version: number | null;
        inference_request_id: string | null;
        response: string;
      }>(
        "SELECT id, text, kind, at, run_id, snapshot_version, inference_request_id, response FROM chat ORDER BY seq",
      )
      .toArray()
      .map((message) => ({
        id: message.id,
        text: message.text,
        kind: message.kind,
        at: iso(message.at),
        runId: message.run_id,
        snapshotVersion: message.snapshot_version,
        inferenceRequestId: message.inference_request_id,
        response: asJson<AssistantResponse>(message.response),
      }));
  }

  #event(
    kind: string,
    at: number,
    reference: string | null = null,
    durationMs: number | null = null,
    by = actor,
  ) {
    this.#sql.exec(
      "INSERT INTO events(kind, at, actor, reference, duration_ms) VALUES (?, ?, ?, ?, ?)",
      kind,
      at,
      by,
      reference,
      durationMs,
    );
    this.#sql.exec(
      "DELETE FROM events WHERE seq IN (SELECT seq FROM events ORDER BY seq DESC LIMIT -1 OFFSET ?)",
      STORAGE_LIMITS.events,
    );
  }

  #addChat(
    kind: "audit" | "question",
    text: string,
    runId: string,
    snapshotVersion: number,
    report: Audit,
    now: number,
  ) {
    const id = crypto.randomUUID();
    const response: AssistantResponse = {
      status: "template",
      advice: deterministicAdvice(report),
    };
    this.#sql.exec(
      "INSERT INTO chat(kind, text, at, id, run_id, snapshot_version, inference_request_id, response) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
      kind,
      text,
      now,
      id,
      runId,
      snapshotVersion,
      JSON.stringify(response),
    );
    this.#sql.exec(
      "DELETE FROM chat WHERE seq IN (SELECT seq FROM chat ORDER BY seq DESC LIMIT -1 OFFSET ?)",
      STORAGE_LIMITS.chat,
    );
    return id;
  }

  #setTurnResponse(id: string, response: AssistantResponse) {
    this.#sql.exec(
      "UPDATE chat SET response = ? WHERE id = ?",
      JSON.stringify(response),
      id,
    );
  }

  #markPendingStale() {
    for (const turn of this.#chat()) {
      if (turn.response.status === "pending") {
        this.#setTurnResponse(turn.id, {
          ...turn.response,
          status: "stale",
        });
      }
    }
  }

  #view(meta: Meta, now: number): SessionView {
    const row = this.#latest();
    const current = row?.snapshot_version === meta.snapshot_version;
    const exceptions = this.#exceptions();
    const report = row ? asJson<Audit>(row.report) : null;
    let advice = row ? asJson<AdviceStatus>(row.advice) : null;
    if (
      row &&
      advice?.status === "pending" &&
      now - row.advice_started_at > ADVICE_DEADLINE + 2000
    ) {
      advice = { status: "timeout" };
    }
    return {
      schemaVersion: 1,
      revision: this.#revision(meta),
      snapshotVersion: meta.snapshot_version,
      snapshot: this.#snapshot(),
      audit:
        row && advice && report
          ? {
              runId: row.run_id,
              report,
              auditedAt: iso(row.created_at),
              snapshotVersion: row.snapshot_version,
              current,
              advice,
            }
          : null,
      effective:
        current && report
          ? effectiveGate(report.findings, exceptions, now)
          : { gate: "incomplete", covered: {} },
      exceptions,
      chat: this.#chat(),
      events: this.#sql
        .exec<{
          kind: string;
          at: number;
          actor: string;
          reference: string | null;
          duration_ms: number | null;
        }>(
          "SELECT kind, at, actor, reference, duration_ms FROM events ORDER BY seq DESC",
        )
        .toArray()
        .map(({ duration_ms, at, ...event }) => ({
          ...event,
          at: iso(at),
          durationMs: duration_ms,
        })),
      counts: {
        audits: this.#sql
          .exec<{ count: number }>("SELECT count(*) AS count FROM audits")
          .one().count,
        modelCalls: meta.model_calls,
      },
      expiresAt: iso(meta.expires_at),
    };
  }

  #consumeRate(meta: Meta, now: number) {
    const window = Math.floor(now / minute);
    const count = window === meta.rate_window ? meta.rate_count : 0;
    if (count >= STORAGE_LIMITS.mutationsPerMinute) return false;
    this.#sql.exec(
      "UPDATE meta SET rate_window = ?, rate_count = ? WHERE singleton = 1",
      window,
      count + 1,
    );
    return true;
  }

  #revision(meta: Meta) {
    return `${this.ctx.id.toString()}:${meta.revision}`;
  }

  #conflict(message: string, time: number) {
    this.#event("command.conflict", time);
    return problem(409, message);
  }

  #purge() {
    if (!this.#meta()) return;
    this.ctx.storage.transactionSync(() => {
      this.#sql.exec(
        "DELETE FROM snapshot; DELETE FROM audits; DELETE FROM chat; DELETE FROM exceptions; DELETE FROM events; DELETE FROM meta;",
      );
    });
  }

  async alarm() {
    this.#purge();
  }

  async apply(proof: string, change: Mutation): Promise<Reply> {
    const digest = await credentialDigest(proof);
    const started = Date.now();
    const original = this.#authorized(digest, started);
    if (!original) return problem(401, "Session is invalid or expired.");
    if (
      !this.ctx.storage.transactionSync(() =>
        this.#consumeRate(original, started),
      )
    ) {
      return problem(
        429,
        "Session mutation rate limit reached. Try again in the next minute.",
      );
    }
    if (this.#revision(original) !== change.revision)
      return this.#conflict("Session changed. Refresh and retry.", started);
    let evaluated: Audit | undefined;
    if (change.kind === "audit") {
      const snapshot = this.#snapshot();
      if (!snapshot)
        return this.#conflict("Load a snapshot before auditing.", started);
      evaluated = await evaluate(snapshot);
    }

    let work: ModelWork | undefined;
    const result = this.ctx.storage.transactionSync((): Reply => {
      const now = Date.now();
      const meta = this.#authorized(digest, now);
      if (!meta) return problem(401, "Session is invalid or expired.");
      if (this.#revision(meta) !== change.revision)
        return this.#conflict("Session changed. Refresh and retry.", now);
      const latest = this.#latest();
      const activeReport =
        latest?.snapshot_version === meta.snapshot_version
          ? asJson<Audit>(latest.report)
          : null;
      switch (change.kind) {
        case "reset":
          this.#purge();
          return { status: 200, body: { reset: true } };
        case "snapshot":
          this.#markPendingStale();
          this.#sql.exec(
            "INSERT OR REPLACE INTO snapshot VALUES (1, ?)",
            JSON.stringify(change.snapshot),
          );
          this.#sql.exec(
            "UPDATE meta SET snapshot_version = snapshot_version + 1 WHERE singleton = 1",
          );
          this.#event("snapshot.replaced", now);
          break;
        case "audit": {
          if (!evaluated) return problem(503, "Audit could not be computed.");
          this.#markPendingStale();
          const runId = crypto.randomUUID();
          this.#sql.exec(
            "INSERT INTO audits(run_id, snapshot_version, report, created_at, advice, advice_started_at) VALUES (?, ?, ?, ?, ?, 0)",
            runId,
            meta.snapshot_version,
            JSON.stringify(evaluated),
            now,
            JSON.stringify({ status: "off" }),
          );
          this.#sql.exec(
            "DELETE FROM audits WHERE seq IN (SELECT seq FROM audits ORDER BY seq DESC LIMIT -1 OFFSET ?)",
            STORAGE_LIMITS.audits,
          );
          const turnId = this.#addChat(
            "audit",
            AUDIT_COMMAND,
            runId,
            meta.snapshot_version,
            evaluated,
            now,
          );
          this.#event(`audit.${evaluated.gate}`, now, runId, now - started);
          work = this.#stageAdvice(
            turnId,
            "audit",
            runId,
            meta.snapshot_version,
            evaluated,
            AUDIT_COMMAND,
            meta,
            now,
          );
          break;
        }
        case "chat": {
          if (!activeReport || !latest)
            return this.#conflict(
              "Audit the current snapshot before asking about it.",
              now,
            );
          this.#event("chat.explained", now, latest.run_id);
          const turnId = this.#addChat(
            "question",
            change.question,
            latest.run_id,
            latest.snapshot_version,
            activeReport,
            now,
          );
          work = this.#stageAdvice(
            turnId,
            "question",
            latest.run_id,
            latest.snapshot_version,
            activeReport,
            change.question,
            meta,
            now,
          );
          break;
        }
        case "exception":
        case "decision": {
          const error = this.#transition(change, activeReport, now);
          if (error) {
            this.#event("exception.conflict", now);
            return error;
          }
          break;
        }
      }
      this.#sql.exec(
        "UPDATE meta SET revision = revision + 1 WHERE singleton = 1",
      );
      return { status: 200, body: this.#view(this.#meta()!, now) };
    });
    if (result.status === 200 && "reset" in result.body)
      await this.ctx.storage.deleteAlarm();
    if (work) {
      this.#modelInFlight = true;
      this.ctx.waitUntil(this.#finishAdvice(work));
    }
    return result;
  }

  #transition(
    change: Extract<Mutation, { kind: "exception" | "decision" }>,
    report: Audit | null,
    now: number,
  ): Reply | undefined {
    const previous = this.#exceptions();
    if (change.kind === "exception") {
      const finding = report?.findings.find(
        ({ id, status }) => id === change.findingId && status === "fail",
      );
      if (!finding)
        return problem(
          409,
          "Request requires a failing finding from the current audit.",
        );
      if (
        previous.some(
          (item) =>
            matches(item, finding) &&
            (item.status === "pending" || item.status === "approved") &&
            now < Date.parse(item.expiresAt),
        )
      ) {
        return problem(
          409,
          "An active request or approval already covers this finding.",
        );
      }
      if (previous.length >= STORAGE_LIMITS.exceptions)
        return problem(429, "Session exception record limit reached.");
      const entry: Exception = {
        id: crypto.randomUUID(),
        ruleId: finding.ruleId,
        ruleVersion: finding.ruleVersion,
        fingerprint: finding.fingerprint,
        target: finding.target,
        requestedBy: actor,
        reason: change.reason,
        expiresAt: iso(now + change.ttlMinutes * minute),
        status: "pending",
      };
      this.#sql.exec(
        "INSERT INTO exceptions(id, document) VALUES (?, ?)",
        entry.id,
        JSON.stringify(entry),
      );
      this.#event("exception.requested", now, entry.id);
      return;
    }
    const entry = previous.find(({ id }) => id === change.id);
    const expected = change.decision === "revoke" ? "approved" : "pending";
    if (!entry || entry.status !== expected)
      return problem(409, "Exception is missing or already decided.");
    if (
      change.decision === "approve" &&
      (now >= Date.parse(entry.expiresAt) ||
        !report?.findings.some((finding) => matches(entry, finding)))
    ) {
      return problem(
        409,
        "Approval requires unexpired and unchanged evidence from the current audit.",
      );
    }
    const status =
      change.decision === "approve"
        ? "approved"
        : change.decision === "revoke"
          ? "revoked"
          : "rejected";
    const decision: Exception = {
      ...entry,
      status,
      decidedAt: iso(now),
      decidedBy: actor,
    };
    this.#sql.exec(
      "UPDATE exceptions SET document = ? WHERE id = ?",
      JSON.stringify(decision),
      entry.id,
    );
    this.#event(`exception.${status}`, now, entry.id);
  }

  #stageAdvice(
    turnId: string,
    kind: "audit" | "question",
    runId: string,
    snapshotVersion: number,
    report: Audit,
    question: string,
    meta: Meta,
    now: number,
  ): ModelWork | undefined {
    if (this.env.AI_MODE !== "on" || !this.env.AI) return;
    const fallback = deterministicAdvice(report);
    const status =
      this.#modelInFlight ||
      this.#chat().some(({ response }) => response.status === "pending")
        ? "busy"
        : meta.model_calls >= STORAGE_LIMITS.modelPerSession
          ? "quota"
          : "pending";
    if (status !== "pending") {
      this.#setTurnResponse(turnId, { status, advice: fallback });
      if (kind === "audit") {
        this.#sql.exec(
          "UPDATE audits SET advice = ? WHERE run_id = ?",
          JSON.stringify({ status }),
          runId,
        );
      }
      return;
    }
    const requestId = crypto.randomUUID();
    this.#sql.exec(
      "UPDATE chat SET inference_request_id = ?, response = ? WHERE id = ? AND run_id = ? AND snapshot_version = ?",
      requestId,
      JSON.stringify({ status: "pending", advice: fallback }),
      turnId,
      runId,
      snapshotVersion,
    );
    if (kind === "audit") {
      this.#sql.exec(
        "UPDATE audits SET advice = ?, advice_started_at = ?, ticket = ? WHERE run_id = ?",
        JSON.stringify({ status }),
        now,
        requestId,
        runId,
      );
    }
    this.#sql.exec(
      "UPDATE meta SET model_calls = model_calls + 1 WHERE singleton = 1",
    );
    const history = this.#chat()
      .filter(({ id }) => id !== turnId)
      .slice(-3)
      .map(({ text }) => text);
    return {
      runId,
      turnId,
      requestId,
      snapshotVersion,
      kind,
      report,
      fallback,
      question,
      history,
    };
  }

  async #finishAdvice(work: ModelWork) {
    const started = Date.now();
    let upstream: Promise<unknown> | undefined;
    let result: AdviceStatus = { status: "unavailable" };
    try {
      // Persist the transaction before the advisory job asks another service for work.
      await this.ctx.storage.sync();
      if (this.#adviceIsCurrent(work)) {
        const allowed =
          await this.env.BUDGET.getByName("global").reserve("model");
        if (!allowed) result = { status: "quota" };
        else if (this.#adviceIsCurrent(work)) {
          const model = this.env.AI_MODEL ?? DEFAULT_MODEL;
          const binding = this.env.AI!;
          const { input, findingIds } = advisoryInput(
            work.report,
            work.question,
            work.history,
          );
          const call = Promise.resolve().then<unknown>(() =>
            model === DEFAULT_MODEL
              ? binding.run(DEFAULT_MODEL, input)
              : binding.run(model, input),
          );
          upstream = call;
          result = await requestAdvice(
            () => call,
            input,
            work.report,
            findingIds,
            model,
          );
        }
      }
    } catch {
      result = { status: "unavailable" };
    } finally {
      try {
        this.ctx.storage.transactionSync(() => {
          if (!this.#adviceIsCurrent(work)) return;
          const response: AssistantResponse =
            result.status === "ready"
              ? {
                  status: "ready",
                  advice: result.advice,
                  model: result.model,
                  ...(result.usage && { usage: result.usage }),
                }
              : {
                  status: result.status === "off" ? "template" : result.status,
                  advice: work.fallback,
                };
          this.#sql.exec(
            "UPDATE chat SET response = ? WHERE id = ? AND run_id = ? AND snapshot_version = ? AND inference_request_id = ?",
            JSON.stringify(response),
            work.turnId,
            work.runId,
            work.snapshotVersion,
            work.requestId,
          );
          if (work.kind === "audit") {
            this.#sql.exec(
              "UPDATE audits SET advice = ?, ticket = NULL WHERE run_id = ? AND ticket = ?",
              JSON.stringify(result),
              work.runId,
              work.requestId,
            );
          }
          this.#event(
            `model.${result.status}`,
            Date.now(),
            work.runId,
            Date.now() - started,
            "system",
          );
        });
      } finally {
        if (result.status === "timeout" && upstream) {
          // Keep the in-memory slot until the upstream promise settles even though the UI deadline elapsed.
          void upstream.then(
            () => {
              this.#modelInFlight = false;
            },
            () => {
              this.#modelInFlight = false;
            },
          );
        } else {
          this.#modelInFlight = false;
        }
      }
    }
  }

  #adviceIsCurrent(work: ModelWork) {
    const meta = this.#meta();
    if (!meta || Date.now() >= meta.expires_at) return false;
    const row = this.#latest();
    const turn = this.#sql
      .exec<{
        run_id: string;
        snapshot_version: number;
        inference_request_id: string | null;
        response: string;
      }>(
        "SELECT run_id, snapshot_version, inference_request_id, response FROM chat WHERE id = ?",
        work.turnId,
      )
      .toArray()[0];
    return (
      row?.run_id === work.runId &&
      row.snapshot_version === meta.snapshot_version &&
      turn?.run_id === work.runId &&
      turn.snapshot_version === work.snapshotVersion &&
      turn.inference_request_id === work.requestId &&
      asJson<AssistantResponse>(turn.response).status === "pending"
    );
  }
}
