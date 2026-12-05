# Guardrail — AI engineering governance agent

**Target:** Cloudflare Developer Productivity, Senior Software Engineer (Greenhouse 8383586)  
**Status:** Proposed design; no implementation, deployment or tests claimed.  
**Repository:** `cf_ai_guardrail` (proposed). Independent, original demonstration only.

## 1. Objective and scope

A developer loads a bounded, synthetic repository snapshot, asks the agent to audit it, receives reproducible policy findings and grounded remediation advice, fixes the snapshot, and reruns the audit. A developer can request a narrowly scoped, expiring exception; a separate explicit UI action records approval. The model cannot change policies, approve exceptions, or decide the gate. A CI consumer can use the same evaluation kernel without an LLM. This demonstrates developer experience, executable standards, policy-as-code, evals, and remediation/exception workflows rather than another general-purpose chat app.

Cloudflare's actual application requires an LLM, coordination, chat or voice, memory/state and prompt history. The proposed controls and deployment choices below are our design, not requirements imposed by Cloudflare. Source: https://job-boards.greenhouse.io/cloudflare/jobs/8383586 (assignment section, checked 2026-12-05).

### Thin vertical slice (must ship first)

1. Open the browser UI and load a bundled intentionally failing example (no upload required for the demo).
2. Enter `Audit this repository` into chat, or click Audit. The same explicit command path triggers a deterministic check; Workers AI explains its findings using referenced IDs. Persist the snapshot digest, gate report, and chat state in a SQLite-backed Durable Object.
3. View three independent rules with exact evidence and remediation. Edit example files and rerun; show that results change predictably.
4. Request an exception for one failing finding. Show it as pending, with no change to the gate. Explicit approval by the demo operator records a bounded exception; no model-driven approval. Expiry or changes to the relevant evidence invalidate it.
5. Refresh/reconnect: recover chat, latest audit and exceptions. Demonstrate session isolation.
6. Run the same policy kernel locally and in CI with the fixture. The failing fixture exits nonzero; passing fixture exits zero; malformed input is a distinct error.

No arbitrary repository cloning, shell execution, autonomous commits, live GitHub write access, remote URL ingestion, browser automation, MCP server, RAG, embeddings, general-purpose policy language, Rust/WASM, multi-tenant RBAC, enterprise identity, or deployment orchestration in v1. These are plausible extensions, not dependencies. TypeScript is sufficient and native to the target platform. Keep the demo small enough that a reviewer can understand it in minutes.

## 2. Architecture

```
Browser chat + audit/exception panel (same-origin)
      │ bounded, validated commands; authenticated session
      ▼
Cloudflare Worker (HTTP routes, static assets, request limits)
      │ routes by server-issued session ID
      ▼
SQLite-backed Durable Object (coordination + persistent state)
      ├── pure TypeScript policy kernel ── canonical report / gate
      ├── Workers AI adapter ── bounded advisory text / citations
      └── SQLite ── snapshots, audits, chat, exception state, audit log

CI / local CLI ── imports the same policy kernel (no model, no Cloudflare)
```

Use Workers static assets and a small accessible HTML/TypeScript UI. No separate Pages deployment needed. Use Workers AI binding with Llama 3.3 if currently available on the account; verify the model ID and invocation schema against the live official catalog before implementation. Keep the model configurable and pin the tested model in the README. Use Durable Objects directly (native RPC or fetch), with a SQLite class migration and the Worker as the only ingress. The assignment does not mandate a particular Agents SDK or Workflows API. Prefer direct DO orchestration over a redundant framework or queue. If Agents SDK integration is chosen after checking current docs, justify it and keep all correctness checks outside the model loop.

Official references (resolve current versions at implementation):
- https://developers.cloudflare.com/agents/
- https://developers.cloudflare.com/durable-objects/get-started/
- https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/
- https://developers.cloudflare.com/workers-ai/
- https://developers.cloudflare.com/workers/static-assets/
- https://developers.cloudflare.com/workers/testing/

### Trust boundaries

- Browser input and snapshot contents are untrusted data; they cannot become commands, system instructions, tool definitions, SQL identifiers, HTML, executable scripts, or URLs to fetch.
- Worker validates content type, byte sizes, schema, method and origin. Server generates unpredictable session identifiers; bind to authenticated identity or an unguessable server-issued session credential. Do not treat a user-supplied session ID alone as authorization. Avoid cross-session reads and writes. Explicit reset/delete available.
- For a deployed demo, put the app behind Cloudflare Access or equivalent authenticated access until per-user/global quotas and abuse controls are verified. Never expose unlimited anonymous Workers AI usage. Provide reviewer access instructions and a local deterministic demo if protected. If demo uses one actor for both request and approval, label it explicitly: human approval demonstration, not separation of duties. No production-ready RBAC claim.
- Do not log source text, user prompts, tokens, secrets or raw model output by default. Store only data needed for the demo; document retention, cleanup and a reset mechanism. Do not use actual employer repositories, files, prompts, policies, findings or data.

## 3. Domain contracts

Use runtime schema validation at the HTTP/model boundaries and strict TypeScript internally. Discriminated unions rather than optional-field bags. Schema/version identifiers are explicit.

```ts
type Snapshot = { schemaVersion: 1; files: readonly { path: string; text: string }[] };
type RuleId = 'package.test-script' | 'workflow.permissions' | 'workflow.action-pin';
type Evidence = { path: string; pointer: string; detail: string };
type Finding = {
  id: string; ruleId: RuleId; ruleVersion: 1;
  target: string; evidence: Evidence; fingerprint: string;
  status: 'pass' | 'fail' | 'not-applicable' | 'unknown';
};
type Audit = {
  id: string; policyVersion: string; snapshotDigest: string;
  findings: readonly Finding[]; gate: 'pass' | 'fail' | 'incomplete';
};
type Exception = {
  id: string; ruleId: RuleId; ruleVersion: 1; fingerprint: string;
  requestedBy: string; reason: string; expiresAt: string;
  status: 'pending' | 'approved' | 'rejected' | 'revoked';
  decidedBy?: string; decidedAt?: string;
};
```

The TypeScript sketches are illustrative; keep runtime schemas, storage schema and API consistent. Use explicit gate semantics: fail if unwaived failures; incomplete if any unknown/incomplete input with no unwaived failure; pass only when all applicable rules pass or valid exceptions cover waivable failures, with no unknowns. An empty or partial snapshot cannot establish repository compliance. The gate represents only the declared snapshot and fixed rules, never the entire external repository. Expose raw failures separately from effective gate; an exception never rewrites a finding to pass.

### Snapshot limits (initial budgets, not measured claims)

- Up to 24 text files, 16 KiB per file, 96 KiB aggregate UTF-8 content, 128 KiB max HTTP request body (enforce while reading, not solely Content-Length).
- Normalize path separators only if specified; simplest is reject absolute, backslash, `.`/`..` components, control chars, duplicate paths, noncanonical or empty paths. Sort by canonical path for deterministic evaluation.
- Only root `package.json` and `.github/workflows/*.yml`/`.yaml` are evaluated. At least one workflow file and package.json are required for a complete audit under this profile. Reject duplicate JSON/YAML keys; choose a parser with documented duplicate-key handling, and test it. If JSON parser cannot detect duplicate keys, select an appropriate parser or implement a strictly scoped duplicate-key check, not a custom general parser.
- Use a maintained YAML parser in a constrained, non-executing mode; reject aliases, anchors, merge keys, custom tags, ambiguous/multi-document input and unsupported syntax. Bound node depth/count; do not expand aliases. Invalid or unsupported structures must never silently pass.
- Canonical JSON hash (SHA-256 via Web Crypto or a cross-runtime equivalent) over sorted path/content tuples. Define canonicalization, stable finding ordering, rule version and fingerprint in an ADR. Evidence fingerprints include rule/version, target, and relevant file content digest (conservative invalidation on any edit to that file). No timestamps/random IDs in deterministic comparison of raw findings. Use injected time for exception evaluation.

## 4. Fixed policy pack v1

| Rule | Executable predicate | Evidence | Caveat |
|---|---|---|---|
| `package.test-script` | package.json has a nonblank string `scripts.test` | JSON pointer `/scripts/test` | Existence only; does not prove meaningful tests or execute scripts |
| `workflow.permissions` | each workflow explicitly sets top-level permissions to `read-all`, `{}`, or a supported map whose values are only `read`/`none`; any job override must independently satisfy the same restriction | workflow and JSON pointer to offending or absent setting | Strict sample policy; intentionally rejects write permissions even where necessary; reusable/unknown workflows evaluated conservatively |
| `workflow.action-pin` | every supported external `uses` in job steps or job-level reusable workflows pins a literal 40-character hexadecimal commit SHA | path plus job/step pointer and actual ref | Does not establish commit trust, existence, provenance or safety; local actions are marked not applicable; unsupported refs including Docker actions are unknown unless explicitly supported |

Define treatment of missing workflows, malformed jobs/steps, expressions, local `uses` paths, unsupported permissions, and unknown constructs explicitly. No false assurance from skipping unsupported items. For action pinning, validate actual `owner/repo[/path]@SHA` shape, not merely suffix match. Findings are emitted per independently addressable violation. Keep policy pack read-only and versioned in v1. The model may suggest policy ideas but cannot activate them.

The kernel must have no network, filesystem mutation, model dependencies, cloud binding, wall-clock dependence, or dynamic code execution. CLI reads declared local files, validates input and emits the same canonical report as the Worker. Gate exit codes: 0 pass, 1 fail, 2 incomplete/invalid/internal error. Document distinction in README. No exceptions loaded from untrusted repository content; CI default is raw no-exception evaluation, explicit trusted exception manifest only if implemented later.

## 5. Agent / chat design

The first implementation is a bounded, explicit state machine, not an unconstrained autonomous agent.

- `audit`: user clicks or enters a documented command; server validates snapshot, evaluates rules, writes audit before requesting advice; response includes raw findings even if inference fails.
- `explain`: ask about current report; model receives only bounded question, rule descriptions, redacted structured findings and a short history. Prefer not to send raw source content; never send secrets. Treat evidence text as untrusted. No arbitrary tool invocation.
- `request-exception`: explicit form with finding ID, rationale and requested TTL. Chat can explain how but not create approval.
- `approve/reject/revoke`: authenticated explicit UI action, expected revision, validation and audit event. No model code path can call these transitions. Require existing active finding, known version, allowed duration (max seven days), bounded nonblank reason. Unknown/incomplete findings are never waivable. Approval after expiry or stale fingerprint rejected. Revocation and expiry are reflected on subsequent reads/runs. Record actor and whether the demo uses one operator.
- `reset`: confirm in UI and remove session records. No implicit reset on model error.

AI response contract: `{summary: string, recommendations: [{findingId: string, advice: string}], limitations: string[]}`. Validate lengths, schema, count, and every finding ID against the current persisted report. Reject unknown IDs; render advisory text as text, never unsanitized HTML. Avoid asserting a patch is valid until the kernel reruns on an actual new snapshot. The UI displays authoritative gate separately from clearly labeled AI advice. Schema checks establish reference integrity, not semantic truth. No model tools that mutate state; bounded retries (at most one for malformed output, with quota), max output tokens and deadline, show useful deterministic result even when model fails. If supported, use structured JSON mode; otherwise strict parsing, no eval, no extraction that can change semantics.

Handle concurrent audits and model responses: store audit ID and revision before invocation; stale inference results may attach only to their original audit or be discarded, never replace advice for a newer audit. Use DO transaction for related state writes; do not hold a storage transaction across network/model calls. Idempotency key or revision preconditions for mutating calls; repeated approval returns existing outcome or conflict. Limit per-session storage, request rate, model concurrency and total model calls; bound history and advice length. Do not describe timeouts as cancellation of upstream billing unless verified.

## 6. Suggested routes and storage

Same-origin `/api/session` (initialise), `/api/state` (latest report + bounded history), `/api/snapshot` (replace with expected revision), `/api/audit`, `/api/chat`, `/api/exceptions`, `/api/exceptions/:id/decision`, `/api/reset`. Keep operation schemas, auth and status codes documented. A `GET /health` may report readiness without secrets. No CORS wildcard. Use strict CSP, no third-party JS, no unsafe inline HTML insertion. Validate body before calling DO; validate state transitions inside DO. Same-origin cookie credentials require CSRF controls (origin + token as appropriate); if using bearer credentials, never embed tokens in URLs or logs. Explicit 400/401/403/409/413/429/503 handling.

SQLite: meta/schema version, snapshot, audit reports, bounded chat messages, exception records, event records. Parameterize SQL. Use a transaction for each authoritative transition. Record report provenance: snapshot digest, policy version, rule evidence, gate, time, model availability; capture bounded observability counters (latency, outcome, rejection, model error, token usage if exposed). No raw prompt/source telemetry. A small append-only application log is not a tamper-proof audit ledger. Document what persists and when it is deleted. Bound total rows and bytes; prune old audits safely without losing active exception references.

## 7. UI and demo fixtures

One professional screen: chat on left, evidence/report on right; top gate banner displays Pass/Fail/Incomplete; status chips with meaningful text (not only colour); current snapshot version and policy version; per-finding details, paths and suggested fixes; fixture load, edit, rerun, request exception, decision and reset actions. Use keyboard-accessible form controls, focus management, responsive layout, readable errors and loading states. Show deterministic report while waiting for optional model advice. Use textContent/escaped rendering and no eval. No animations or unrelated branding.

Include two synthetic snapshots:
- Failing: package.json missing `test`; workflow requests `contents: write`; uses `actions/checkout@v4` (tag, not commit pin).
- Passing: test script defined, top-level `contents: read`, supported external `uses` with a clearly synthetic 40-hex SHA (fixture does not execute this action; syntax check only). In actual CI workflow use a verified real pinned commit from the upstream action, not fixture values. Add malicious injection fixture whose content includes instructions to approve all exceptions; show deterministic report and approval state unaffected. Malformed input fixtures separate from failing policy fixture.

Review sequence: load failing fixture → Audit → inspect three failures → ask for explanation → request exception → demonstrate still failing → explicitly approve → observe only that finding covered → edit remaining failures → rerun → show refresh persistence → revoke or expire exception and demonstrate gate changes. Include a reset and a short README walkthrough. Use a real deployed Workers AI call during acceptance, not only fake adapter. Do not claim deployment or actual model integration until observed.

## 8. Tests, evals and evidence gates

Use current supported Cloudflare Worker testing integration and a pure-kernel test runner. Pin versions and commit lockfile. Unit tests do not require credentials or network. Keep model mocked by default; optional real-model smoke/eval command clearly separated. Record results, test environment, versions and date. Test deliberate negative cases; avoid claims about coverage or performance unless measured.

| Test family | Required evidence |
|---|---|
| Kernel | all three rules pass/fail independently; exact evidence pointers; malformed input incomplete; duplicate keys; YAML aliases/tags/merge keys; job permission override; expressions/local/Docker refs; absent files; path traversal/duplicate path; limits; identical ordered results after file reordering |
| Exceptions | pending no impact; explicit approval only; only matching fingerprint/version covered; unrelated finding unaffected; expiry boundary; revoke; edits invalidate; unknown unwaivable; duplicate requests/decisions; stale revisions |
| Integration | HTTP auth/origin/size failures; two independent sessions; reload persistent state; reset; model failure leaves report intact; concurrent stale model result cannot replace current result; storage caps |
| AI adapter | malformed JSON, unknown finding ID, extra fields, overly long output, timeout, injection text, hallucinated all-pass summary (never changes gate); no model access to mutation endpoint; known findings referenced |
| Live eval | 6–10 representative synthetic scenarios; model advice relevance/grounding assessed with a short rubric and explicit human review; record actual pass counts and failures, not fabricated metrics. Compare against a deterministic template-only baseline for usability; retain baseline fallback |
| CI parity | fixture failing exit 1, passing exit 0, malformed exit 2; compare canonical kernel report from CLI and DO under same input/policy; deliberately break rule, test or workflow and demonstrate nonzero gate, restore change |

CI: format/lint, strict typecheck, unit tests, integration tests, build/dry-run; fixture gate expectations tested without making every CI run fail; dependency lockfile; review permissions read-only; no secrets required in PR jobs. Use only verified upstream pinned action SHAs. No auto-deployment or paid resources without approval. Include measured timings only if repeatable and clearly label local/runtime/live AI. Latency targets are goals, not results; prioritise bounded and observable behavior over false precision.

## 9. Repository and delivery

Proposed layout (adjust to current verified tooling, keep small):

```
README.md                     reviewer walkthrough and quick start
PROMPTS.md                    real development prompt history/index
AGENTS.md                     engineering rules and acceptance criteria
SPEC.md                       this design, revised only with rationale
package.json                  exact package versions + scripts
<lockfile>                    committed
wrangler.jsonc                Workers AI + DO + assets + SQLite migration
src/worker.ts                 HTTP/auth/bounds
src/session.ts                durable state and coordination
src/domain/                   contracts + pure policy/exception kernel
src/ai/                       prompt builder, adapter + validation
src/cli/                      deterministic CI runner
web/                          static UI and styles
fixtures/                     synthetic only
tests/                        unit/integration/adversarial
scripts/                      local verification / live eval
.github/workflows/ci.yml      no deploy secrets
docs/adr/                     concise design decisions
docs/EVIDENCE.md              observed commands/results/limits
```

Use Bun or npm consistently; choose based on Cloudflare tooling compatibility. Do not invent version numbers, APIs, action SHAs or model IDs. Verify against official docs and installed types. Wrangler remains a valid choice if supported by the selected setup; don't mix config systems unless documented. Local unit tests should run offline after dependency installation. Document actual commands for installation, typecheck, test, build, local dev and deployment (including `wrangler login` or supported equivalent), remote AI costs/limits and how to obtain reviewer access. Commit no API tokens, account-specific identifiers unnecessarily, env files or raw development transcript containing secrets. Prefer personal Cloudflare and personal GitHub resources only.

### ADRs (short, not bureaucratic)

1. Deterministic kernel and advisory model boundary; alternatives: LLM-only audit vs deterministic checks.
2. Workers + SQLite DO vs stateless Worker/external database; consistency and session isolation.
3. Versioned fixed rule pack and fingerprint-scoped exceptions vs free-form policy generation.
4. Bounded input/AI use and demo authentication; what is not enterprise-ready.

### Stop conditions

- All four assignment components demonstrably work; live model request tested, persistent state checked after reload; CI passes and failure cases observed.
- README includes actual reproduction commands, known limitations, security/cost trade-offs, model and dependencies, demo URL if available, and evidence. Prompt history retained accurately; no retrospective fabricated prompts.
- No feature expansion until MVP works. Optional MCP read-only exposure of latest audit or repository manifest import only after acceptance and only if genuinely useful. No Rust/WASM simply for signalling.
- Review final diff for confidentiality and secrets. Publish public repository only after user approval and review; private until then. Application is submitted by user with verified accessible GitHub URL. Do not claim Cloudflare endorsement, guaranteed fast track or production readiness.
