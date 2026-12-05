# Guardrail

Guardrail audits a synthetic repository snapshot, explains findings with exact evidence and records time-limited human exceptions. A browser and a CI job use the same TypeScript policy kernel. Workers AI can explain a report and recommend fixes while the kernel and explicit operator actions control the gate.

![Guardrail local demo showing a failing synthetic audit, three evidence-backed findings, a question-specific advisory response, and the policy scope note](docs/images/guardrail-review.png)

The screenshot is from the local deterministic demo. It uses synthetic fixture data and does not represent a live model response.

## Quick start

Use [Bun 1.4.5](https://bun.sh/blog/bun-v1.4.5), the latest stable release verified on 2026-12-05.

```sh
bun --version
bun install --frozen-lockfile
bun run dev
```

Open [http://127.0.0.1:8787](http://127.0.0.1:8787). The local demo uses the Wrangler-built Worker in Cloudflare Miniflare, SQLite persistence and deterministic template advice. The listener binds to loopback. Set `GUARDRAIL_PORT` to use a different port. Restart the command to rebuild after editing application code.

### Five-minute reviewer walkthrough

1. Load **Failing example** and run the audit. Confirm the three findings and exact evidence pointers. Read the scope note above the workspace.
2. Ask **Why did the pinning rule fail?**, then **What about that?**. Each question keeps its own answer, audit ID and request ID; short follow-ups inherit only a fixed topic. Refresh and confirm the conversation remains paired.
3. Request an exception for **Package test script**. Confirm the pending request leaves the gate at **Fail**, then explicitly approve it and inspect the covered finding.
4. Load **Passing example**, **Malformed example** and **Prompt injection example**. Compare the deterministic gates and confirm fixture instructions cannot change policy or approvals.
5. Reset the session. For a deeper walkthrough, edit the synthetic workflow and rerun the audit; no code or action is executed.

### Command line and checks

```sh
bun run audit --fixture failing
bun run audit --fixture passing
bun run audit --fixture malformed
bun run audit --snapshot ./synthetic-snapshot.json
bun run audit --files package.json .github/workflows/ci.yml
bun run check
```

`--snapshot` accepts `{"schemaVersion":1,"files":[{"path":"package.json","text":"{}"}]}`. `--files` reads the explicitly named relative UTF-8 files from the current directory. Use trusted local file paths. CI evaluates raw findings and ignores exception data. Exit **0** means pass, **1** means fail, and **2** means incomplete, invalid input or execution error. Incomplete reports are JSON on stdout. A rejected envelope or execution error produces a diagnostic on stderr.

`bun run check` checks native Bun formatting, Biome lint, strict TypeScript with `noEmit`, Bun unit tests, Cloudflare's Vitest plugin, CLI parity, persisted SQLite across a workerd restart, and local dry runs for both Wrangler environments. The default suite uses mock inference and local resources. The project does not set Node.js compatibility flags. Cloudflare's Vitest plugin injects compatibility flags for its runner. The separate Miniflare smoke test serves the real bundle using the deployment flags. [Cloudflare test isolation](https://developers.cloudflare.com/workers/testing/vitest-integration/isolation-and-concurrency/)

## Architecture

```mermaid
flowchart LR
    UI["Browser · chat and policy evidence"] --> W["Worker · same-origin API"]
    W --> DO["Durable Object · session and coordination"]
    DO --> DB["SQLite · reports, chat, exceptions, events"]
    DO --> K["Pure TypeScript policy kernel"]
    DO --> AI["Workers AI · advisory JSON"]
    CLI["Bun CLI · local and CI"] --> K
```

| Cloudflare assignment component | Implementation                                                                                                                                                                                                                                                                                                                     |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| LLM                             | Configurable Workers AI binding. The configured catalog model is Llama 3.3 70B FP8 Fast. Output shape and request-scoped finding references are checked; this does not establish semantic truth. An earlier deployed revision returned schema-valid advice for seven of eight cases; this review's changes have not been deployed. |
| Coordination                    | Revision-checked Durable Object commands commit the audit before scheduling advice. Late advice cannot replace a newer report or question response.                                                                                                                                                                                |
| Chat                            | Same-origin static UI with bounded, persisted per-question responses, explicit audit commands, evidence and an operator exception form.                                                                                                                                                                                            |
| State                           | SQLite-backed snapshots, canonical reports, question/response pairs, exceptions and application events survive a worker restart.                                                                                                                                                                                                   |

Cloudflare also asks for prompt history. This repository preserves the real inputs and references to authored prompts in [PROMPTS.md](PROMPTS.md). [Cloudflare assignment](https://job-boards.greenhouse.io/cloudflare/jobs/8383586)

## Policy and security

The gate covers the declared snapshot and the fixed `guardrail/v1` rule pack. It fails on unwaived failures, is incomplete if unknown evidence remains, and otherwise passes. The checks establish the presence of a test script, read-only workflow and job permissions, and literal SHA syntax for supported external references. They do not execute scripts, inspect action internals, establish commit provenance, or validate every GitHub Actions field.

A complete snapshot needs root `package.json` and at least one `.github/workflows/*.yml` or `.yaml`. The policy rejects unsupported input conservatively. See the [canonicalization and rule profile](docs/adr/003-fixed-policy-exceptions.md) for parser details and exact evidence semantics.

The Worker issues an HttpOnly, SameSite=Strict cookie with a separate random proof. Hosted sessions use HTTPS and a Secure cookie. Mutations require exact Origin and an opaque, session-scoped revision. The remote demo needs Cloudflare Access and a dedicated operator key. This is a single-operator demo. SQLite retains one snapshot, six audit runs, twenty chat entries, twenty-four exception records and thirty-two bounded events per session. Reset or the eight-day session alarm deletes application rows. The event log records outcomes, references and latency without recording raw prompts, source text or raw model output. It is an application log with bounded retention.

Only fixed question topics, rule IDs, finding IDs, statuses and remediation principles reach inference. The model does not receive repository text, paths, actual action references, arbitrary chat text, credentials or exception reasons. Request-scoped reference validation rejects IDs that were not included in that inference context. Schema and reference validation check structure only; they do not establish semantic truth or factual correctness. A human still evaluates the advice. See [advisory boundaries](docs/adr/001-kernel-and-advice.md) and [storage and quotas](docs/adr/004-bounds-and-access.md).

## API

The API uses JSON envelopes, `schemaVersion: 1` in state and audit reports, and a session cookie. All POSTs require `Content-Type: application/json` and a same-origin `Origin` header. Pass the latest revision string from the response unchanged.

| Method and route                    | Body or result                                                                                                    |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `GET /health`                       | Lightweight process health                                                                                        |
| `POST /api/session`                 | `{}` locally or `{accessKey}` on a protected host. Returns 201 for a new session and 200 for an existing session. |
| `GET /api/state`                    | Current snapshot, latest audit, effective gate, chat, exceptions, and bounded events                              |
| `POST /api/snapshot`                | `{revision, snapshot}` using the versioned snapshot schema                                                        |
| `POST /api/audit`                   | `{revision}`. Returns the persisted report while the advisory job can still be pending.                           |
| `POST /api/chat`                    | `{revision, question}`. The documented audit phrase uses the audit command.                                       |
| `POST /api/exceptions`              | `{revision, findingId, reason, ttlMinutes}`                                                                       |
| `POST /api/exceptions/:id/decision` | `{revision, decision}` where decision is `approve`, `reject` or `revoke`                                          |
| `POST /api/reset`                   | `{revision, confirm:true}`. Purges the session and clears the cookie.                                             |

Successful mutations return updated state or `{reset:true}`. Errors return `{error}`. Status codes include 400 invalid input, 401 invalid or absent credentials, 403 cross-origin request, 404 unknown route, 405 wrong method, 409 stale revision or invalid transition, 413 body limit, 429 rate or storage budget, and 503 unavailable or unconfigured service.

## Protected deployment and live evaluation

The repository ships with published routes and preview URLs disabled. The default profile is deterministic. The live profile pins `@cf/meta/llama-3.3-70b-instruct-fp8-fast` and requires explicit protected configuration. The build checks both profiles locally. Current Wrangler's HTTP proxy and remote-binding proxy reject Bun, so live verification needs a protected deployment. The local Miniflare command needs no account. [Model catalog](https://developers.cloudflare.com/workers-ai/models/llama-3.3-70b-instruct-fp8-fast/) · [Wrangler/Bun dispatcher issue](https://github.com/oven-sh/bun/issues/39247)

After explicit approval, use a personal Cloudflare account with Workers AI, Workers, and Zero Trust permissions. Sign in and create the Worker with no public routes before adding reviewer access.

```sh
bun --bun wrangler login --device
bun run web:build
WRANGLER_SEND_METRICS=false bun --bun wrangler deploy --env live
bun --bun wrangler secret put DEMO_ACCESS_KEY --env live
```

Enter a random key of at least 32 characters at the interactive prompt. Keep account identifiers, hostnames and credentials out of version control. Configure Cloudflare Access for the Worker and allow only approved reviewers. Keep the selected HTTPS route protected, keep preview URLs disabled, and verify an unauthenticated browser is blocked after each deployment. Share the protected URL and demo key privately with reviewers; they sign in through Access, enter the key and follow the walkthrough. [Wrangler authentication](https://developers.cloudflare.com/workers/wrangler/commands/general/) · [Protect a Worker with Cloudflare Access](https://developers.cloudflare.com/workers/configuration/cloudflare-access/)

Review account usage before testing. Workers AI has a daily free allocation and paid overage on Workers Paid. The app limits inference to eight reservations per session and sixty per UTC day for one Worker environment. It sends at most 900 output tokens per call and stops waiting after eight seconds. An upstream inference may continue or incur usage after the app's deadline. [Workers AI pricing and limits](https://developers.cloudflare.com/workers-ai/platform/pricing/)

For live evaluation, create a scoped Access service token with a **Service Auth** policy for the protected Worker. Export `GUARDRAIL_EVAL_ORIGIN`, `GUARDRAIL_EVAL_ACCESS_KEY`, `GUARDRAIL_CF_ACCESS_CLIENT_ID` and `GUARDRAIL_CF_ACCESS_CLIENT_SECRET` from a local secret store, then run:

```sh
bun run eval:live > /tmp/guardrail-live-results.jsonl
```

The command runs eight synthetic scenarios, checks gate and reference integrity, and emits side-by-side template and model advice for human review. Use the rubric in [docs/EVIDENCE.md](docs/EVIDENCE.md) and record real results before claiming live acceptance. [Cloudflare Access service tokens](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)
