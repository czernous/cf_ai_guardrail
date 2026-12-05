# Guardrail v0.1.0 — release notes

**Status:** prepared for review; no Git tag or public release has been created.

## Submission description

Guardrail is a small Cloudflare Workers application that audits a bounded, synthetic repository snapshot with a deterministic TypeScript policy kernel. A persistent chat interface offers optional Workers AI advice, while explicit evidence-scoped human approval controls exceptions. The same kernel powers the Bun CLI and Worker. The project demonstrates how model assistance can sit behind deterministic policy, validated evidence, Durable Object persistence, quotas, and protected access.

## Included

- A shared policy kernel and Bun CLI with distinct pass, fail, and incomplete exit codes.
- A Cloudflare Worker with SQLite-backed Durable Objects for audit, chat, exception, and event state.
- A static browser UI with a five-minute synthetic-fixture walkthrough and question-specific persisted advisory responses.
- Optional Workers AI recommendations with bounded input, request-scoped finding references, deterministic fallback, and explicit advisory labelling.
- Evidence-scoped exception requests and explicit operator decisions that cannot change the raw finding.
- Bun formatting, strict TypeScript checks, kernel and adversarial tests, Cloudflare Vitest integration, local persistence smoke, CLI parity checks, and Wrangler dry-run bundles.

## Verification and limitations

The latest remediation revision passed `bun run check`, including 40 Bun tests, 14 Workers runtime integration tests, CLI exit controls, Durable Object persistence across a workerd restart, and both Wrangler dry-run bundles. See [EVIDENCE.md](docs/EVIDENCE.md) for commands, observed environment and prior live evaluation results.

The currently deployed protected Worker predates the remediation commit. Current-revision deployment and live inference verification are pending explicit approval. Earlier live evaluation produced structurally validated advice in seven of eight scenarios, timed out on the eighth, and had observed relevance limitations. Schema and reference checks establish output structure and reference integrity; they do not establish semantic truth. Human review of advice remains necessary.

The screenshot in [README.md](README.md) shows the local deterministic fallback, not live Workers AI. The repository is private. Old private Git history contains a personal Worker hostname that has been redacted from the current tree; sanitizing or replacing that history remains pending explicit authorization before any public release.
