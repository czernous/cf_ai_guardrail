# Guardrail repository instructions

- Read SPEC.md and BOOTSTRAP_PROMPT.md. Record actual task-relevant prompts and their provenance in PROMPTS.md, with any private material explicitly redacted.
- Keep one pure TypeScript policy kernel shared by Bun CLI and Worker. Rules are deterministic. Only the active snapshot and valid evidence-scoped exceptions determine the gate.
- Validate untrusted input at each boundary. Never execute fixture text, fetch referenced URLs, send source to inference, or give inference authority. Keep session credentials and raw inputs out of telemetry.
- Use Bun for installation, tooling and CLI. Run `bun install --frozen-lockfile` and `bun run check` for offline verification after install.
- Include negative controls and exact CLI exit checks. Record observed environment, outcomes and pending live evidence in docs/EVIDENCE.md. Review artifacts for secrets before delivery.
- Preserve the independent synthetic demo scope. Obtain explicit permission before commits, remote changes, deployment, publication or use of paid resources. Full acceptance requires observed real inference and human review in addition to local checks.
