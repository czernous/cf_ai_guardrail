# ADR 001 · Deterministic gate and advisory model

The Worker and CLI import one TypeScript evaluator. A report uses the raw evaluated findings. The session projects valid exceptions into an effective gate with an explicit time input. File content is never executed.

An LLM-only audit would introduce nondeterministic decisions, weaker repeatability and a prompt injection path to the gate. Workers AI receives fixed question topics and bounded finding metadata, not source content or arbitrary chat text. Its JSON mode is followed by strict schema, size and request-scoped finding-ID validation. These structural checks do not establish semantic truth or factual correctness. Each bounded response persists on its own question with its audit run and inference request IDs. The UI gives the gate and advice separate fields and has a deterministic template baseline.

The adapter issues one call per reservation. No tool or approval route is available to inference. Audit ID, snapshot version and advisory ticket protect against late results. A result has an eight-second application deadline with a bounded response and no automatic retry. [Workers AI JSON mode](https://developers.cloudflare.com/workers-ai/features/json-mode/)
