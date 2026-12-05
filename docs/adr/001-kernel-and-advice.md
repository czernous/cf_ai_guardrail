# ADR 001 · Deterministic gate and advisory model

The Worker and CLI import one TypeScript evaluator. A report uses the raw evaluated findings. The session projects valid exceptions into an effective gate with an explicit time input. File content is never executed.

An LLM-only audit would introduce nondeterministic decisions, weaker repeatability and a prompt injection path to the gate. Workers AI receives a bounded, redacted report and fixed question topics. Its JSON mode is followed by strict validation of schema, sizes and current-report finding IDs. A valid citation does not determine semantic correctness. The UI gives the gate and advice separate fields and has a deterministic template baseline.

The adapter issues one call per reservation. No tool or approval route is available to inference. Audit ID, snapshot version and advisory ticket protect against late results. A result has an eight-second application deadline with a bounded response and no automatic retry. [Workers AI JSON mode](https://developers.cloudflare.com/workers-ai/features/json-mode/)
