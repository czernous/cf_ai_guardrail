# ADR 002 · Worker ingress and SQLite Durable Objects

One same-origin Worker serves assets and authenticates or validates API requests before using Durable Object RPC. Each issued session has its own SQLite-backed object and a revision scoped to that object and checked inside it. A separate two-row Durable Object holds per-environment daily quotas. The Worker is the only public ingress.

A stateless Worker with an external database would add a database and concurrency coordination service. The Durable Object directly coordinates one session and stores its authoritative transitions in SQLite transactions. The transaction persists an audit before any inference. Model I/O runs after the storage transaction. Session, raw report and advisory ticket remain distinct identifiers. SQLite survives process restart and instance eviction.

Wrangler migrates both classes as SQLite. Its bundled artifact is used both for deployment dry runs and the Bun-only Miniflare demo. Local state is written under `.wrangler/local-demo`. [SQLite Durable Objects](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)
