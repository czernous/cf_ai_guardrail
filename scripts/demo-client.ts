import type { Snapshot } from "../src/domain/contracts";
import type { SessionView } from "../src/protocol";

export class DemoClient {
  private cookie = "";

  constructor(
    private readonly origin: string,
    private readonly accessHeaders: Record<string, string> = {},
  ) {}

  private async request<T>(path: string, body?: object): Promise<T> {
    const response = await fetch(`${this.origin}${path}`, {
      method: body ? "POST" : "GET",
      redirect: "error",
      headers: {
        ...this.accessHeaders,
        ...(body && {
          origin: this.origin,
          "content-type": "application/json",
        }),
        ...(this.cookie && { cookie: this.cookie }),
      },
      ...(body && { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok)
      throw new Error(`${path} returned HTTP ${response.status}.`);
    const credential = response.headers
      .getSetCookie()
      .map((header) => header.split(";")[0])
      .find(
        (header) =>
          header?.startsWith("guardrail=") ||
          header?.startsWith("__Host-guardrail="),
      );
    if (credential) this.cookie = credential;
    return response.json() as Promise<T>;
  }

  start(accessKey?: string) {
    return this.request<SessionView>(
      "/api/session",
      accessKey ? { accessKey } : {},
    );
  }
  state() {
    return this.request<SessionView>("/api/state");
  }
  snapshot(snapshot: Snapshot, revision: string) {
    return this.request<SessionView>("/api/snapshot", { snapshot, revision });
  }
  audit(revision: string) {
    return this.request<SessionView>("/api/audit", { revision });
  }
  requestException(revision: string, findingId: string) {
    return this.request<SessionView>("/api/exceptions", {
      revision,
      findingId,
      reason: "Synthetic restart verification",
      ttlMinutes: 60,
    });
  }
  reset(revision: string) {
    return this.request<{ reset: true }>("/api/reset", {
      revision,
      confirm: true,
    });
  }
}
