import { exactKeys, LIMITS, limitedText, record } from "./domain/contracts";
import { InputError, strictJson } from "./domain/parse";
import { apiRoute, mutation, SESSION_TTL } from "./protocol";
import type { GuardrailBudget, GuardrailSession } from "./session";
export { GuardrailSession, GuardrailBudget } from "./session";

export interface Bindings {
  SESSIONS: DurableObjectNamespace<GuardrailSession>;
  BUDGET: DurableObjectNamespace<GuardrailBudget>;
  ASSETS: Fetcher;
  AI?: Ai;
  AI_MODE?: "on" | "off";
  AI_MODEL?: string;
  DEMO_ACCESS_KEY?: string;
  DEPLOYMENT_MODE?: "local" | "protected";
}

const cookieName = "guardrail";
const securedCookieName = "__Host-guardrail";
const noStore = "no-store";
const security = {
  "content-security-policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
};

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function json(body: unknown, status = 200, extra?: Record<string, string>) {
  return Response.json(body, {
    status,
    headers: { ...security, "cache-control": noStore, ...extra },
  });
}

async function readJson(request: Request) {
  const type = request.headers.get("content-type");
  if (
    !type ||
    !/^application\/json(?:\s*;\s*charset\s*=\s*utf-8)?$/iu.test(type)
  ) {
    throw new HttpError(400, "Expected application/json.");
  }
  const length = request.headers.get("content-length");
  if (length !== null && Number(length) > LIMITS.bodyBytes)
    throw new HttpError(413, "Request body exceeds 128 KiB.");
  const reader = request.body?.getReader();
  if (!reader) throw new HttpError(400, "Expected a JSON body.");
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let text = "";
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > LIMITS.bodyBytes) {
        void reader.cancel().catch(() => {});
        throw new HttpError(413, "Request body exceeds 128 KiB.");
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, "Expected valid UTF-8.");
  } finally {
    reader.releaseLock();
  }
  return strictJson(text);
}

function cookie(request: Request, secure: boolean) {
  const name = secure ? securedCookieName : cookieName;
  const candidates = request.headers
    .get("cookie")
    ?.split(";")
    .map((part) => part.trim())
    .filter((part) => part.startsWith(`${name}=`));
  const value =
    candidates?.length === 1
      ? candidates[0]?.slice(name.length + 1)
      : undefined;
  if (!value || !/^[a-f0-9]{128}$/u.test(value)) return;
  return { id: value.slice(0, 64), proof: value.slice(64), value };
}

function setCookie(value: string, secure: boolean, maxAge: number) {
  return `${secure ? securedCookieName : cookieName}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Strict${secure ? "; Secure" : ""}`;
}
const randomProof = () =>
  Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");

function sessionStub(env: Bindings, id: string) {
  try {
    return env.SESSIONS.get(env.SESSIONS.idFromString(id));
  } catch {
    return null;
  }
}

async function constantTimeEqual(left: string, right: string) {
  const encoder = new TextEncoder();
  const [a, b] = await Promise.all(
    [left, right].map((text) =>
      crypto.subtle.digest("SHA-256", encoder.encode(text)),
    ),
  );
  // This API is a Workers extension. Only the HTTP ingress uses it.
  return crypto.subtle.timingSafeEqual(a!, b!);
}

async function route(request: Request, env: Bindings) {
  const url = new URL(request.url);
  const secure = url.protocol === "https:";
  if (url.pathname === "/health" && request.method === "GET")
    return json({ ok: true, schemaVersion: 1 });
  const local =
    env.DEPLOYMENT_MODE === "local" &&
    ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (
    !local &&
    (!secure ||
      env.DEPLOYMENT_MODE !== "protected" ||
      !limitedText(env.DEMO_ACCESS_KEY, 256) ||
      env.DEMO_ACCESS_KEY.length < 32)
  ) {
    return json(
      { error: "This environment requires protected HTTPS configuration." },
      503,
    );
  }

  if (!url.pathname.startsWith("/api/")) {
    if (request.method !== "GET" && request.method !== "HEAD")
      return json({ error: "Method not allowed." }, 405, {
        allow: "GET, HEAD",
      });
    const asset = await env.ASSETS.fetch(request);
    const result = new Response(asset.body, asset);
    for (const [key, value] of Object.entries(security))
      result.headers.set(key, value);
    return result;
  }

  const command = apiRoute(url.pathname);
  if (!command) return json({ error: "Unknown endpoint." }, 404);
  const method = command.kind === "state" ? "GET" : "POST";
  if (request.method !== method)
    return json({ error: "Method not allowed." }, 405, { allow: method });
  const origin = request.headers.get("origin");
  if ((method === "POST" || origin !== null) && origin !== url.origin)
    return json({ error: "Same-origin access is required." }, 403);

  const credential = cookie(request, secure);
  if (command.kind === "initialize") {
    const data = await readJson(request);
    if (
      !record(data) ||
      !(
        exactKeys(data, []) ||
        (exactKeys(data, ["accessKey"]) && limitedText(data.accessKey, 256))
      )
    ) {
      return json({ error: "Invalid session request." }, 400);
    }
    const active =
      credential &&
      (await sessionStub(env, credential.id)?.state(credential.proof));
    if (active?.status === 200) return json(active.body);
    if (
      !local &&
      (typeof data.accessKey !== "string" ||
        !(await constantTimeEqual(data.accessKey, env.DEMO_ACCESS_KEY!)))
    ) {
      return json({ error: "Demo access key required." }, 401);
    }
    const budget = env.BUDGET.getByName("global");
    if (!(await budget.reserve("session")))
      return json({ error: "Daily session budget reached." }, 429);
    const id = env.SESSIONS.newUniqueId();
    const proof = randomProof();
    const result = await env.SESSIONS.get(id).initialize(proof);
    return json(
      result.body,
      result.status,
      result.status === 201
        ? {
            "set-cookie": setCookie(
              id.toString() + proof,
              secure,
              SESSION_TTL / 1000,
            ),
          }
        : undefined,
    );
  }
  if (!credential) return json({ error: "Open a demo session first." }, 401);
  const stub = sessionStub(env, credential.id);
  if (!stub) return json({ error: "Session is invalid or expired." }, 401);
  if (command.kind === "state") {
    const response = await stub.state(credential.proof);
    return json(response.body, response.status);
  }
  const change = mutation(command, await readJson(request));
  const result = await stub.apply(credential.proof, change);
  return json(
    result.body,
    result.status,
    command.kind === "reset" && result.status === 200
      ? { "set-cookie": setCookie("", secure, 0) }
      : undefined,
  );
}

export default {
  async fetch(request, env) {
    try {
      return await route(request, env);
    } catch (error) {
      if (error instanceof HttpError)
        return json({ error: error.message }, error.status);
      if (error instanceof InputError)
        return json({ error: error.message }, 400);
      return json({ error: "Service temporarily unavailable." }, 503);
    }
  },
} satisfies ExportedHandler<Bindings>;
