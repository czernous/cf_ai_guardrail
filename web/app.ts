import { fixtures } from "../fixtures/snapshots";
import { deterministicAdvice } from "../src/domain/remediation";
import {
  type Advice,
  type Exception,
  type Finding,
  POLICY_VERSION,
  RULES,
  type Snapshot,
} from "../src/domain/contracts";
import type { SessionView } from "../src/protocol";

const get = <E extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as E;
const status = get("announcement");
const errorBox = get("error");
const workspace = get("workspace");
const signIn = get("sign-in");
const fixture = get<HTMLSelectElement>("fixture");
const editor = get<HTMLDetailsElement>("editor");
const file = get<HTMLSelectElement>("file");
const source = get<HTMLTextAreaElement>("source");
const question = get<HTMLInputElement>("question");
const exceptionForm = get<HTMLFormElement>("exception-form");
const reason = get<HTMLInputElement>("reason");
const ttl = get<HTMLInputElement>("ttl");
let view: SessionView | null = null;
let draft: { path: string; text: string }[] = [];
let busy = false;
let reconnecting = false;
let reconnectDelay = 1000;
let exceptionTarget: Finding | null = null;
let timer: ReturnType<typeof setTimeout> | undefined;

class ApiFailure extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function api<T>(path: string, body?: object): Promise<T> {
  const response = await fetch(`/api/${path}`, {
    cache: "no-store",
    signal: AbortSignal.timeout(7000),
    ...(body && {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),
  });
  if (!response.ok) {
    const result = (await response.json()) as { error?: string };
    throw new ApiFailure(response.status, result.error ?? "Request failed.");
  }
  return response.json() as Promise<T>;
}

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text: string,
  className?: string,
) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function title(value: string) {
  return value === "not-applicable"
    ? "Not applicable"
    : value.charAt(0).toUpperCase() + value.slice(1);
}

function chip(text: string, tone: string) {
  const node = element("span", text, "chip");
  node.dataset.tone = tone;
  return node;
}

function button(text: string, listener: () => void) {
  const node = element("button", text);
  node.type = "button";
  node.disabled = busy || reconnecting;
  node.addEventListener("click", listener);
  return node;
}

function setError(error?: unknown) {
  errorBox.hidden = !error;
  errorBox.textContent =
    error instanceof Error
      ? error.message
      : error
        ? "Something went wrong."
        : "";
}

function controls() {
  for (const id of [
    "reset",
    "load",
    "send",
    "audit",
    "save",
    "discard",
    "request-exception",
  ]) {
    get<HTMLButtonElement>(id).disabled =
      busy ||
      reconnecting ||
      !view ||
      ((id === "audit" || id === "send") && !view.snapshot);
  }
}

function refreshEditor(snapshot: Snapshot | null) {
  draft = snapshot?.files.map((entry) => ({ ...entry })) ?? [];
  file.replaceChildren(
    ...draft.map(({ path }, index) => new Option(path, String(index))),
  );
  source.value = draft[0]?.text ?? "";
  editor.hidden = !draft.length;
}

function closeException() {
  exceptionTarget = null;
  exceptionForm.hidden = true;
}

function selection(finding: Finding) {
  exceptionTarget = finding;
  exceptionForm.hidden = false;
  get("exception-target").textContent = finding.target;
  reason.value = "";
  ttl.value = "60";
  reason.focus();
}

function renderFindings(state: SessionView) {
  const list = get("findings");
  const raw = get("raw-gate");
  const audit = state.audit;
  raw.textContent = audit
    ? `Raw ${title(audit.report.gate)}`
    : "Raw gate pending";
  raw.dataset.tone = audit?.report.gate ?? "";
  get("report-meta").textContent = audit
    ? `${audit.current ? "Snapshot" : "Previous snapshot"} v${audit.snapshotVersion} · ${audit.report.policyVersion} · SHA-256 ${audit.report.snapshotDigest.slice(0, 12)}`
    : "Run an audit to inspect paths, evidence and remediation.";
  if (!audit) {
    list.replaceChildren();
    return;
  }
  const cards = audit.report.findings.map((finding) => {
    const card = element("article", "", "finding");
    const heading = element("div", "", "section-heading");
    const covered = state.effective.covered[finding.id];
    heading.append(
      element("h3", RULES[finding.ruleId].label),
      chip(covered ? "Fail · covered" : title(finding.status), finding.status),
    );
    card.append(
      heading,
      element("code", finding.target),
      element("p", finding.evidence.detail),
    );
    if (finding.status === "fail" || finding.status === "unknown") {
      card.append(element("p", RULES[finding.ruleId].fix, "meta"));
    }
    const open = state.exceptions.some(
      (item) =>
        item.fingerprint === finding.fingerprint &&
        item.status === "pending" &&
        Date.now() < Date.parse(item.expiresAt),
    );
    if (audit.current && finding.status === "fail" && !covered && !open) {
      card.append(button("Request exception", () => selection(finding)));
    }
    return card;
  });
  list.replaceChildren(...cards);
}

function renderExceptions(state: SessionView) {
  const list = get("exception-list");
  if (!state.exceptions.length) {
    list.replaceChildren(element("p", "No exception requests.", "meta"));
    return;
  }
  const cards = state.exceptions.map((entry: Exception) => {
    const card = element("article", "", "exception-item");
    const heading = element("div", "", "section-heading");
    const expired = Date.now() >= Date.parse(entry.expiresAt);
    const matching =
      state.audit?.current &&
      state.audit.report.findings.find(
        (finding) =>
          finding.status === "fail" &&
          finding.fingerprint === entry.fingerprint &&
          finding.ruleVersion === entry.ruleVersion,
      );
    const invalidated =
      !matching && (entry.status === "approved" || entry.status === "pending");
    const target = matching
      ? matching.target
      : entry.target || `Fingerprint ${entry.fingerprint}`;
    const name =
      expired && (entry.status === "approved" || entry.status === "pending")
        ? `${title(entry.status)} · expired`
        : invalidated
          ? `${title(entry.status)} · inactive evidence`
          : title(entry.status);
    heading.append(
      element("h3", RULES[entry.ruleId].label),
      chip(name, entry.status),
    );
    card.append(
      heading,
      element("code", target),
      element("p", entry.reason),
      element(
        "p",
        `Expires ${new Date(entry.expiresAt).toLocaleString()} · ${entry.requestedBy}`,
        "meta",
      ),
    );
    const actions = element("div", "", "actions");
    const decide = (decision: "approve" | "reject" | "revoke") =>
      void operation(async () => {
        await mutate(`exceptions/${entry.id}/decision`, { decision });
        status.textContent = `Exception ${decision === "approve" ? "approved" : decision === "reject" ? "rejected" : "revoked"}.`;
      }, get("exception-title"));
    if (entry.status === "pending") {
      if (!expired && matching) {
        actions.append(
          button("Approve", () => {
            if (
              window.confirm(
                `Approve the exception for ${target} until its displayed expiry?`,
              )
            )
              decide("approve");
          }),
        );
      }
      actions.append(button("Reject", () => decide("reject")));
    }
    if (entry.status === "approved")
      actions.append(button("Revoke", () => decide("revoke")));
    if (actions.childElementCount) card.append(actions);
    return card;
  });
  list.replaceChildren(...cards);
}

function renderChat(state: SessionView) {
  const log = get("chat-log");
  const messages = state.chat.map((message) => {
    const node = element("div", "", "chat-message");
    node.append(element("small", "You"), element("p", message.text));
    return node;
  });
  log.replaceChildren(
    ...(messages.length
      ? messages
      : [
          element(
            "p",
            "Load an example, run an audit, then ask about a finding.",
            "meta",
          ),
        ]),
  );

  const badge = get("advice-status");
  const palette = get("advice");
  const audit = state.audit;
  if (!audit?.current) {
    badge.textContent = "Template";
    palette.replaceChildren(
      element("p", "Advice appears after the current snapshot is audited."),
    );
    return;
  }
  const outcome = audit.advice;
  const advice: Advice =
    outcome.status === "ready"
      ? outcome.advice
      : deterministicAdvice(audit.report);
  badge.textContent =
    outcome.status === "ready"
      ? "Workers AI · advisory"
      : outcome.status === "pending"
        ? "Waiting for AI"
        : "Template";
  const contents: HTMLElement[] = [element("p", advice.summary)];
  if (outcome.status === "ready")
    contents.unshift(element("h3", "AI-generated advice"));
  else if (outcome.status !== "off") {
    const messages = {
      pending: "Workers AI is preparing advice.",
      busy: "An earlier inference is still running.",
      quota: "The model call quota has been reached.",
      timeout: "The advisory deadline elapsed.",
      invalid: "Workers AI returned invalid advice.",
      unavailable: "Workers AI is currently unavailable.",
    } as const;
    contents.unshift(element("p", messages[outcome.status], "meta"));
  }
  if (advice.recommendations.length) {
    const items = element("ul", "");
    for (const item of advice.recommendations) {
      const finding = audit.report.findings.find(
        ({ id }) => id === item.findingId,
      );
      if (finding)
        items.append(
          element("li", `${RULES[finding.ruleId].label}: ${item.advice}`),
        );
    }
    contents.push(items);
  }
  for (const limitation of advice.limitations)
    contents.push(element("p", limitation, "meta"));
  palette.replaceChildren(...contents);
}

function render(state: SessionView) {
  const snapshotChanged =
    !view ||
    view.snapshotVersion !== state.snapshotVersion ||
    view.revision.split(":")[0] !== state.revision.split(":")[0];
  reconnecting = false;
  reconnectDelay = 1000;
  view = state;
  workspace.hidden = false;
  signIn.hidden = true;
  get("gate").dataset.tone = state.effective.gate;
  get("gate-value").textContent = title(state.effective.gate);
  const failures =
    state.audit?.report.findings.filter((finding) => finding.status === "fail")
      .length ?? 0;
  const unknown =
    state.audit?.report.findings.filter(
      (finding) => finding.status === "unknown",
    ).length ?? 0;
  const covered = Object.keys(state.effective.covered).length;
  get("gate-details").textContent = state.audit?.current
    ? `${failures} raw failures · ${covered} covered · ${unknown} unknown`
    : state.snapshot
      ? "Current snapshot needs an audit."
      : "Load an example to begin.";
  get("version").textContent = state.snapshot
    ? `v${state.snapshotVersion} · ${state.snapshot.files.length} files · ${POLICY_VERSION}`
    : "No snapshot loaded";
  if (snapshotChanged) {
    refreshEditor(state.snapshot);
    closeException();
  }
  renderFindings(state);
  renderExceptions(state);
  renderChat(state);
  controls();
  scheduleRefresh(state);
}

function scheduleRefresh(state: SessionView) {
  if (timer !== undefined) clearTimeout(timer);
  const pending =
    state.audit?.current && state.audit.advice.status === "pending";
  const now = Date.now();
  const expiry = Math.min(
    Date.parse(state.expiresAt),
    ...state.exceptions
      .filter((item) => item.status === "approved" || item.status === "pending")
      .map((item) => Date.parse(item.expiresAt))
      .filter((time) => time > now),
  );
  timer = setTimeout(
    () => void refresh(),
    pending ? 750 : Math.max(100, expiry - now + 100),
  );
}

async function refresh() {
  if (timer !== undefined) clearTimeout(timer);
  if (busy) {
    timer = setTimeout(() => void refresh(), 1000);
    return;
  }
  const before = view;
  try {
    const state = await api<SessionView>("state");
    if (view === before && !busy) render(state);
  } catch (error) {
    if (view !== before || busy) return;
    if (error instanceof ApiFailure && error.status === 401) {
      view = null;
      await start();
    } else if (before) {
      reconnecting = true;
      get("gate").dataset.tone = "incomplete";
      get("gate-value").textContent = "Unavailable";
      get("gate-details").textContent =
        "Reconnecting to verify the current gate.";
      renderFindings({
        ...before,
        effective: { gate: "incomplete", covered: {} },
      });
      renderExceptions(before);
      controls();
      timer = setTimeout(() => void refresh(), reconnectDelay);
      reconnectDelay = Math.min(2 * reconnectDelay, 5000);
    }
  }
}

async function operation(work: () => Promise<unknown>, focus?: HTMLElement) {
  if (busy || reconnecting) return;
  busy = true;
  controls();
  setError();
  try {
    await work();
    if (focus) {
      focus.tabIndex = -1;
      focus.focus();
    }
  } catch (error) {
    setError(error);
    if (error instanceof ApiFailure && error.status === 409) {
      try {
        render(await api<SessionView>("state"));
      } catch {
        /* Preserve the original conflict message. */
      }
    }
  } finally {
    busy = false;
    controls();
    if (view) {
      // Rendered finding and decision buttons follow the same mutation lock.
      for (const node of document.querySelectorAll<HTMLButtonElement>(
        "#findings button, #exception-list button",
      ))
        node.disabled = reconnecting;
    }
  }
}

async function mutate(path: string, body: object = {}) {
  if (!view) return;
  render(await api<SessionView>(path, { revision: view.revision, ...body }));
}

async function start(accessKey?: string) {
  setError();
  try {
    render(
      await api<SessionView>(
        "session",
        accessKey === undefined ? {} : { accessKey },
      ),
    );
  } catch (error) {
    if (error instanceof ApiFailure && error.status === 401) {
      view = null;
      workspace.hidden = true;
      signIn.hidden = false;
      get("access-key").focus();
      if (accessKey !== undefined) setError(error);
    } else setError(error);
  }
}

get<HTMLFormElement>("signin-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const input = get<HTMLInputElement>("access-key");
  const key = input.value;
  input.value = "";
  void operation(() => start(key));
});
get("load").addEventListener(
  "click",
  () =>
    void operation(async () => {
      await mutate("snapshot", {
        snapshot: fixtures[fixture.value as keyof typeof fixtures],
      });
      status.textContent = "Example loaded.";
    }),
);
get("audit").addEventListener(
  "click",
  () =>
    void operation(async () => {
      await mutate("audit");
      status.textContent = `Audit recorded. Effective gate ${view?.effective.gate}.`;
    }, get("report-title")),
);
get<HTMLFormElement>("chat-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void operation(async () => {
    await mutate("chat", { question: question.value });
    question.value = "";
    status.textContent = "Chat request recorded.";
  }, question);
});
file.addEventListener("change", () => {
  source.value = draft[Number(file.value)]?.text ?? "";
});
source.addEventListener("input", () => {
  const active = draft[Number(file.value)];
  if (active) active.text = source.value;
});
get<HTMLFormElement>("edit-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void operation(async () => {
    await mutate("snapshot", { snapshot: { schemaVersion: 1, files: draft } });
    status.textContent = "Snapshot saved. Run an audit to update the gate.";
  });
});
get("discard").addEventListener("click", () =>
  refreshEditor(view?.snapshot ?? null),
);
exceptionForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!exceptionTarget) return;
  const findingId = exceptionTarget.id;
  void operation(async () => {
    await mutate("exceptions", {
      findingId,
      reason: reason.value,
      ttlMinutes: ttl.valueAsNumber,
    });
    closeException();
    status.textContent = "Exception requested. Awaiting explicit approval.";
  }, get("exception-title"));
});
get("cancel-exception").addEventListener("click", () => {
  closeException();
  const heading = get("exception-title");
  heading.tabIndex = -1;
  heading.focus();
});
get("reset").addEventListener("click", () => {
  if (
    !view ||
    !window.confirm(
      "Delete the snapshot, audit, chat and exceptions for this session?",
    )
  )
    return;
  void operation(async () => {
    await api("reset", { revision: view!.revision, confirm: true });
    view = null;
    workspace.hidden = true;
    await start();
    status.textContent = "Session reset.";
  }, get("page-title"));
});
document.addEventListener("visibilitychange", () => {
  if (view && document.visibilityState === "visible") void refresh();
});
void start();
