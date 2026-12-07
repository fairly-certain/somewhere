import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pageHtml = fs.readFileSync(path.join(here, "page.html"), "utf8");
const scriptMatch = pageHtml.match(/<script>([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, "page.html must contain an inline <script>");
const inlineScript = scriptMatch[1];

class FakeClassList {
  constructor(node) {
    this.node = node;
    this.set = new Set();
  }
  _syncFrom(str) {
    this.set = new Set(String(str || "").split(/\s+/).filter(Boolean));
  }
  _syncTo() {
    this.node._className = Array.from(this.set).join(" ");
  }
  add(...names) {
    for (const n of names) if (n) this.set.add(n);
    this._syncTo();
  }
  remove(...names) {
    for (const n of names) this.set.delete(n);
    this._syncTo();
  }
  contains(name) {
    return this.set.has(name);
  }
}

class FakeElement {
  constructor(tag, id = "") {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.children = [];
    this.parentNode = null;
    this.attrs = {};
    this.style = {};
    this.disabled = false;
    this.value = "";
    this.type = "";
    this._text = "";
    this._className = "";
    this.classList = new FakeClassList(this);
    this.listeners = new Map();
    this.onclick = null;
    this.offsetWidth = 100;
  }
  get className() { return this._className; }
  set className(val) {
    this._className = String(val || "");
    this.classList._syncFrom(this._className);
  }
  get textContent() {
    if (this.children.length === 0) return this._text;
    return this.children.map((c) => c.textContent).join("");
  }
  set textContent(val) {
    this.children = [];
    this._text = String(val ?? "");
  }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  setAttribute(name, val) { this.attrs[name] = String(val); }
  getAttribute(name) { return this.attrs[name] ?? null; }
  removeAttribute(name) { delete this.attrs[name]; }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  click() {
    if (this.disabled) return;
    if (typeof this.onclick === "function") this.onclick({ currentTarget: this, target: this });
    for (const fn of this.listeners.get("click") || []) fn({ currentTarget: this, target: this });
  }
  createTHead() {
    const thead = new FakeElement("thead");
    this.appendChild(thead);
    return thead;
  }
  createTBody() {
    const tbody = new FakeElement("tbody");
    this.appendChild(tbody);
    return tbody;
  }
  insertRow() {
    const tr = new FakeElement("tr");
    this.appendChild(tr);
    return tr;
  }
  insertCell() {
    const td = new FakeElement("td");
    this.appendChild(td);
    return td;
  }
  matches(selector) {
    return selector.split(",").some((part) => {
      const s = part.trim();
      const [tagAndClass] = s.split("[");
      const parts = tagAndClass.split(".");
      const tag = parts[0];
      const classes = parts.slice(1);
      if (tag && tag.toUpperCase() !== this.tagName) return false;
      return classes.every((c) => this.classList.contains(c));
    });
  }
  closest(selector) {
    let cur = this;
    while (cur) {
      if (cur.matches(selector)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const child of node.children) {
        if (child.matches(selector)) out.push(child);
        walk(child);
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

function createHarness(fetchImpl) {
  const byId = new Map();
  const root = new FakeElement("body");
  const make = (tag, id, cls = "") => {
    const node = new FakeElement(tag, id);
    if (cls) node.className = cls;
    if (id) byId.set(id, node);
    return node;
  };

  root.appendChild(make("div", "daemon-meta", "meta"));
  root.appendChild(make("datalist", "peer-versions"));

  const issuesSec = make("section", "issues-section");
  issuesSec.hidden = true;
  issuesSec.appendChild(make("span", "issue-count", "badge warn"));
  issuesSec.appendChild(make("div", "issues-list"));
  root.appendChild(issuesSec);

  const convergeSec = make("section", "converge-section");
  const convergeControls = make("div", "converge-controls", "controls");
  convergeControls.appendChild(make("input", "converge-version"));
  convergeControls.appendChild(make("button", "btn-converge", "primary"));
  byId.get("btn-converge").textContent = "Converge Fleet";
  convergeControls.appendChild(make("button", "btn-refresh"));
  byId.get("btn-refresh").textContent = "Refresh Snapshot";
  convergeSec.appendChild(convergeControls);
  convergeSec.appendChild(make("div", "converge-status", "meta"));
  root.appendChild(convergeSec);

  const treeSec = make("section", "tree-section");
  treeSec.appendChild(make("span", "peer-count"));
  treeSec.appendChild(make("div", "fleet-tree"));
  root.appendChild(treeSec);

  const decSec = make("section", "decisions-section");
  decSec.appendChild(make("span", "decision-count"));
  decSec.appendChild(make("div", "decisions-list"));
  root.appendChild(decSec);

  const qSec = make("section", "quarantine-section");
  qSec.appendChild(make("span", "quarantine-count"));
  const qControls = make("div", "quarantine-controls", "controls");
  qControls.appendChild(make("input", "quarantine-version"));
  qControls.appendChild(make("input", "quarantine-reason"));
  qControls.appendChild(make("button", "btn-quarantine", "danger"));
  byId.get("btn-quarantine").textContent = "Quarantine";
  qSec.appendChild(qControls);
  qSec.appendChild(make("div", "quarantine-list"));
  root.appendChild(qSec);

  root.appendChild(make("div", "status-bar"));

  const docListeners = new Map();
  const winListeners = new Map();
  const timers = [];
  let nextTimerId = 1;

  const document = {
    hidden: false,
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new FakeElement(tag),
    querySelector: (sel) => root.querySelector(sel),
    querySelectorAll: (sel) => root.querySelectorAll(sel),
    addEventListener: (type, fn) => {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatch: (type, event) => {
      for (const fn of docListeners.get(type) || []) fn(event);
    }
  };

  const storage = new Map();
  const windowObj = {
    location: { hash: "#token=test-token" },
    addEventListener: (type, fn) => {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    }
  };

  const sandbox = {
    window: windowObj,
    document,
    URLSearchParams,
    AbortController,
    TextDecoder,
    sessionStorage: {
      getItem: (k) => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, String(v))
    },
    fetch: fetchImpl,
    setTimeout: (fn, ms) => {
      const id = nextTimerId++;
      timers.push({ id, fn, ms, interval: false, cleared: false });
      return id;
    },
    clearTimeout: (id) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.cleared = true;
    },
    setInterval: (fn, ms) => {
      const id = nextTimerId++;
      timers.push({ id, fn, ms, interval: true, cleared: false });
      return id;
    },
    clearInterval: (id) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.cleared = true;
    }
  };

  vm.runInNewContext(inlineScript, sandbox);
  return { byId, document, timers, root };
}

const flushMicrotasks = () => new Promise((r) => setImmediate(r));

test("page.html preserves branding, dark mode, live regions, datalist, and skeleton rows", () => {
  assert.ok(pageHtml.includes("<title>Somewhere</title>"));
  assert.ok(!pageHtml.includes("Forge"), "must not contain legacy Forge branding");
  assert.ok(!pageHtml.includes("forged"), "must not contain legacy forged labels");
  assert.ok(pageHtml.includes("@media (prefers-color-scheme: dark)"));
  assert.ok(pageHtml.includes("--bg: #15161a;"));
  assert.ok(pageHtml.includes("--surface: #1d1f25;"));
  assert.ok(pageHtml.includes('id="status-bar" role="status" aria-live="polite"'));
  assert.ok(pageHtml.includes('<datalist id="peer-versions"></datalist>'));
  assert.ok(pageHtml.includes('id="converge-version" list="peer-versions"'));
  assert.ok(pageHtml.includes('id="quarantine-version" list="peer-versions"'));
  assert.ok(pageHtml.includes('class="skeleton-row"'));
});

test("page.html populates datalist, enforces optimistic UI + rollback, 2-click arming, clear quarantine, and SSE", async () => {
  const calls = [];
  let failNextAnswer = true;
  let resolveAnswer;
  let sseReads = 0;
  let releaseSseFrame;

  const sampleSnapshot = () => ({
    daemon: { id: "dmn-1", epoch: 4, build: "v0.44.0" },
    peers: [
      { display_name: "mac", node_role: "workstation", release: { version: "v0.43.0" } },
      { display_name: "gw", node_role: "gateway", release: { version: "v0.44.0" } }
    ],
    decisions: [
      { operation: "op_1", capability: "fleet.converge.v1", summary: "Approve rollout" }
    ],
    updates: [
      { kind: "quarantine", key: "quarantine:v0.42.0", version: "v0.42.0", quarantined: true, reason: "broken build" }
    ]
  });

  const fakeFetch = async (url, opts = {}) => {
    calls.push({ url, method: opts.method || "GET", body: opts.body, headers: opts.headers });
    if (url === "/ui/api/events") {
      return {
        ok: true,
        status: 200,
        body: {
          getReader() {
            return {
              async read() {
                sseReads += 1;
                if (sseReads === 1) {
                  await new Promise((r) => { releaseSseFrame = r; });
                  return { done: false, value: new TextEncoder().encode("event: updates\ndata: {\"seq\":1}\n\n") };
                }
                return new Promise(() => {});
              }
            };
          }
        }
      };
    }
    if (url === "/ui/api/snapshot") {
      return { ok: true, status: 200, text: async () => JSON.stringify(sampleSnapshot()) };
    }
    if (url.startsWith("/ui/api/decisions/")) {
      await new Promise((r) => { resolveAnswer = r; });
      if (failNextAnswer) {
        failNextAnswer = false;
        return { ok: false, status: 500, statusText: "Internal Error", text: async () => JSON.stringify({ error: { message: "boom" } }) };
      }
      return { ok: true, status: 202, text: async () => JSON.stringify({ id: "op_1" }) };
    }
    if (url === "/ui/api/converge") {
      return { ok: true, status: 202, text: async () => JSON.stringify({ id: "op_conv" }) };
    }
    if (url === "/ui/api/quarantine") {
      return { ok: true, status: 202, text: async () => JSON.stringify({ ok: true }) };
    }
    return { ok: false, status: 404, statusText: "Not Found", text: async () => "{}" };
  };

  const { byId, document, timers } = createHarness(fakeFetch);
  await flushMicrotasks();
  await flushMicrotasks();

  // 1. Datalist populated with unique sorted versions from peers + daemon + updates.
  const versionOpts = byId.get("peer-versions").children.map((o) => o.value);
  assert.deepEqual(versionOpts, ["v0.42.0", "v0.43.0", "v0.44.0"]);
  assert.match(byId.get("daemon-meta").textContent, /live \(SSE\)/);

  // 2. Optimistic UI + rollback on error for Approve.
  const decisionRow = byId.get("decisions-list").querySelector(".decision-row");
  const decisionButtons = decisionRow.querySelectorAll("button");
  const approveBtn = decisionButtons.find((b) => b.textContent === "Approve");
  const alwaysBtn = decisionButtons.find((b) => b.textContent === "Always");
  const denyBtn = decisionButtons.find((b) => b.textContent === "Deny");

  approveBtn.click();
  assert.equal(approveBtn.disabled, true, "control group must disable immediately");
  assert.equal(alwaysBtn.disabled, true, "sibling controls in group must disable immediately");
  assert.equal(decisionRow.classList.contains("sending"), true);
  assert.equal(decisionRow.querySelector(".row-status").textContent, "sending…");

  resolveAnswer();
  await flushMicrotasks();
  await flushMicrotasks();

  assert.equal(decisionRow.classList.contains("sending"), false, "rollback removes sending state");
  assert.equal(decisionRow.querySelector(".row-status").textContent, "", "rollback clears sending badge");
  assert.equal(approveBtn.disabled, false, "control group re-enables on error");
  assert.match(byId.get("status-bar").textContent, /error: boom/);

  // 3. 2-click arming for Always (and Deny / Converge / Quarantine).
  const answerCallsBefore = calls.filter((c) => c.url.startsWith("/ui/api/decisions/")).length;
  alwaysBtn.click();
  assert.equal(alwaysBtn.classList.contains("armed"), true);
  assert.match(alwaysBtn.textContent, /Confirm always \(5s\)/);
  assert.equal(calls.filter((c) => c.url.startsWith("/ui/api/decisions/")).length, answerCallsBefore);

  // While armed, SSE frame must defer background refresh instead of wiping armed button.
  const snapCallsBeforeSse = calls.filter((c) => c.url === "/ui/api/snapshot").length;
  releaseSseFrame();
  await flushMicrotasks();
  const debounceTimer = timers.find((t) => !t.cleared && !t.interval && t.ms === 150);
  assert.ok(debounceTimer, "SSE data frame should schedule debounced background refresh");
  debounceTimer.fn();
  await flushMicrotasks();
  assert.equal(
    calls.filter((c) => c.url === "/ui/api/snapshot").length,
    snapCallsBeforeSse,
    "background refresh must be deferred while a button is armed"
  );

  // Escape disarms Always and flushes the deferred refresh.
  document.dispatch("keydown", { key: "Escape" });
  await flushMicrotasks();
  assert.equal(alwaysBtn.classList.contains("armed"), false);
  assert.equal(
    calls.filter((c) => c.url === "/ui/api/snapshot").length,
    snapCallsBeforeSse + 1,
    "deferred refresh runs once disarmed"
  );

  // 4. Converge Fleet 2-click arming & dispatch.
  byId.get("converge-version").value = "v0.44.0";
  const convergeBtn = byId.get("btn-converge");
  convergeBtn.click();
  assert.equal(convergeBtn.classList.contains("armed"), true);
  assert.match(convergeBtn.textContent, /Confirm converge \(5s\)/);
  assert.equal(calls.filter((c) => c.url === "/ui/api/converge").length, 0);

  convergeBtn.click();
  await flushMicrotasks();
  await flushMicrotasks();
  assert.equal(calls.filter((c) => c.url === "/ui/api/converge").length, 1);
  assert.match(byId.get("converge-status").textContent, /Dispatched: op_conv/);

  // 5. Quarantine Clear button (2-click armed) sends clear: true.
  const clearBtn = byId.get("quarantine-list").querySelector("button");
  assert.equal(clearBtn.textContent, "Clear");
  clearBtn.click();
  assert.equal(clearBtn.classList.contains("armed"), true);
  clearBtn.click();
  await flushMicrotasks();
  await flushMicrotasks();
  const qCall = calls.find((c) => c.url === "/ui/api/quarantine");
  assert.ok(qCall, "Clear must POST to /ui/api/quarantine");
  assert.deepEqual(JSON.parse(qCall.body), {
    version: "v0.42.0",
    reason: "Cleared via Web UI",
    clear: true
  });

  // 6. Deny also requires 2-click arming.
  const freshDeny = byId.get("decisions-list").querySelectorAll("button").find((b) => b.textContent === "Deny");
  freshDeny.click();
  assert.equal(freshDeny.classList.contains("armed"), true);
  assert.match(freshDeny.textContent, /Confirm deny \(5s\)/);
});

test("page.html renders common swd issues from /ui/api/snapshot and hides when empty", async () => {
  let snapshotIssues = [
    {
      id: "readiness:daemon:clock sync",
      category: "diagnostic",
      severity: "warn",
      title: "host: clock sync",
      detail: "System clock offset is 2.400s (chrony).",
      hint: "sudo timedatectl set-ntp true"
    },
    {
      id: "alert:SW_UNTRACKED_CLOUD_RESOURCES:boat/orphan",
      category: "alert",
      severity: "critical",
      title: "SW_UNTRACKED_CLOUD_RESOURCES (boat/orphan)",
      detail: "Untracked cloud resource running",
      stale: true
    }
  ];
  const { byId } = createHarness(async (url) => {
    if (url === "/ui/api/snapshot") {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({
          daemon: { id: "dmn_issues", epoch: 1, build: "v0.44.0" },
          peers: [],
          decisions: [],
          updates: [],
          issues: snapshotIssues
        })
      };
    }
    if (url === "/ui/api/events") return new Promise(() => {});
    throw new Error("unexpected url: " + url);
  });

  await flushMicrotasks();
  await flushMicrotasks();
  assert.equal(byId.get("issues-section").hidden, false);
  assert.equal(byId.get("issue-count").textContent, "2");
  assert.equal(byId.get("issue-count").className, "badge halt");
  assert.match(byId.get("issues-list").textContent, /host: clock sync/);
  assert.match(byId.get("issues-list").textContent, /sudo timedatectl set-ntp true/);
  assert.match(byId.get("issues-list").textContent, /SW_UNTRACKED_CLOUD_RESOURCES/);

  snapshotIssues = [];
  byId.get("btn-refresh").click();
  await flushMicrotasks();
  await flushMicrotasks();
  assert.equal(byId.get("issues-section").hidden, true);
  assert.equal(byId.get("issue-count").textContent, "0");
});
