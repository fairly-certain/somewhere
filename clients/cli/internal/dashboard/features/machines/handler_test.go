package machines

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/forward"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
)

type stubSource struct{}

func (stubSource) Detail(context.Context, string, string) (Detail, error) {
	return Detail{Machine: Machine{Name: "int-1", State: "stopped", Provider: "firecracker"}}, nil
}
func (stubSource) Component(context.Context, string, string, string, string) error { return nil }
func (stubSource) Connect(context.Context, string, string, string, []forward.Port) (forward.Session, error) {
	return forward.Session{}, nil
}
func (stubSource) Resources(context.Context, string) (capacity.Report, error) {
	return capacity.Report{}, nil
}
func (stubSource) Wake(context.Context, string, string) (WakeResult, error) {
	return WakeResult{State: "running"}, nil
}

func TestWorkbenchPageAssetsAndNoBlockingConfirm(t *testing.T) {
	mux := http.NewServeMux()
	if err := Register(mux, stubSource{}); err != nil {
		t.Fatal(err)
	}

	pageRec := httptest.NewRecorder()
	mux.ServeHTTP(pageRec, httptest.NewRequest(http.MethodGet, "/hosts/lab/machines/int-1", nil))
	if pageRec.Code != http.StatusOK {
		t.Fatalf("page status=%d", pageRec.Code)
	}
	page := pageRec.Body.String()
	for _, want := range []string{
		`<details id="provenance-details" class="provenance-details" hidden>`,
		`<summary>Base &amp; provenance details</summary>`,
		`<dl id="provenance-metadata"></dl>`,
		`id="copy-terminal"`,
		`id="wake"`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q in workbench page:\n%s", want, page)
		}
	}

	actionsRec := httptest.NewRecorder()
	mux.ServeHTTP(actionsRec, httptest.NewRequest(http.MethodGet, "/static/machines/actions.js", nil))
	if actionsRec.Code != http.StatusOK {
		t.Fatalf("actions.js status=%d", actionsRec.Code)
	}
	if strings.Contains(actionsRec.Body.String(), "confirm(") {
		t.Fatalf("actions.js must not use blocking browser confirm():\n%s", actionsRec.Body.String())
	}

	cssRec := httptest.NewRecorder()
	mux.ServeHTTP(cssRec, httptest.NewRequest(http.MethodGet, "/static/machines/workbench.css", nil))
	if cssRec.Code != http.StatusOK {
		t.Fatalf("workbench.css status=%d", cssRec.Code)
	}
	for _, want := range []string{".copied", ".armed", ".provenance-details", ".log-separator"} {
		if !strings.Contains(cssRec.Body.String(), want) {
			t.Fatalf("missing %q in workbench.css", want)
		}
	}
}

func TestWorkbenchActionsAndProvenanceDisclosureBehavior(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is optional for Go-only test hosts")
	}
	script := `
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";

const timers = [];
let nextId = 1;
globalThis.setTimeout = (fn, ms) => { const id = nextId++; timers.push({ id, fn, ms, interval: false, cleared: false }); return id; };
globalThis.clearTimeout = (id) => { const t = timers.find(x => x.id === id); if (t) t.cleared = true; };
globalThis.setInterval = (fn, ms) => { const id = nextId++; timers.push({ id, fn, ms, interval: true, cleared: false }); return id; };
globalThis.clearInterval = (id) => { const t = timers.find(x => x.id === id); if (t) t.cleared = true; };

function makeEl(tag, id = "") {
  const classes = new Set();
  return {
    tagName: tag.toUpperCase(),
    id,
    attrs: {},
    dataset: {},
    children: [],
    listeners: {},
    disabled: false,
    hidden: false,
    open: false,
    href: "",
    _text: "",
    classList: {
      add: (...xs) => xs.forEach(x => classes.add(x)),
      remove: (...xs) => xs.forEach(x => classes.delete(x)),
      contains: x => classes.has(x)
    },
    get textContent() { return this.children.length ? this.children.map(c => c.textContent).join("") : this._text; },
    set textContent(v) { this.children = []; this._text = String(v ?? ""); },
    append(...nodes) { this.children.push(...nodes); },
    replaceChildren(...nodes) { this.children = [...nodes]; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    removeAttribute(k) { delete this.attrs[k]; if (k === "href") this.href = ""; },
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); },
    after() {}
  };
}

const byId = new Map();
for (const [id, tag] of [
  ["status", "p"], ["metadata", "dl"], ["provenance-details", "details"], ["provenance-metadata", "dl"],
  ["terminal", "pre"], ["editor", "a"], ["connect-command", "pre"], ["connect", "button"],
  ["disconnect", "button"], ["progress", "p"], ["phases", "ol"], ["database", "p"],
  ["repositories", "tbody"], ["api", "a"], ["frontend", "a"], ["services", "div"],
  ["wake", "button"], ["copy-terminal", "button"], ["capacity", "p"]
]) {
  byId.set(id, makeEl(tag, id));
}
byId.get("wake").textContent = "Wake machine";
byId.get("copy-terminal").textContent = "Copy terminal command";
byId.get("provenance-details").hidden = true;

const docListeners = {};
globalThis.document = {
  body: { dataset: { host: "lab", machine: "int-1" } },
  getElementById: id => byId.get(id) || null,
  createElement: tag => makeEl(tag),
  addEventListener: (type, fn) => { (docListeners[type] ||= []).push(fn); }
};

let copiedText = null;
Object.defineProperty(globalThis, "navigator", {
  configurable: true,
  value: {
    clipboard: {
      writeText: async (text) => { copiedText = text; }
    }
  }
});

let confirmCalled = false;
globalThis.confirm = () => { confirmCalled = true; return true; };

const fetchCalls = [];
let detailPayload = {
  local: true,
  ssh: "ubuntu@10.0.0.5",
  source: "daemon",
  cpu_limit: "4",
  memory_limit: "8GiB",
  machine: {
    name: "int-1",
    state: "stopped",
    provider: "firecracker",
    sw_version: "v0.44.0",
    username: "ubuntu",
    resources: {
      measured_memory_bytes: 2 * 1024 ** 3,
      limit_bytes: 8 * 1024 ** 3,
      reservation_bytes: 4 * 1024 ** 3,
      snapshot_reservation_bytes: 1024 ** 3,
      saved_state_bytes: 1024 ** 3,
      saved_state_physical_bytes: 512 * 1024 ** 2,
      observed_at: "2026-12-01T10:00:00Z"
    },
    clone_source: { publication_id: "pub-1", generation_id: "gen-1", seal_id: "seal-1" },
    base_summary: {
      generation_id: "gen-2",
      source_kind: "remote",
      state: "current",
      repository_count: 3,
      changed: 0,
      unavailable: 0,
      sw_version: "v0.44.0"
    }
  }
};

globalThis.fetch = async (url, opts = {}) => {
  fetchCalls.push({ url, method: opts.method || "GET" });
  if (url.endsWith("/resources")) {
    return { ok: true, json: async () => ({ total_mib: 16384, available_mib: 4096, warning: "Low host memory." }) };
  }
  if (url.endsWith("/wake")) {
    detailPayload.machine.state = "running";
    return { ok: true, json: async () => ({ state: "running" }) };
  }
  return { ok: true, json: async () => detailPayload };
};

const detailMod = await import(pathToFileURL(path.resolve("assets/detail.js")).href);
const actionsMod = await import(pathToFileURL(path.resolve("assets/actions.js")).href);

// 1. Progressive disclosure in detail.js: primary vs provenance metadata + open state preservation.
await detailMod.refresh();
const primaryTerms = byId.get("metadata").children.filter(c => c.tagName === "DT").map(c => c.textContent);
const provTerms = byId.get("provenance-metadata").children.filter(c => c.tagName === "DT").map(c => c.textContent);
assert.ok(primaryTerms.includes("State"));
assert.ok(primaryTerms.includes("Base freshness"));
assert.ok(!primaryTerms.includes("Copied disk generation"), "provenance must not be in flat primary <dl>");
assert.ok(provTerms.includes("Copied disk generation"));
assert.ok(provTerms.includes("Selected base generation"));
assert.ok(provTerms.includes("Saved state logical"));
assert.equal(byId.get("provenance-details").hidden, false);

byId.get("provenance-details").open = true;
await detailMod.refresh();
assert.equal(byId.get("provenance-details").open, true, "refresh must preserve open state of provenance <details>");

// 2. actions.js: #copy-terminal adds .copied flash and restores after timeout.
actionsMod.actions();
const copyBtn = byId.get("copy-terminal");
copyBtn.listeners.click[0]({ currentTarget: copyBtn });
await new Promise(r => setImmediate(r));
assert.equal(copiedText, "ssh ubuntu@10.0.0.5");
assert.equal(copyBtn.classList.contains("copied"), true);
assert.equal(copyBtn.textContent, "Copied");
const copyReset = timers.find(t => !t.cleared && t.ms === 900);
assert.ok(copyReset, "expected 900ms copy flash reset timer");
copyReset.fn();
assert.equal(copyBtn.classList.contains("copied"), false);
assert.equal(copyBtn.textContent, "Copy terminal command");

// 3. actions.js: #wake uses 2-click inline arming instead of blocking confirm().
const wakeBtn = byId.get("wake");
await wakeBtn.listeners.click[0]({ currentTarget: wakeBtn });
assert.equal(confirmCalled, false, "blocking confirm() must never be called");
assert.equal(wakeBtn.classList.contains("armed"), true, "first click must arm wake button");
assert.match(wakeBtn.textContent, /Confirm wake \(5s\)/);
assert.match(byId.get("status").textContent, /Low host memory/);
assert.equal(fetchCalls.filter(c => c.url.endsWith("/wake")).length, 0);

// Background refresh while armed must not overwrite warning status.
await detailMod.refresh();
assert.match(byId.get("status").textContent, /Low host memory/);

// Second click while armed disarms and sends POST /wake.
await wakeBtn.listeners.click[0]({ currentTarget: wakeBtn });
assert.equal(wakeBtn.classList.contains("armed"), false);
assert.equal(fetchCalls.filter(c => c.url.endsWith("/wake")).length, 1);
assert.equal(wakeBtn.hidden, true, "wake button hides once running");
`
	cmd := exec.Command(node, "--input-type=module", "-e", script)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("workbench actions/detail behavior test failed: %v\n%s", err, output)
	}
}
