package logs

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

type failedSource struct{ calls int }

func (s *failedSource) Logs(context.Context, string, string, Options) (Batch, error) {
	s.calls++
	return Batch{}, errors.New("sleeping guests are not woken")
}
func TestLogStreamsAreBoundedAndCancelled(t *testing.T) {
	source := &failedSource{}
	handler := Handler{Source: source, slots: make(chan struct{}, 8)}
	for range 8 {
		handler.slots <- struct{}{}
	}
	recorder := httptest.NewRecorder()
	handler.stream(recorder, httptest.NewRequest(http.MethodGet, "/logs?components=api", nil))
	if recorder.Code != http.StatusTooManyRequests || source.calls != 0 {
		t.Fatalf("limit code=%d calls=%d", recorder.Code, source.calls)
	}
	<-handler.slots
	recorder = httptest.NewRecorder()
	handler.stream(recorder, httptest.NewRequest(http.MethodGet, "/logs?components=../../private", nil))
	if recorder.Code != http.StatusBadRequest || source.calls != 0 {
		t.Fatal("invalid log path accepted")
	}
	recorder = httptest.NewRecorder()
	handler.stream(recorder, httptest.NewRequest(http.MethodGet, "/logs?components=api", nil))
	if !strings.Contains(recorder.Body.String(), "event: failure") || source.calls != 1 || len(handler.slots) != 7 {
		t.Fatalf("stream=%s calls=%d slots=%d", recorder.Body.String(), source.calls, len(handler.slots))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	handler.Lifetime = ctx
	recorder = httptest.NewRecorder()
	handler.stream(recorder, httptest.NewRequest(http.MethodGet, "/logs?components=api", nil).WithContext(ctx))
	if source.calls != 1 {
		t.Fatal("cancelled stream polled a guest")
	}
}

func TestLogsClientGraceTimerBackoffAndBufferPreservation(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is optional for Go-only test hosts")
	}
	script := `
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";

const timers = [];
let nextTimerId = 1;
globalThis.setTimeout = (fn, ms) => {
  const id = nextTimerId++;
  timers.push({ id, fn, ms, cleared: false });
  return id;
};
globalThis.clearTimeout = (id) => {
  const t = timers.find(x => x.id === id);
  if (t) t.cleared = true;
};

const sources = [];
class FakeEventSource {
  constructor(url) {
    this.url = url;
    this.closed = false;
    this.listeners = {};
    this.onopen = null;
    this.onerror = null;
    sources.push(this);
  }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  emit(type, data) { for (const fn of this.listeners[type] || []) fn({ data }); }
  close() { this.closed = true; }
}
globalThis.EventSource = FakeEventSource;

const makeEl = (tag) => {
  const el = {
    tagName: tag.toUpperCase(),
    className: "",
    children: [],
    listeners: {},
    value: "",
    _text: "",
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); },
    appendChild(child) { this.children.push(child); return child; },
    removeChild(child) { this.children = this.children.filter(c => c !== child); return child; },
    get firstChild() { return this.children[0] || null; },
    get textContent() { return this.children.length ? this.children.map(c => c.textContent).join("") : this._text; },
    set textContent(v) { this.children = []; this._text = String(v ?? ""); }
  };
  return el;
};

const statusEl = makeEl("p");
const outputEl = makeEl("pre");
const stopBtn = makeEl("button");
const formEl = makeEl("form");
const compInput = makeEl("input"); compInput.value = "api,web";
const filterInput = makeEl("input"); filterInput.value = "";
const docListeners = {};

globalThis.document = {
  hidden: false,
  body: { dataset: { host: "lab", machine: "int-1" } },
  getElementById(id) {
    return { "log-status": statusEl, "logs": outputEl, "log-stop": stopBtn, "log-form": formEl, "log-components": compInput, "log-filter": filterInput }[id] || null;
  },
  createElement: (tag) => makeEl(tag),
  createTextNode: (text) => ({ textContent: String(text) }),
  addEventListener(type, fn) { (docListeners[type] ||= []).push(fn); }
};
globalThis.window = { addEventListener() {} };

const mod = await import(pathToFileURL(path.resolve("assets/client.js")).href);
mod.logs();

// 1. Start following logs.
formEl.listeners.submit[0]({ preventDefault() {} });
assert.equal(sources.length, 1);
sources[0].emit("logs", JSON.stringify([{ component: "api", message: "booted" }]));
assert.match(outputEl.textContent, /api \| booted/);

// 2. Hidden tab uses 30-60s grace timer instead of closing immediately.
document.hidden = true;
docListeners.visibilitychange[0]();
assert.equal(sources[0].closed, false, "stream must stay open during grace period");
const graceTimer = timers.find(t => !t.cleared && t.ms >= 30000 && t.ms <= 60000);
assert.ok(graceTimer, "expected 30-60s grace timer on tab hide");

// Returning before grace timer cancels it cleanly without closing stream.
document.hidden = false;
docListeners.visibilitychange[0]();
assert.equal(graceTimer.cleared, true, "returning before grace expiry must cancel timer");
assert.equal(sources[0].closed, false);

// Staying hidden past grace timer pauses stream; returning resumes and preserves buffer + dim separator.
document.hidden = true;
docListeners.visibilitychange[0]();
const graceTimer2 = timers.find(t => !t.cleared && t.ms >= 30000 && t.ms <= 60000);
graceTimer2.fn();
assert.equal(sources[0].closed, true, "stream closes after grace timer expires");
assert.match(statusEl.textContent, /Paused/);

document.hidden = false;
docListeners.visibilitychange[0]();
assert.equal(sources.length, 2, "returning after hidden pause must auto-resume");
assert.match(outputEl.textContent, /api \| booted/, "existing log buffer must be preserved");
assert.ok(outputEl.children.some(c => c.className === "log-separator"), "separator span must be appended");

// 3. onerror schedules exponential backoff reconnect with reconnecting status and preserves buffer.
sources[1].onerror();
assert.equal(sources[1].closed, true);
assert.match(statusEl.textContent, /reconnecting…/i);
const retry1 = timers.find(t => !t.cleared && t.ms === 1000);
assert.ok(retry1, "first backoff retry should be 1000ms");
retry1.fn();
assert.equal(sources.length, 3);

sources[2].onerror();
const retry2 = timers.find(t => !t.cleared && t.ms === 2000);
assert.ok(retry2, "second backoff retry should double to 2000ms");
retry2.fn();
assert.equal(sources.length, 4);
sources[3].emit("logs", JSON.stringify([{ component: "web", message: "ready" }]));
assert.match(outputEl.textContent, /api \| booted/, "buffer preserved across error reconnects");
assert.match(outputEl.textContent, /web \| ready/);
`
	cmd := exec.Command(node, "--input-type=module", "-e", script)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("logs client.js behavior test failed: %v\n%s", err, output)
	}
}
