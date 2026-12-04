package fleetview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type fakeFleet struct {
	calls    atomic.Int32
	snapshot Snapshot
	err      error
	block    chan struct{}
}

func (f *fakeFleet) Snapshot(context.Context) (Snapshot, error) {
	f.calls.Add(1)
	if f.block != nil {
		<-f.block
	}
	return f.snapshot, f.err
}

func sampleSnapshot() Snapshot {
	return Snapshot{GeneratedAt: time.Date(2026, 9, 6, 20, 0, 0, 0, time.UTC), Hosts: []Host{
		{Name: "mac", Local: true, Backend: "apple", SwVersion: "v0.11.2", Machines: []Machine{
			{Name: "int-9054", State: "running", Title: "INT-9054 — Add contact search", Ticket: "INT-9054", SwVersion: "v0.11.2", VersionStatus: "current",
				Idle: "4m0s", IdleReason: "no host activity", SleepAction: "kept", FrontendURL: "http://int-9054.localhost:30000/", MISURL: "http://int-9054.localhost:8080/mis/", SSH: "ssh int-9054.forge-apple"},
			{Name: "int-8920", State: "stopped", Ticket: "INT-8920", Title: "INT-8920 — trigger-service", SSH: "ssh int-8920.forge-apple"},
			{Name: "int-8806", State: "running", Ticket: "INT-8806", Idle: "79h0m0s", IdleReason: "no activity since boot", SleepAction: "would-stop", SSH: "ssh int-8806.forge-apple"},
		}},
		{Name: "maybe", Backend: "firecracker", Gateway: "forward", Error: "ssh: connect to host maybe port 22: No route to host", Machines: []Machine{}},
	}}
}

func newTestServer(t *testing.T, source Snapshotter, refresh time.Duration) *Server {
	t.Helper()
	server, err := New(Options{Fleet: source, Refresh: refresh, Version: "v0.11.2"})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func get(t *testing.T, server http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070"+path, nil))
	return recorder
}

func TestPageRendersHostsMachinesAndErrors(t *testing.T) {
	source := &fakeFleet{snapshot: sampleSnapshot()}
	server := newTestServer(t, source, time.Minute)
	get(t, server, "/api/fleet")
	response := get(t, server, "/")
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("status=%d headers=%v", response.Code, response.Header())
	}
	body := response.Body.String()
	for _, want := range []string{
		"<title>Somewhere fleet</title>", `data-refresh-ms="60000"`, "this host", "sw v0.11.2",
		"int-9054", `href="http://int-9054.localhost:30000/"`, `data-copy="ssh int-9054.forge-apple"`, "Add contact search", "sleeping soon",
		"No route to host", "gateway forward", "2 running · 1 stopped", `src="/static/app.js"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in page:\n%s", want, body)
		}
	}
	if strings.Contains(body, "INT-9054 — Add contact search") {
		t.Fatal("ticket key must not be repeated inside the title")
	}
	if strings.Count(body, "sleeping soon") != 1 {
		t.Fatalf("only the would-stop machine is sleeping soon: %d occurrences", strings.Count(body, "sleeping soon"))
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers=%v", response.Header())
	}
}

func TestFleetTemplateGuardsWebAndAPILinksIndependently(t *testing.T) {
	snap := Snapshot{GeneratedAt: time.Date(2026, 9, 6, 20, 0, 0, 0, time.UTC), Hosts: []Host{
		{Name: "h", Local: true, Machines: []Machine{
			{Name: "api-only", State: "running", MISURL: "http://api-only.localhost:8080/mis/"},
			{Name: "web-only", State: "running", FrontendURL: "http://web-only.localhost:30000/"},
		}},
	}}
	server := newTestServer(t, &fakeFleet{snapshot: snap}, time.Minute)
	get(t, server, "/api/fleet")
	body := get(t, server, "/fragment/fleet").Body.String()
	if !strings.Contains(body, `<a href="http://api-only.localhost:8080/mis/" target="_blank" rel="noopener">api</a>`) {
		t.Fatalf("expected MISURL-only machine to render api link:\n%s", body)
	}
	if strings.Contains(body, `href=""`) {
		t.Fatalf("FrontendURL-only machine must not render empty api href:\n%s", body)
	}
	if !strings.Contains(body, `<a href="http://web-only.localhost:30000/" target="_blank" rel="noopener">web</a>`) {
		t.Fatalf("expected FrontendURL-only machine to render web link:\n%s", body)
	}
}

func TestFragmentAPIStaticAndHealth(t *testing.T) {
	source := &fakeFleet{snapshot: sampleSnapshot()}
	server := newTestServer(t, source, time.Minute)
	fragment := get(t, server, "/fragment/fleet")
	if fragment.Code != http.StatusOK || strings.Contains(fragment.Body.String(), "<html") || !strings.Contains(fragment.Body.String(), `class="fleet"`) {
		t.Fatalf("fragment=%d %s", fragment.Code, fragment.Body.String())
	}
	api := get(t, server, "/api/fleet")
	if api.Code != http.StatusOK || api.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("api=%d %v", api.Code, api.Header())
	}
	var decoded Snapshot
	if err := json.Unmarshal(api.Body.Bytes(), &decoded); err != nil || len(decoded.Hosts) != 2 || decoded.Hosts[0].Machines[0].SSH != "ssh int-9054.forge-apple" {
		t.Fatalf("api body=%s err=%v", api.Body.String(), err)
	}
	for _, path := range []string{"/static/app.js", "/static/app.css"} {
		static := get(t, server, path)
		if static.Code != http.StatusOK || static.Body.Len() == 0 {
			t.Fatalf("%s=%d", path, static.Code)
		}
	}
	if health := get(t, server, "/healthz"); health.Code != http.StatusOK || strings.TrimSpace(health.Body.String()) != "ok" {
		t.Fatalf("health=%d %q", health.Code, health.Body.String())
	}
	if missing := get(t, server, "/nope"); missing.Code != http.StatusNotFound {
		t.Fatalf("unknown path=%d", missing.Code)
	}
	if source.calls.Load() != 1 {
		t.Fatalf("page, fragment and api must share one cached snapshot: calls=%d", source.calls.Load())
	}
}

func TestCacheRefreshesAfterTTLOnForceAndCollapsesConcurrentLoads(t *testing.T) {
	now := time.Date(2026, 9, 6, 20, 0, 0, 0, time.UTC)
	source := &fakeFleet{snapshot: sampleSnapshot()}
	server, err := New(Options{Fleet: source, Refresh: 10 * time.Second, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	get(t, server, "/api/fleet")
	get(t, server, "/api/fleet")
	if source.calls.Load() != 1 {
		t.Fatalf("calls=%d", source.calls.Load())
	}
	get(t, server, "/api/fleet?refresh=1")
	if source.calls.Load() != 2 {
		t.Fatalf("force refresh did not collect: calls=%d", source.calls.Load())
	}
	now = now.Add(11 * time.Second)
	get(t, server, "/api/fleet")
	if source.calls.Load() != 3 {
		t.Fatalf("expired cache did not collect: calls=%d", source.calls.Load())
	}

	// In a synctest bubble, the collection is released only once all five viewers wait.
	synctest.Test(t, func(t *testing.T) {
		blocking := &fakeFleet{snapshot: sampleSnapshot(), block: make(chan struct{})}
		server := newTestServer(t, blocking, time.Minute)
		var wg sync.WaitGroup
		for range 5 {
			wg.Go(func() { get(t, server, "/api/fleet") })
		}
		synctest.Wait()
		close(blocking.block)
		wg.Wait()
		if blocking.calls.Load() != 1 {
			t.Fatalf("concurrent viewers must share one collection: calls=%d", blocking.calls.Load())
		}
	})
}

func TestErrorsAreReportedNotHidden(t *testing.T) {
	source := &fakeFleet{err: errors.New("SW_FLEET_HOST_INVALID: bad host")}
	server := newTestServer(t, source, time.Minute)
	get(t, server, "/api/fleet")
	page := get(t, server, "/")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "SW_FLEET_HOST_INVALID") {
		t.Fatalf("page=%d %s", page.Code, page.Body.String())
	}
	api := get(t, server, "/api/fleet")
	if api.Code != http.StatusBadGateway || !strings.Contains(api.Body.String(), "bad host") {
		t.Fatalf("api=%d %s", api.Code, api.Body.String())
	}
	if _, err := New(Options{}); err == nil {
		t.Fatal("a server without a fleet source was accepted")
	}
}

type fakeActor struct {
	calls []string
	err   error
}

func (f *fakeActor) ActOn(_ context.Context, host, machine, action string, pid int) (ActionResult, error) {
	call := host + "/" + machine + "/" + action
	if pid != 0 {
		call += "/" + strconv.Itoa(pid)
	}
	f.calls = append(f.calls, call)
	if f.err != nil {
		return ActionResult{}, f.err
	}
	return ActionResult{Host: host, Machine: machine, Action: action, PID: pid, State: "running", Changed: true, Detail: "sent SIGTERM"}, nil
}

func post(t *testing.T, server http.Handler, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070"+path, nil)
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	server.ServeHTTP(recorder, request)
	return recorder
}

func TestActionsRequireHeaderCallActorAndInvalidateCache(t *testing.T) {
	source := &fakeFleet{snapshot: sampleSnapshot()}
	actor := &fakeActor{}
	server, err := New(Options{Fleet: source, Actions: actor, Refresh: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	get(t, server, "/api/fleet")
	page := get(t, server, "/").Body.String()
	if !strings.Contains(page, `data-action="sleep"`) || !strings.Contains(page, `data-action="wake"`) || !strings.Contains(page, `data-host="mac"`) || !strings.Contains(page, `data-machine="int-8920"`) {
		t.Fatalf("action buttons missing: %s", page)
	}
	if strings.Contains(page, `data-machine="base"`) {
		t.Fatal("base must not offer actions")
	}
	if source.calls.Load() != 1 {
		t.Fatalf("calls=%d", source.calls.Load())
	}
	forbidden := post(t, server, "/api/hosts/mac/machines/int-8920/wake", nil)
	if forbidden.Code != http.StatusForbidden || len(actor.calls) != 0 {
		t.Fatalf("missing header accepted: %d %v", forbidden.Code, actor.calls)
	}
	ok := post(t, server, "/api/hosts/mac/machines/int-8920/wake", map[string]string{"X-Sw-Action": "1"})
	if ok.Code != http.StatusOK || len(actor.calls) != 1 || actor.calls[0] != "mac/int-8920/wake" {
		t.Fatalf("code=%d body=%s calls=%v", ok.Code, ok.Body.String(), actor.calls)
	}
	var result ActionResult
	if err := json.Unmarshal(ok.Body.Bytes(), &result); err != nil || !result.Changed || result.State != "running" {
		t.Fatalf("body=%s", ok.Body.String())
	}
	get(t, server, "/api/fleet")
	if source.calls.Load() != 2 {
		t.Fatalf("an action must invalidate the cache: calls=%d", source.calls.Load())
	}
	qualified := post(t, server, "/api/hosts/mac/machines/apple%2Fint-8920/wake", map[string]string{"X-Sw-Action": "1"})
	if qualified.Code != http.StatusOK || actor.calls[len(actor.calls)-1] != "mac/apple/int-8920/wake" {
		t.Fatalf("qualified action code=%d calls=%v", qualified.Code, actor.calls)
	}
	actor.err = errors.New("SW_FLEET_ACTION_REFUSED: base is never woken")
	if refused := post(t, server, "/api/hosts/mac/machines/base/sleep", map[string]string{"X-Sw-Action": "1"}); refused.Code != http.StatusBadGateway && refused.Code != http.StatusBadRequest {
		t.Fatalf("refused=%d", refused.Code)
	}
	if bad := post(t, server, "/api/hosts/mac/machines/int-1/destroy", map[string]string{"X-Sw-Action": "1"}); bad.Code == http.StatusOK {
		t.Fatal("destroy must not succeed")
	}
	if wrongMethod := get(t, server, "/api/hosts/mac/machines/int-8920/wake"); wrongMethod.Code == http.StatusOK {
		t.Fatalf("GET performed an action: %d", wrongMethod.Code)
	}

	noActions := newTestServer(t, source, time.Minute)
	if strings.Contains(get(t, noActions, "/").Body.String(), `data-action=`) {
		t.Fatal("buttons rendered without an actor")
	}
	if disabled := post(t, noActions, "/api/hosts/mac/machines/int-8920/wake", map[string]string{"X-Sw-Action": "1"}); disabled.Code != http.StatusNotImplemented {
		t.Fatalf("disabled actions=%d", disabled.Code)
	}
}

func TestFleetServerRejectsDNSRebinding(t *testing.T) {
	source := &fakeFleet{snapshot: sampleSnapshot()}
	actor := &fakeActor{}
	server, err := New(Options{Fleet: source, Actions: actor, Refresh: time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "http://rebind.example:7070/api/fleet", nil)
	getReq.Header.Set("Origin", "http://rebind.example:7070")
	server.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusForbidden {
		t.Fatalf("DNS-rebound GET /api/fleet=%d body=%s", getRec.Code, getRec.Body.String())
	}

	postRec := httptest.NewRecorder()
	postReq := httptest.NewRequest(http.MethodPost, "http://rebind.example:7070/api/hosts/mac/machines/int-8920/wake", nil)
	postReq.Header.Set("Origin", "http://rebind.example:7070")
	postReq.Header.Set("X-Sw-Action", "1")
	server.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusForbidden || len(actor.calls) != 0 {
		t.Fatalf("DNS-rebound POST=%d calls=%v body=%s", postRec.Code, actor.calls, postRec.Body.String())
	}
}

func TestHealthColumnRendersStackStatus(t *testing.T) {
	snapshot := sampleSnapshot()
	snapshot.Hosts[0].Machines[0].Health = &Health{API: "up", Frontend: "down", Tmux: true, MemoryUsedMB: 5120, MemoryTotalMB: 12288, Branch: "INT-9054"}
	snapshot.Hosts[0].Machines[2].Health = &Health{Error: "SW_PROBE_FAILED: exit 1"}
	server := newTestServer(t, &fakeFleet{snapshot: snapshot}, time.Minute)
	get(t, server, "/api/fleet")
	body := get(t, server, "/").Body.String()
	for _, want := range []string{`class="badge ok">api up`, `class="badge warn">web down`, "5.0 / 12.0 GiB", `title="Primary branch">INT-9054`, `title="SW_PROBE_FAILED: exit 1">no status`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	api := get(t, server, "/api/fleet").Body.String()
	if !strings.Contains(api, `"memory_used_mb": 5120`) {
		t.Fatalf("api=%s", api)
	}
}

func TestStuckMachinesAreFlaggedWithTheHostWarning(t *testing.T) {
	snapshot := sampleSnapshot()
	snapshot.Hosts[0].Machines[1].State = "stopping"
	snapshot.Hosts[0].Machines[1].Stuck = true
	snapshot.Hosts[0].Machines[1].StuckFor = "3h0m0s"
	snapshot.Hosts[0].Warning = "1 machine(s) stuck in a transitional state for over 5m0s (int-8920); the state never resolves on its own: restart the machine provider"
	server := newTestServer(t, &fakeFleet{snapshot: snapshot}, time.Minute)
	get(t, server, "/api/fleet")
	body := get(t, server, "/").Body.String()
	for _, want := range []string{`class="badge warn" title="stuck for 3h0m0s; the provider needs a restart">stuck 3h0m0s`, `class="error host-warning" role="alert"`, "restart the machine provider"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
}

func TestKillRouteAndTopProcessesRender(t *testing.T) {
	snapshot := sampleSnapshot()
	snapshot.Hosts[0].Machines[0].Health = &Health{API: "up", Frontend: "up", MemoryUsedMB: 5000, MemoryTotalMB: 12000,
		Top: []TopProcess{{PID: 1513, Command: "java", Role: "mis", RSSMB: 1376, CPU: 12}, {PID: 2222, Command: "headless_shell", Role: "browser", RSSMB: 256}}}
	actor := &fakeActor{}
	server, err := New(Options{Fleet: &fakeFleet{snapshot: snapshot}, Actions: actor, Refresh: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	get(t, server, "/api/fleet")
	body := get(t, server, "/").Body.String()
	for _, want := range []string{"mis 1376 MB", "browser 256 MB", `data-pid="2222"`, `aria-label="Kill headless_shell (PID 2222)"`, `title="PID 1513, 12% CPU"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	ok := post(t, server, "/api/hosts/mac/machines/int-9054/kill/2222", map[string]string{"X-Sw-Action": "1"})
	if ok.Code != http.StatusOK || len(actor.calls) != 1 || actor.calls[0] != "mac/int-9054/kill/2222" || !strings.Contains(ok.Body.String(), `"pid": 2222`) && !strings.Contains(ok.Body.String(), `"pid":2222`) {
		t.Fatalf("code=%d body=%s calls=%v", ok.Code, ok.Body.String(), actor.calls)
	}
	if bad := post(t, server, "/api/hosts/mac/machines/int-9054/kill/1", map[string]string{"X-Sw-Action": "1"}); bad.Code != http.StatusBadRequest || len(actor.calls) != 1 {
		t.Fatalf("pid 1 accepted: %d %v", bad.Code, actor.calls)
	}
	if bad := post(t, server, "/api/hosts/mac/machines/int-9054/kill/abc", map[string]string{"X-Sw-Action": "1"}); bad.Code != http.StatusBadRequest {
		t.Fatalf("non-numeric pid=%d", bad.Code)
	}
	if forbidden := post(t, server, "/api/hosts/mac/machines/int-9054/kill/2222", nil); forbidden.Code != http.StatusForbidden {
		t.Fatalf("missing header accepted: %d", forbidden.Code)
	}
	noActions := newTestServer(t, &fakeFleet{snapshot: snapshot}, time.Minute)
	if strings.Contains(get(t, noActions, "/").Body.String(), `class="button kill"`) {
		t.Fatal("kill buttons rendered without an actor")
	}
}

func TestActionStatusLivesOutsideFleetFragmentAndProcsCollapse(t *testing.T) {
	snapshot := sampleSnapshot()
	snapshot.Hosts[0].Machines[0].Health = &Health{
		API: "up", Frontend: "up",
		Top: []TopProcess{
			{PID: 1513, Command: "java", Role: "mis", RSSMB: 1376, CPU: 12},
			{PID: 2222, Command: "node", Role: "web", RSSMB: 256, CPU: 3},
		},
	}
	snapshot.Hosts[0].Machines[2].Health = &Health{
		API: "up", Frontend: "up",
		Top: []TopProcess{{PID: 3333, Command: "postgres", Role: "db", RSSMB: 512, CPU: 1}},
	}
	server := newTestServer(t, &fakeFleet{snapshot: snapshot}, time.Minute)
	get(t, server, "/api/fleet")

	page := get(t, server, "/").Body.String()
	statusIdx := strings.Index(page, `id="action-status"`)
	fleetIdx := strings.Index(page, `<main id="fleet"`)
	if statusIdx == -1 || fleetIdx == -1 || statusIdx > fleetIdx {
		t.Fatalf("expected #action-status outside and before #fleet:\n%s", page)
	}
	if !strings.Contains(page, `id="action-status" class="status" role="status" aria-live="polite"`) {
		t.Fatalf("missing status live region attributes:\n%s", page)
	}

	fragment := get(t, server, "/fragment/fleet").Body.String()
	if strings.Contains(fragment, `id="action-status"`) {
		t.Fatalf("#action-status must not be inside /fragment/fleet:\n%s", fragment)
	}
	for _, want := range []string{
		`<details class="procs-disclosure" data-host="mac" data-machine="int-9054">`,
		`<summary class="procs-summary">2 processes</summary>`,
		`<summary class="procs-summary">1 process</summary>`,
		`<ul class="procs">`,
	} {
		if !strings.Contains(fragment, want) {
			t.Fatalf("missing %q in fragment:\n%s", want, fragment)
		}
	}
}

func TestFleetAppJSDefersArmedSwapAndPreservesScrollFocusAndStatus(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is optional for Go-only test hosts")
	}
	script := `
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const appSource = fs.readFileSync("assets/static/app.js", "utf8");

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...xs) => xs.forEach(x => set.add(x)),
    remove: (...xs) => xs.forEach(x => set.delete(x)),
    contains: x => set.has(x)
  };
}

function makeNode(tag, attrs = {}, classes = []) {
  const node = {
    tagName: tag.toUpperCase(),
    attrs: { ...attrs },
    classList: makeClassList(classes),
    children: [],
    parentElement: null,
    textContent: "",
    disabled: false,
    open: false,
    scrollLeft: 0,
    scrollTop: 0,
    offsetWidth: 100,
    focused: false,
    getAttribute(k) { return this.attrs[k] ?? null; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    removeAttribute(k) { delete this.attrs[k]; },
    append(child) { child.parentElement = this; this.children.push(child); return child; },
    focus() { document.activeElement = this; this.focused = true; },
    matches(sel) {
      if (sel === ".armed") return this.classList.contains("armed");
      if (sel === "button.action") return this.tagName === "BUTTON" && this.classList.contains("action");
      if (sel === "button.kill") return this.tagName === "BUTTON" && this.classList.contains("kill");
      if (sel === ".copy") return this.classList.contains("copy");
      if (sel === "details.procs-disclosure > summary") return this.tagName === "SUMMARY" && this.parentElement?.tagName === "DETAILS";
      if (sel === "details.procs-disclosure") return this.tagName === "DETAILS" && this.classList.contains("procs-disclosure");
      if (sel === "details.procs-disclosure[open]") return this.tagName === "DETAILS" && this.classList.contains("procs-disclosure") && this.open;
      if (sel === "section.host") return this.tagName === "SECTION" && this.classList.contains("host");
      if (sel === ".table-wrap") return this.classList.contains("table-wrap");
      if (sel === ".fleet") return this.classList.contains("fleet");
      if (sel === ".error") return this.classList.contains("error");
      if (sel === "a[href]") return this.tagName === "A" && "href" in this.attrs;
      return false;
    },
    closest(sel) {
      let cur = this;
      while (cur) { if (cur.matches(sel)) return cur; cur = cur.parentElement; }
      return null;
    },
    contains(target) {
      let cur = target;
      while (cur) { if (cur === this) return true; cur = cur.parentElement; }
      return false;
    },
    querySelectorAll(sel) {
      const out = [];
      const walk = n => { for (const c of n.children) { if (c.matches(sel)) out.push(c); walk(c); } };
      walk(this);
      return out;
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  };
  return node;
}

function buildFleetTree(stampVal) {
  const root = makeNode("div", { "data-generated": stampVal, "data-refreshing": "false" }, ["fleet"]);
  const host = root.append(makeNode("section", { "aria-labelledby": "host-mac" }, ["host"]));
  const wrap = host.append(makeNode("div", {}, ["table-wrap"]));
  const details = wrap.append(makeNode("details", { "data-host": "mac", "data-machine": "int-1" }, ["procs-disclosure"]));
  const summary = details.append(makeNode("summary", {}, ["procs-summary"]));
  summary.textContent = "1 process";
  const kill = details.append(makeNode("button", { "data-host": "mac", "data-machine": "int-1", "data-pid": "42", "data-label": "api" }, ["button", "kill"]));
  kill.textContent = "Kill";
  const wake = wrap.append(makeNode("button", { "data-host": "mac", "data-machine": "int-1", "data-action": "wake" }, ["button", "action"]));
  wake.textContent = "Wake";
  return { root, wrap, details, kill, wake };
}

const fleetListeners = {};
const docListeners = {};
const timers = [];
let nextId = 1;
let swaps = 0;

let currentTree = buildFleetTree("10:00:00");
const fleet = makeNode("main", { id: "fleet" });
fleet.append(currentTree.root);
Object.defineProperty(fleet, "innerHTML", {
  set(html) {
    swaps += 1;
    fleet.children = [];
    currentTree = buildFleetTree(html);
    fleet.append(currentTree.root);
  }
});
fleet.addEventListener = (type, fn) => { (fleetListeners[type] ||= []).push(fn); };

const generated = makeNode("span", { id: "generated" });
const refreshBtn = makeNode("button", { id: "refresh" });
refreshBtn.addEventListener = (type, fn) => { refreshBtn["_on" + type] = fn; };
const actionStatus = makeNode("p", { id: "action-status" }, ["status"]);

const document = {
  hidden: false,
  activeElement: null,
  body: makeNode("body", { "data-refresh-ms": "10000" }),
  getElementById(id) {
    if (id === "fleet") return fleet;
    if (id === "generated") return generated;
    if (id === "refresh") return refreshBtn;
    if (id === "action-status") return actionStatus;
    return null;
  },
  addEventListener: (type, fn) => { (docListeners[type] ||= []).push(fn); }
};

let fetchCount = 0;
const fakeFetch = async (url) => {
  fetchCount += 1;
  if (url.startsWith("/fragment/fleet")) {
    return { ok: true, text: async () => "10:00:0" + fetchCount };
  }
  return { ok: true, json: async () => ({ changed: true, state: "running" }) };
};

vm.runInNewContext(appSource, {
  document,
  navigator: {},
  fetch: fakeFetch,
  setTimeout: (fn, ms) => { const id = nextId++; timers.push({ id, fn, ms, interval: false, cleared: false }); return id; },
  clearTimeout: id => { const t = timers.find(x => x.id === id); if (t) t.cleared = true; },
  setInterval: (fn, ms) => { const id = nextId++; timers.push({ id, fn, ms, interval: true, cleared: false }); return id; },
  clearInterval: id => { const t = timers.find(x => x.id === id); if (t) t.cleared = true; }
});

(async () => {
  // Expand details, scroll table, focus Wake button, then trigger refresh.
  currentTree.details.open = true;
  currentTree.wrap.scrollLeft = 180;
  currentTree.wake.focus();
  refreshBtn._onclick();
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));

  assert.equal(swaps, 1);
  assert.equal(currentTree.details.open, true, "open details must persist across swap");
  assert.equal(currentTree.wrap.scrollLeft, 180, "table-wrap scrollLeft must persist across swap");
  assert.equal(document.activeElement, currentTree.wake, "focus must be restored onto matching control");

  // Arm Kill button: refresh must defer swap while .armed is active.
  fleetListeners.click.forEach(fn => fn({ target: currentTree.kill }));
  assert.equal(currentTree.kill.classList.contains("armed"), true);
  assert.match(currentTree.kill.textContent, /Confirm kill \(5s\)/);

  const swapsBeforeArmedRefresh = swaps;
  refreshBtn._onclick();
  await new Promise(r => setImmediate(r));
  assert.equal(swaps, swapsBeforeArmedRefresh, "swap must be deferred while a button is armed");

  // Escape disarms Kill and flushes deferred refresh.
  docListeners.keydown.forEach(fn => fn({ key: "Escape" }));
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));
  assert.equal(swaps, swapsBeforeArmedRefresh + 1, "deferred refresh must flush after disarm");

  // Wake action sets #action-status and subsequent refresh(true) must NOT wipe it.
  fleetListeners.click.forEach(fn => fn({ target: currentTree.wake }));
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));
  assert.equal(actionStatus.textContent, "int-1: running");
  assert.equal(actionStatus.classList.contains("flash"), true);
})().catch(err => { console.error(err); process.exit(1); });
`
	cmd := exec.Command(node, "-e", script)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fleet app.js behavior test failed: %v\n%s", err, output)
	}
}
