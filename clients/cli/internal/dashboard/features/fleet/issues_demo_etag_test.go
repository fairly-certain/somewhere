package fleetview

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDeriveIssuesDeduplicatesSuppressesAndPreservesMultiSourceFailures(t *testing.T) {
	snap := Snapshot{
		GeneratedAt: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC),
		Hosts: []Host{
			{
				Source:  "local",
				Name:    "mac",
				Local:   true,
				Backend: "apple",
				Status:  StatusOK,
				Warning: "1 machine(s) stuck in a transitional state for over 5m0s (stuck-1); restart the machine provider",
				Machines: []Machine{
					{Name: "stuck-1", Provider: "apple", State: "stopping", Stuck: true, StuckFor: "8m", VersionStatus: "drift", SwDrift: true, GuestUpdateAvailable: true},
					{Name: "drift-1", Provider: "apple", State: "running", SwVersion: "v0.19.0", VersionStatus: "drift"},
					{Name: "guest-upd-1", Provider: "apple", State: "running", SwVersion: "0.43.0", GuestUpdateAvailable: true},
					{Name: "unacc-1", Provider: "apple", State: "running", Unaccounted: true},
					{Name: "unacc-alerted", Provider: "boat", State: "running", Unaccounted: true},
					{Name: "broken-health", Provider: "apple", State: "running", Health: &Health{Error: "probe failed"}},
				},
			},
			// Two failing providers on the same host name must stay distinct.
			{
				Source:  "boat",
				Name:    "mac",
				Local:   true,
				Backend: "boat",
				Status:  StatusProvider,
				Error:   "boat API unreachable",
			},
			{
				Source:  "daytona",
				Name:    "mac",
				Local:   true,
				Backend: "daytona",
				Status:  StatusProvider,
				Error:   "daytona token expired",
			},
			{
				Source: "dmn_peer/local",
				Name:   "offline-peer",
				Status: StatusUnreachable,
				Error:  "peer daemon unreachable",
				Hint:   "Check swd on offline-peer",
				Machines: []Machine{
					// Must be suppressed because the parent host is unreachable.
					{Name: "stale-vm", Provider: "firecracker", State: "running", VersionStatus: "drift", Health: &Health{Error: "timeout"}},
				},
			},
		},
	}

	alerts := []AlertInput{
		{
			Code:     "SW_UNTRACKED_CLOUD_RESOURCES",
			Severity: SeverityCritical,
			Subject:  "boat/unacc-alerted",
			Message:  "boat reports untracked running machine boat/unacc-alerted",
			Hint:     "sw fleet adopt boat/unacc-alerted",
		},
	}

	issues := DeriveIssues(snap, alerts)
	byID := make(map[string]Issue, len(issues))
	for _, issue := range issues {
		byID[issue.ID] = issue
	}

	// Active alert is first (critical severity).
	if len(issues) == 0 || issues[0].Category != IssueCategoryAlert || issues[0].Severity != SeverityCritical {
		t.Fatalf("expected critical alert first, got %+v", issues)
	}
	// Duplicate host stuck banner suppressed.
	if _, exists := byID["host:mac@local:warning"]; exists {
		t.Fatalf("expected duplicate stuck host warning to be suppressed: %+v", byID)
	}
	// Drift & guest-update suppressed on stuck machine.
	if _, exists := byID["machine:mac@local:apple/stuck-1:drift"]; exists {
		t.Fatalf("expected drift on stuck machine to be suppressed: %+v", byID)
	}
	if _, exists := byID["machine:mac@local:apple/stuck-1:guest-update"]; exists {
		t.Fatalf("expected guest-update on stuck machine to be suppressed: %+v", byID)
	}
	// Unaccounted machine covered by SW_UNTRACKED alert suppressed.
	if _, exists := byID["machine:mac@local:boat/unacc-alerted:unaccounted"]; exists {
		t.Fatalf("expected alert-covered unaccounted machine to be suppressed: %+v", byID)
	}
	// Per-machine issues beneath unreachable host suppressed.
	for id := range byID {
		if strings.HasPrefix(id, "machine:offline-peer") {
			t.Fatalf("expected per-machine issues under unreachable host to be suppressed, found %s", id)
		}
	}
	// Expected surviving issues, including BOTH distinct provider failures on "mac",
	// plus separate guest-update vs CLI drift hints.
	for _, wantID := range []string{
		"alert:SW_UNTRACKED_CLOUD_RESOURCES:boat/unacc-alerted",
		"host:mac@boat:error",
		"host:mac@daytona:error",
		"host:offline-peer@dmn_peer/local:error",
		"machine:mac@local:apple/stuck-1:stuck",
		"machine:mac@local:apple/unacc-1:unaccounted",
		"machine:mac@local:apple/broken-health:health",
		"machine:mac@local:apple/drift-1:drift",
		"machine:mac@local:apple/guest-upd-1:guest-update",
	} {
		if _, ok := byID[wantID]; !ok {
			t.Fatalf("missing expected issue %q in %+v", wantID, byID)
		}
	}
	if byID["machine:mac@local:apple/drift-1:drift"].Hint != "sw machine sync-cli apple/drift-1" {
		t.Fatalf("CLI drift hint must use sw machine sync-cli, got %+v", byID["machine:mac@local:apple/drift-1:drift"])
	}
	if byID["machine:mac@local:apple/guest-upd-1:guest-update"].Hint != "sw fleet converge" {
		t.Fatalf("guest daemon update hint must use sw fleet converge, got %+v", byID["machine:mac@local:apple/guest-upd-1:guest-update"])
	}
	if !byID["host:offline-peer@dmn_peer/local:error"].Stale {
		t.Fatalf("expected unreachable host issue to carry Stale=true: %+v", byID["host:offline-peer@dmn_peer/local:error"])
	}
	if strings.Contains(byID["host:offline-peer@dmn_peer/local:error"].Title, "dmn_peer") {
		t.Fatalf("peer issue title must not expose raw daemon ID: %+v", byID["host:offline-peer@dmn_peer/local:error"])
	}

	// Alert IDs with same code+subject but distinct messages must be order-independent.
	a1 := AlertInput{Code: "SW_BILLING_UNMANAGEABLE", Subject: "boat", Message: "token expired"}
	a2 := AlertInput{Code: "SW_BILLING_UNMANAGEABLE", Subject: "boat", Message: "quota locked"}
	orderA := DeriveIssues(Snapshot{}, []AlertInput{a1, a2})
	orderB := DeriveIssues(Snapshot{}, []AlertInput{a2, a1})
	if len(orderA) != 2 || len(orderB) != 2 || orderA[0].ID != orderB[0].ID || orderA[1].ID != orderB[1].ID {
		t.Fatalf("alert IDs must be stable across input orderings: A=%+v B=%+v", orderA, orderB)
	}
}

func TestSnapshotRevisionAndRFC9110ETagMatching(t *testing.T) {
	s1 := sampleSnapshot()
	s2 := sampleSnapshot()
	s2.GeneratedAt = s1.GeneratedAt.Add(5 * time.Minute)
	s2.Hosts[0].CollectedAt = s1.GeneratedAt.Add(5 * time.Minute)
	s2.Hosts[0].Elapsed = "999ms"

	r1 := SnapshotRevision(s1)
	r2 := SnapshotRevision(s2)
	if r1 == "" || r1 != r2 {
		t.Fatalf("expected identical revisions across timestamp ticks: r1=%q r2=%q", r1, r2)
	}
	if tag := APIETag(r1); !strings.HasPrefix(tag, `W/"`) || !strings.HasSuffix(tag, `"`) {
		t.Fatalf("expected weak ETag W/\"...\", got %q", tag)
	}

	s3 := sampleSnapshot()
	s3.Hosts[0].Machines[0].State = "stopped"
	if r3 := SnapshotRevision(s3); r3 == r1 {
		t.Fatalf("expected state change to change revision: r1=%q r3=%q", r1, r3)
	}

	// RFC 9110 §13.1.2 edge cases: quoted comma+wildcard must NOT match wildcard; multi-header matches.
	etag := `W/"abc123"`
	if ETagMatches([]string{`"x,*,y"`}, etag) {
		t.Fatal(`opaque tag "x,*,y" must not be parsed as wildcard *`)
	}
	if !ETagMatches([]string{`"other"`, `"first", W/"abc123"`}, etag) {
		t.Fatal("expected match on second If-None-Match header line")
	}
	if !ETagMatches([]string{"*"}, etag) {
		t.Fatal("expected bare * to match")
	}
	if ETagMatches([]string{`W/"wrong"`}, etag) {
		t.Fatal("unexpected match for different tag")
	}
}

func TestETagConditionalGETReturns304AcrossSingleTabTTLExpirations(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	source := &fakeFleet{snapshot: sampleSnapshot()}
	server, err := New(Options{Fleet: source, Refresh: 10 * time.Second, Version: "v0.25.0", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}

	// First /api/fleet populates cache and returns weak ETag + provenance headers.
	api1 := get(t, server, "/api/fleet")
	if api1.Code != http.StatusOK {
		t.Fatalf("api1=%d", api1.Code)
	}
	apiETag := api1.Header().Get("ETag")
	if !strings.HasPrefix(apiETag, `W/"`) || api1.Header().Get("X-Fleet-Revision") == "" || api1.Header().Get("X-Data-Source") != SourceLive {
		t.Fatalf("missing weak ETag/provenance headers: %v", api1.Header())
	}

	// Multi-header If-None-Match returns 304.
	req304 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/fleet", nil)
	req304.Header.Add("If-None-Match", `"unrelated"`)
	req304.Header.Add("If-None-Match", apiETag)
	rec304 := httptest.NewRecorder()
	server.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
		t.Fatalf("expected 304 empty body, got code=%d len=%d", rec304.Code, rec304.Body.Len())
	}

	// Simulate one browser tab polling /fragment/fleet across 5 TTL expirations with unchanged content.
	frag1 := get(t, server, "/fragment/fleet")
	if frag1.Code != http.StatusOK || !strings.HasPrefix(frag1.Header().Get("ETag"), `W/"`) {
		t.Fatalf("frag1=%d headers=%v", frag1.Code, frag1.Header())
	}
	fragETag := frag1.Header().Get("ETag")
	for cycle := range 5 {
		now = now.Add(11 * time.Second)
		updated := sampleSnapshot()
		updated.GeneratedAt = now
		source.snapshot = updated

		fragReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil)
		fragReq.Header.Set("If-None-Match", fragETag)
		fragRec := httptest.NewRecorder()
		server.ServeHTTP(fragRec, fragReq)
		if fragRec.Code != http.StatusNotModified || fragRec.Body.Len() != 0 {
			t.Fatalf("cycle %d: expected single-tab poll after TTL expiry to return 304, got code=%d len=%d", cycle, fragRec.Code, fragRec.Body.Len())
		}
	}

	// Mutate content and advance TTL -> must return 200 with a new ETag.
	changed := sampleSnapshot()
	changed.Hosts[0].Machines[0].State = "stopped"
	source.snapshot = changed
	now = now.Add(15 * time.Second)
	api2 := get(t, server, "/api/fleet")
	if api2.Code != http.StatusOK || api2.Header().Get("ETag") == apiETag {
		t.Fatalf("expected new ETag after content change: code=%d old=%q new=%q", api2.Code, apiETag, api2.Header().Get("ETag"))
	}
}

func TestDemoModeRendersBannerIssuesStableETagAndRefusesMutations(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	demoSource := NewDemoSnapshotter("v0.25.0", func() time.Time { return now })
	server, err := New(Options{
		Fleet:   demoSource,
		Actions: &fakeActor{}, // must be ignored in Demo mode
		Refresh: 5 * time.Second,
		Version: "v0.25.0",
		Now:     func() time.Time { return now },
		Demo:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	api1 := get(t, server, "/api/fleet")
	if api1.Code != http.StatusOK || api1.Header().Get("X-Data-Source") != SourceDemo {
		t.Fatalf("demo api=%d headers=%v", api1.Code, api1.Header())
	}
	var snap Snapshot
	if err := json.Unmarshal(api1.Body.Bytes(), &snap); err != nil {
		t.Fatalf("demo json: %v", err)
	}
	if snap.Source != SourceDemo || len(snap.Hosts) != 4 || len(snap.Issues) < 3 || snap.Revision == "" {
		t.Fatalf("unexpected demo snapshot: source=%q hosts=%d issues=%d rev=%q", snap.Source, len(snap.Hosts), len(snap.Issues), snap.Revision)
	}

	page := get(t, server, "/").Body.String()
	for _, want := range []string{"DEMO DATA", `data-source="demo"`, "Needs attention", "mac-studio", "linux-builder", "boat-dev", "workstation-home"} {
		if !strings.Contains(page, want) {
			t.Fatalf("demo page missing %q:\n%s", want, page)
		}
	}
	if strings.Contains(page, `data-action=`) || strings.Contains(page, `/setup`) || strings.Contains(page, `/hosts/mac-studio/machines/`) || strings.Contains(page, `href="http://api-dev.localhost:`) {
		t.Fatalf("demo page must hide mutation buttons, /setup nav, broken detail links, and loopback links:\n%s", page)
	}

	// Advancing time in demo mode keeps identical revision so conditional GET returns 304.
	now = now.Add(30 * time.Second)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/fleet?refresh=1", nil)
	req.Header.Set("If-None-Match", api1.Header().Get("ETag"))
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("expected stable demo ETag -> 304 after clock tick, got %d (old=%q new=%q)", rec.Code, api1.Header().Get("ETag"), rec.Header().Get("ETag"))
	}

	// Mutations must return 409 demo_mode even with X-Sw-Action header.
	act := post(t, server, "/api/hosts/mac-studio/machines/api-dev/sleep", map[string]string{"X-Sw-Action": "1"})
	if act.Code != http.StatusConflict || !strings.Contains(act.Body.String(), `"demo_mode"`) {
		t.Fatalf("expected 409 demo_mode, got %d %s", act.Code, act.Body.String())
	}
}

func TestFleetAppJS304ArmedETagFailedActionAndModeReload(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is optional for Go-only test hosts")
	}
	script := `
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const appSource = fs.readFileSync("assets/static/app.js", "utf8");

function makeNode(tag, attrs = {}, classes = []) {
  const set = new Set(classes);
  const node = {
    tagName: tag.toUpperCase(),
    attrs: { ...attrs },
    classList: { add: x => set.add(x), remove: x => set.delete(x), contains: x => set.has(x) },
    children: [],
    parentElement: null,
    textContent: "",
    disabled: false,
    offsetWidth: 100,
    getAttribute(k) { return this.attrs[k] ?? null; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    removeAttribute(k) { delete this.attrs[k]; },
    append(c) { c.parentElement = this; this.children.push(c); return c; },
    matches(sel) {
      if (sel === ".fleet") return set.has("fleet");
      if (sel === ".armed") return set.has("armed");
      if (sel === ".error") return set.has("error");
      if (sel === "button.action") return this.tagName === "BUTTON" && set.has("action");
      if (sel === "button.kill") return this.tagName === "BUTTON" && set.has("kill");
      return false;
    },
    closest(sel) {
      let cur = this;
      while (cur) { if (cur.matches(sel)) return cur; cur = cur.parentElement; }
      return null;
    },
    contains(t) { return t === this || this.children.some(c => c.contains(t)); },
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

function buildTree(stamp, etag) {
  const root = makeNode("div", { "data-generated": stamp, "data-refreshing": "false", "data-etag": etag }, ["fleet"]);
  const wake = root.append(makeNode("button", { "data-host": "mac", "data-machine": "vm-1", "data-action": "wake" }, ["button", "action"]));
  const kill = root.append(makeNode("button", { "data-host": "mac", "data-machine": "vm-1", "data-pid": "42", "data-label": "api" }, ["button", "kill"]));
  return { root, wake, kill };
}

let swaps = 0;
let reloads = 0;
const fleetListeners = {};
const docListeners = {};
let tree = buildTree("10:00:00", 'W/"revA"');
const fleet = makeNode("main", { id: "fleet" });
fleet.append(tree.root);
Object.defineProperty(fleet, "innerHTML", {
  set(html) {
    swaps += 1;
    fleet.children = [];
    tree = buildTree("10:00:20", html);
    fleet.append(tree.root);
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
  body: makeNode("body", { "data-refresh-ms": "10000", "data-source": "live" }),
  getElementById(id) {
    if (id === "fleet") return fleet;
    if (id === "generated") return generated;
    if (id === "refresh") return refreshBtn;
    if (id === "action-status") return actionStatus;
    return null;
  },
  addEventListener: (type, fn) => { (docListeners[type] ||= []).push(fn); }
};

let fetchHandler = null;
const seenHeaders = [];
const fakeFetch = async (url, opts) => {
  seenHeaders.push({ url, headers: opts && opts.headers ? { ...opts.headers } : {} });
  return fetchHandler(url, opts);
};

vm.runInNewContext(appSource, {
  window: { location: { reload() { reloads += 1; } } },
  document,
  navigator: {},
  fetch: fakeFetch,
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {}
});

const flush = async () => {
  for (let i = 0; i < 6; i++) { await new Promise(r => setImmediate(r)); }
};

(async () => {
  // 1) 304 skips DOM swap and updates timestamp.
  fetchHandler = async () => ({
    status: 304, ok: false,
    headers: { get: k => k === "ETag" ? 'W/"revA"' : (k === "X-Fleet-Generated-At" ? "10:00:10" : (k === "X-Data-Source" ? "live" : null)) },
    text: async () => ""
  });
  refreshBtn._onclick();
  await flush();
  assert.equal(seenHeaders[0].headers["If-None-Match"], 'W/"revA"');
  assert.equal(swaps, 0);
  assert.equal(generated.textContent, "updated 10:00:10");

  // 2) Failed action followed by 304 MUST re-enable the action button.
  fetchHandler = async (url) => {
    if (url.startsWith("/api/hosts/")) {
      return { ok: false, status: 400, json: async () => ({ error: "refused" }) };
    }
    return {
      status: 304, ok: false,
      headers: { get: k => k === "ETag" ? 'W/"revA"' : (k === "X-Data-Source" ? "live" : null) },
      text: async () => ""
    };
  };
  fleetListeners.click.forEach(fn => fn({ target: tree.wake }));
  await flush();
  assert.equal(tree.wake.disabled, false, "failed action followed by 304 must re-enable button");
  assert.equal(swaps, 0);

  // 3) Arming Kill mid-flight discards revB WITHOUT advancing lastETag; disarm flush sends revA and swaps revB.
  let releaseInFlight;
  fetchHandler = async () => new Promise(resolve => {
    releaseInFlight = () => resolve({
      status: 200, ok: true,
      headers: { get: k => k === "ETag" ? 'W/"revB"' : (k === "X-Data-Source" ? "live" : null) },
      text: async () => 'W/"revB"'
    });
  });
  refreshBtn._onclick();
  // Arm kill while fetch is in flight.
  fleetListeners.click.forEach(fn => fn({ target: tree.kill }));
  releaseInFlight();
  await flush();
  assert.equal(swaps, 0, "armed button must defer swap");

  // Now disarm via Escape: next poll must STILL send revA, NOT revB!
  let followUpIfNoneMatch = null;
  fetchHandler = async (_url, opts) => {
    followUpIfNoneMatch = opts.headers["If-None-Match"];
    return {
      status: 200, ok: true,
      headers: { get: k => k === "ETag" ? 'W/"revB"' : (k === "X-Data-Source" ? "live" : null) },
      text: async () => 'W/"revB"'
    };
  };
  docListeners.keydown.forEach(fn => fn({ key: "Escape" }));
  await flush();
  assert.equal(followUpIfNoneMatch, 'W/"revA"', "discarded revB must not advance lastETag before DOM swap");
  assert.equal(swaps, 1, "deferred flush must swap in revB");

  // 4) Switching X-Data-Source (live -> demo) must reload the page instead of swapping mismatched chrome.
  fetchHandler = async () => ({
    status: 200, ok: true,
    headers: { get: k => k === "X-Data-Source" ? "demo" : (k === "ETag" ? 'W/"revDemo"' : null) },
    text: async () => 'W/"revDemo"'
  });
  refreshBtn._onclick();
  await flush();
  assert.equal(reloads, 1, "X-Data-Source change must reload page");
  assert.equal(swaps, 1, "must not swap fragment across data-source mode change");
})().catch(err => { console.error(err); process.exit(1); });
`
	cmd := exec.Command(node, "-e", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("app.js regression test failed: %v\n%s", err, out)
	}
}

func benchmarkLargeSnapshot(hostCount, machinesPerHost int) Snapshot {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	hosts := make([]Host, 0, hostCount)
	for h := range hostCount {
		machines := make([]Machine, 0, machinesPerHost)
		for m := range machinesPerHost {
			item := Machine{
				Name:          fmt.Sprintf("vm-%02d-%02d", h, m),
				Provider:      "firecracker",
				State:         "running",
				Title:         fmt.Sprintf("ENG-%d — Feature work", 1000+h*100+m),
				Ticket:        fmt.Sprintf("ENG-%d", 1000+h*100+m),
				Address:       fmt.Sprintf("10.200.%d.%d", h, m+10),
				SwVersion:     "v0.25.0",
				VersionStatus: "current",
				Idle:          "5m",
				SleepAction:   "kept",
				SSH:           fmt.Sprintf("sw sh vm-%02d-%02d", h, m),
				Health: &Health{
					API:           "up",
					Frontend:      "up",
					MemoryUsedMB:  4096,
					MemoryTotalMB: 12288,
					Branch:        "main",
					Top: []TopProcess{
						{PID: 1001, Command: "api", Role: "api", RSSMB: 900, CPU: 4.5},
						{PID: 1002, Command: "web", Role: "web", RSSMB: 300, CPU: 1.2},
					},
				},
			}
			if m == 0 && h%3 == 0 {
				item.VersionStatus = "drift"
				item.SwDrift = true
			}
			if m == 1 && h%5 == 0 {
				item.Stuck = true
				item.StuckFor = "7m"
			}
			machines = append(machines, item)
		}
		hosts = append(hosts, Host{
			Source:      fmt.Sprintf("host-%02d", h),
			Name:        fmt.Sprintf("host-%02d", h),
			Local:       h == 0,
			Backend:     "firecracker",
			OS:          "linux",
			Arch:        "amd64",
			SwVersion:   "v0.25.0",
			CollectedAt: now,
			Elapsed:     "12ms",
			Status:      StatusOK,
			Machines:    machines,
		})
	}
	return Snapshot{Source: SourceLive, GeneratedAt: now, Hosts: hosts}
}

func BenchmarkDeriveIssues200Machines(b *testing.B) {
	snap := benchmarkLargeSnapshot(10, 20)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		issues := DeriveIssues(snap, nil)
		if len(issues) == 0 {
			b.Fatal("expected issues")
		}
	}
}

func BenchmarkSnapshotRevision200Machines(b *testing.B) {
	snap := benchmarkLargeSnapshot(10, 20)
	snap.Issues = DeriveIssues(snap, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if rev := SnapshotRevision(snap); rev == "" {
			b.Fatal("empty revision")
		}
	}
}

func BenchmarkHandleFragment200vs304(b *testing.B) {
	snap := benchmarkLargeSnapshot(5, 10)
	server, err := New(Options{Fleet: &fakeFleet{snapshot: snap}, Refresh: time.Hour, Version: "v0.25.0"})
	if err != nil {
		b.Fatal(err)
	}
	warm := httptest.NewRecorder()
	server.ServeHTTP(warm, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/fleet", nil))
	fragWarm := httptest.NewRecorder()
	server.ServeHTTP(fragWarm, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil))
	etag := fragWarm.Header().Get("ETag")

	b.Run("200_render", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil))
			if rec.Code != http.StatusOK {
				b.Fatalf("status=%d", rec.Code)
			}
		}
	})

	b.Run("304_not_modified", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil)
			req.Header.Set("If-None-Match", etag)
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotModified {
				b.Fatalf("status=%d", rec.Code)
			}
		}
	})
}

func BenchmarkHandleAPI200vs304(b *testing.B) {
	snap := benchmarkLargeSnapshot(5, 10)
	server, err := New(Options{Fleet: &fakeFleet{snapshot: snap}, Refresh: time.Hour, Version: "v0.25.0"})
	if err != nil {
		b.Fatal(err)
	}
	warm := httptest.NewRecorder()
	server.ServeHTTP(warm, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/fleet", nil))
	etag := warm.Header().Get("ETag")

	b.Run("200_json", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/fleet", nil))
			if rec.Code != http.StatusOK {
				b.Fatalf("status=%d", rec.Code)
			}
		}
	})

	b.Run("304_not_modified", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/fleet", nil)
			req.Header.Set("If-None-Match", etag)
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotModified {
				b.Fatalf("status=%d", rec.Code)
			}
		}
	})
}
