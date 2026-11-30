package fleetview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
	server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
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
	request := httptest.NewRequest(http.MethodPost, path, nil)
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
