package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type fakeFleetService struct{ snapshot dashboard.FleetSnapshot }

func (f fakeFleetService) Snapshot(context.Context) (dashboard.FleetSnapshot, error) {
	return f.snapshot, nil
}
func (f fakeFleetService) Act(_ context.Context, host, machine, action string) (dashboard.ActionResult, error) {
	return dashboard.ActionResult{Host: host, Machine: machine, Action: action, State: "running", Changed: true}, nil
}
func (f fakeFleetService) ActOn(_ context.Context, host, machine, action string, pid int) (dashboard.ActionResult, error) {
	return dashboard.ActionResult{Host: host, Machine: machine, Action: action, PID: pid, State: "running", Changed: true}, nil
}

func fleetSample() dashboard.FleetSnapshot {
	return dashboard.FleetSnapshot{GeneratedAt: time.Date(2026, 9, 6, 20, 0, 0, 0, time.UTC), Hosts: []dashboard.FleetHost{
		{Name: "mac", Local: true, Backend: "apple", SwVersion: "v0.11.2", Machines: []dashboard.FleetMachine{
			{Name: "int-9054", State: "running", Title: "INT-9054 — Omnibox", Ticket: "INT-9054", SwVersion: "v0.11.2", VersionStatus: "current", Idle: "4m0s", SleepAction: "kept"},
			{Name: "int-8806", State: "running", Ticket: "INT-8806", Idle: "79h0m0s", SleepAction: "would-stop", SwVersion: "v0.10.0", VersionStatus: "drift"},
		}},
		{Name: "maybe", Error: "ssh: connect to host maybe port 22: No route to host", Machines: []dashboard.FleetMachine{}},
	}}
}

func executeFleet(t *testing.T, factory FleetFactory, listen DashboardListener, cfg config.Config, args ...string) (string, string, error) {
	t.Helper()
	return executeFleetWith(t, Dependencies{Fleet: factory, DashboardListen: listen}, cfg, args...)
}

func executeFleetWith(t *testing.T, deps Dependencies, cfg config.Config, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	deps.Out, deps.ErrOut = &stdout, &stderr
	if deps.DashboardOpen == nil {
		deps.DashboardOpen = func(context.Context, string) (bool, error) { return false, nil }
	}
	deps.LoadConfig = func(config.Options) (config.Config, error) { return cfg, nil }
	command := NewRootCommand(deps)
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), stderr.String(), err
}

// forge fleet --local reads this host through the factory's local collector; forge fleet without it reads the daemon (daemon_client_test.go).
func TestFleetLocalTableAndStructuredOutput(t *testing.T) {
	seen := 0
	factory := func(config.Config) (FleetService, error) {
		seen++
		return fakeFleetService{snapshot: fleetSample()}, nil
	}
	stdout, _, err := executeFleet(t, factory, nil, config.Config{}, "fleet", "--local")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mac (this host): apple, sw v0.11.2, 2 running, 0 stopped", "int-9054", "79h0m0s (sleeping soon)", "v0.10.0 (drift)"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in %q", want, stdout)
		}
	}
	stdout, _, err = executeFleet(t, factory, nil, config.Config{}, "fleet", "--local", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var host dashboard.FleetHost
	if err := json.Unmarshal([]byte(stdout), &host); err != nil || host.Name != "mac" || !host.Local {
		t.Fatalf("--local must print the local host record: %q err=%v", stdout, err)
	}
	if seen != 2 {
		t.Fatalf("--local did not reach the factory: %+v", seen)
	}
	if _, _, err := executeFleet(t, factory, nil, config.Config{}, "fleet", "extra"); err == nil {
		t.Fatal("positional arguments were accepted")
	}
}

func TestFleetFactoryErrorIsReturned(t *testing.T) {
	factory := func(config.Config) (FleetService, error) {
		return nil, errors.New("SW_MACHINE_INTERNAL: no service")
	}
	if _, _, err := executeFleet(t, factory, nil, config.Config{}, "fleet", "--local"); err == nil || !strings.Contains(err.Error(), "SW_MACHINE_INTERNAL") {
		t.Fatalf("err=%v", err)
	}
}

func TestDashboardCheckBindsAndReportsURL(t *testing.T) {
	factory := func(config.Config) (FleetService, error) {
		return fakeFleetService{snapshot: fleetSample()}, nil
	}
	var bound string
	listen := func(network, address string) (net.Listener, error) {
		bound = address
		return net.Listen(network, "127.0.0.1:0")
	}
	cfg := config.Config{Dashboard: config.Dashboard{Listen: "127.0.0.1:7171", Refresh: "20s"}}
	stdout, _, err := executeFleet(t, factory, listen, cfg, "dashboard", "--check")
	if err != nil {
		t.Fatal(err)
	}
	if bound != "127.0.0.1:7171" || !strings.Contains(stdout, "sw dashboard listening on http://127.0.0.1:") || !strings.Contains(stdout, "refresh 20s") || !strings.Contains(stdout, "tailscale serve --bg") {
		t.Fatalf("bound=%q stdout=%q", bound, stdout)
	}
	stdout, _, err = executeFleet(t, factory, listen, cfg, "dashboard", "--check", "--listen", "127.0.0.1:8181", "--refresh", "5s", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil || bound != "127.0.0.1:8181" || decoded["refresh"] != "5s" || !strings.HasPrefix(decoded["url"].(string), "http://127.0.0.1:") {
		t.Fatalf("bound=%q decoded=%v err=%v", bound, decoded, err)
	}
	if _, _, err := executeFleet(t, factory, listen, cfg, "dashboard", "--check", "--listen", "7070"); err == nil || !strings.Contains(err.Error(), "SW_DASHBOARD_LISTEN_INVALID") {
		t.Fatalf("invalid listen accepted: %v", err)
	}
	if _, _, err := executeFleet(t, factory, listen, cfg, "dashboard", "--check", "--refresh", "never"); err == nil || !strings.Contains(err.Error(), "SW_DASHBOARD_REFRESH_INVALID") {
		t.Fatalf("invalid refresh accepted: %v", err)
	}
	failing := func(string, string) (net.Listener, error) { return nil, errors.New("address in use") }
	if _, _, err := executeFleet(t, factory, failing, cfg, "dashboard", "--check"); err == nil || !strings.Contains(err.Error(), "SW_DASHBOARD_LISTEN_FAILED") {
		t.Fatalf("listen failure not reported: %v", err)
	}
}

// The dashboard serves the fleet the daemon's machines and hosts Views show, not a read of
// its own through the fleet service, until its context ends.
func TestDashboardServesUntilTheContextEnds(t *testing.T) {
	f := newFakeForged(t)
	factory := func(config.Config) (FleetService, error) {
		return fakeFleetService{snapshot: fleetSample()}, nil
	}
	listeners := make(chan net.Listener, 1)
	listen := func(network, _ string) (net.Listener, error) {
		listener, err := net.Listen(network, "127.0.0.1:0")
		if err == nil {
			listeners <- listener
		}
		return listener, err
	}
	var stdout bytes.Buffer
	cfg := config.Config{Fleet: config.Fleet{LocalName: "mac"}}
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &bytes.Buffer{}, Fleet: factory, DashboardListen: listen, DaemonSocket: f.socket, IntentDir: f.intents,
		LoadConfig: func(config.Options) (config.Config, error) { return cfg, nil }})
	ctx, cancel := context.WithCancel(context.Background())
	command.SetArgs([]string{"dashboard"})
	done := make(chan error, 1)
	go func() { done <- command.ExecuteContext(ctx) }()
	var listener net.Listener
	select {
	case listener = <-listeners:
	case <-time.After(3 * time.Second):
		t.Fatal("dashboard never listened")
	}
	body := httpGet(t, "http://"+listener.Addr().String()+"/api/fleet?refresh=1")
	var snapshot dashboard.FleetSnapshot
	if err := json.Unmarshal([]byte(body), &snapshot); err != nil {
		t.Fatalf("api=%s: %v", body, err)
	}
	names := map[string][]string{}
	for _, host := range snapshot.Hosts {
		for _, m := range host.Machines {
			names[host.Name] = append(names[host.Name], m.Name)
		}
	}
	if len(snapshot.Hosts) != 2 || snapshot.Hosts[0].Name != "mac" || !snapshot.Hosts[0].Local || !slices.Contains(names["mac"], "int-9313") ||
		!slices.Contains(names["maybe"], "int-7536") || strings.Contains(body, "int-9054") {
		t.Fatalf("the dashboard's fleet is not the daemon's View: %v\n%s", names, body)
	}
	if page := httpGet(t, "http://"+listener.Addr().String()+"/fragment/fleet?refresh=1"); !strings.Contains(page, "int-9313") || strings.Contains(page, "int-9054") {
		t.Fatalf("the fragment is not the daemon's View:\n%s", page)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dashboard did not stop after the context ended")
	}
}

func httpGet(t *testing.T, url string) string {
	t.Helper()
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDashboardOpensBrowserWhenConfiguredAndAvailable(t *testing.T) {
	factory := func(config.Config) (FleetService, error) {
		return fakeFleetService{snapshot: fleetSample()}, nil
	}
	ephemeral := func(network, _ string) (net.Listener, error) { return net.Listen(network, "127.0.0.1:0") }
	openedURLs := make(chan string, 4)
	opener := func(_ context.Context, url string) (bool, error) { openedURLs <- url; return true, nil }
	cfg := config.Config{Dashboard: config.Dashboard{Listen: "127.0.0.1:0", Open: true}}
	ctx, cancel := context.WithCancel(context.Background())
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &bytes.Buffer{}, Fleet: factory, DashboardListen: ephemeral, DashboardOpen: opener,
		LoadConfig: func(config.Options) (config.Config, error) { return cfg, nil }})
	command.SetArgs([]string{"dashboard"})
	done := make(chan error, 1)
	go func() { done <- command.ExecuteContext(ctx) }()
	select {
	case url := <-openedURLs:
		if !strings.HasPrefix(url, "http://127.0.0.1:") {
			t.Fatalf("opened %q", url)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("browser was never opened")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "opened in the default browser") {
		t.Fatalf("stdout=%q", stdout.String())
	}

	// --check never opens; --open and --no-open together are refused.
	if _, _, err := executeFleetWith(t, Dependencies{Fleet: factory, DashboardListen: ephemeral, DashboardOpen: opener}, cfg, "dashboard", "--check"); err != nil || len(openedURLs) != 0 {
		t.Fatalf("--check opened a browser: %d %v", len(openedURLs), err)
	}
	if _, _, err := executeFleetWith(t, Dependencies{Fleet: factory, DashboardListen: ephemeral, DashboardOpen: opener}, cfg, "dashboard", "--check", "--open", "--no-open"); err == nil || !strings.Contains(err.Error(), "SW_DASHBOARD_OPEN_CONFLICT") {
		t.Fatalf("conflicting flags accepted: %v", err)
	}
}

func TestDashboardTailnetListenerIsServedAndReported(t *testing.T) {
	factory := func(config.Config) (FleetService, error) {
		return fakeFleetService{snapshot: fleetSample()}, nil
	}
	ephemeral := func(network, _ string) (net.Listener, error) { return net.Listen(network, "127.0.0.1:0") }
	joined := make(chan *TailnetListenResult, 1)
	var seenOptions TailnetOptions
	fakeTailnet := func(_ context.Context, options TailnetOptions) (*TailnetListenResult, error) {
		seenOptions = options
		inner, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		listener := &TailnetListenResult{Listener: inner, URL: "https://forge-dashboard.example.ts.net/", HTTPS: true, Node: "forge-dashboard.example.ts.net"}
		joined <- listener
		return listener, nil
	}
	cfg := config.Config{Dashboard: config.Dashboard{Listen: "127.0.0.1:0", TailnetHostname: "forge-dashboard"}}
	ctx, cancel := context.WithCancel(context.Background())
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &bytes.Buffer{}, Fleet: factory, DashboardListen: ephemeral, TailnetListen: fakeTailnet,
		DashboardOpen: func(context.Context, string) (bool, error) { return false, nil }, LoadConfig: func(config.Options) (config.Config, error) { return cfg, nil }})
	command.SetArgs([]string{"dashboard", "--tailnet"})
	done := make(chan error, 1)
	go func() { done <- command.ExecuteContext(ctx) }()
	var listener *TailnetListenResult
	select {
	case listener = <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("tailnet listener never requested")
	}
	if seenOptions.Hostname != "forge-dashboard" {
		t.Fatalf("options=%+v", seenOptions)
	}
	body := httpGet(t, "http://"+listener.Listener.Addr().String()+"/healthz")
	if strings.TrimSpace(body) != "ok" {
		t.Fatalf("tailnet listener not served: %q", body)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "tailnet: https://forge-dashboard.example.ts.net/") {
		t.Fatalf("stdout=%q", stdout.String())
	}
	failing := func(context.Context, TailnetOptions) (*TailnetListenResult, error) {
		return nil, errors.New("login required")
	}
	if _, _, err := executeFleetWith(t, Dependencies{Fleet: factory, DashboardListen: ephemeral, TailnetListen: failing}, cfg, "dashboard", "--tailnet", "--output", "json"); err == nil || !strings.Contains(err.Error(), "SW_DASHBOARD_TAILNET_FAILED") {
		t.Fatalf("tailnet failure not reported: %v", err)
	}
}

func TestBrowserOpenerHonoursPlatformAndDisplay(t *testing.T) {
	fake := &runner.Fake{}
	found := func(name string) (string, error) { return "/usr/bin/" + name, nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	opened, err := defaultBrowserOpener(fake, "darwin", found, func(string) string { return "" })(context.Background(), "http://x/")
	if err != nil || !opened || len(fake.Calls) != 1 || fake.Calls[0].Name != "open" {
		t.Fatalf("darwin: opened=%v err=%v calls=%+v", opened, err, fake.Calls)
	}
	if opened, _ := defaultBrowserOpener(fake, "linux", found, func(string) string { return "" })(context.Background(), "http://x/"); opened {
		t.Fatal("linux without a display opened a browser")
	}
	display := func(name string) string {
		if name == "DISPLAY" {
			return ":0"
		}
		return ""
	}
	if opened, _ := defaultBrowserOpener(fake, "linux", found, display)(context.Background(), "http://x/"); !opened || fake.Calls[len(fake.Calls)-1].Name != "xdg-open" {
		t.Fatalf("linux with display: calls=%+v", fake.Calls)
	}
	if opened, _ := defaultBrowserOpener(fake, "linux", missing, display)(context.Background(), "http://x/"); opened {
		t.Fatal("missing xdg-open reported as opened")
	}
	if opened, _ := defaultBrowserOpener(fake, "windows", found, display)(context.Background(), "http://x/"); opened {
		t.Fatal("unsupported platform opened a browser")
	}
}

func TestFleetTableShowsStuckMachinesAndWarnings(t *testing.T) {
	snapshot := fleetSample()
	snapshot.Hosts[0].Machines[1].State = "stopping"
	snapshot.Hosts[0].Machines[1].Stuck = true
	snapshot.Hosts[0].Machines[1].StuckFor = "3h0m0s"
	snapshot.Hosts[0].Warning = "1 machine(s) stuck; restart the machine provider"
	factory := func(config.Config) (FleetService, error) {
		return fakeFleetService{snapshot: snapshot}, nil
	}
	stdout, _, err := executeFleet(t, factory, nil, config.Config{}, "fleet", "--local")
	if err != nil || !strings.Contains(stdout, "stopping (stuck 3h0m0s)") || !strings.Contains(stdout, "warning: 1 machine(s) stuck") {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
}

// TestDashboardRefreshFlagOverridesABadConfiguredValue pins precedence: an
// explicit --refresh wins, so a broken dashboard.refresh in the configuration
// can be worked around from the command line; without the flag it still fails.
func TestDashboardRefreshFlagOverridesABadConfiguredValue(t *testing.T) {
	factory := func(config.Config) (FleetService, error) {
		return fakeFleetService{snapshot: fleetSample()}, nil
	}
	listen := func(network, _ string) (net.Listener, error) { return net.Listen(network, "127.0.0.1:0") }
	cfg := config.Config{Dashboard: config.Dashboard{Refresh: "soon"}}
	stdout, _, err := executeFleet(t, factory, listen, cfg, "dashboard", "--check", "--refresh", "15s")
	if err != nil || !strings.Contains(stdout, "refresh 15s") {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	if _, _, err := executeFleet(t, factory, listen, cfg, "dashboard", "--check"); err == nil || !strings.Contains(err.Error(), "dashboard.refresh") {
		t.Fatalf("bad configured refresh accepted: %v", err)
	}
}
