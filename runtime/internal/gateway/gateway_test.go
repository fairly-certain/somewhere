package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestStatusBoundsStalledSocksNegotiation(t *testing.T) {
	dir := t.TempDir()
	// Some nc implementations do not apply -w to SOCKS negotiation. Exercise
	// the actual process boundary with a probe that ignores every argument.
	if err := os.WriteFile(filepath.Join(dir, "nc"), []byte("#!/bin/sh\nexec sleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	s := New(runner.ExecRunner{}, Config{StateDir: dir, BridgeAddress: "127.0.0.1", SocksPort: 1080})
	s.Timeout = 20 * time.Millisecond
	s.Dial = func(_ context.Context, address string) error {
		if address == "127.0.0.1:1080" {
			return nil
		}
		return errors.New("not reachable")
	}
	s.HTTPProbe = func(context.Context, string, string) error { return errors.New("not reachable") }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	started := time.Now()
	status := s.Status(ctx)
	if status.Mode != ModeDown || status.Forward.Git || time.Since(started) >= time.Second {
		t.Fatalf("stalled SOCKS status was not bounded: status=%+v elapsed=%s", status, time.Since(started))
	}
}

func testService(t *testing.T, reachable map[string]bool, fake *runner.Fake) Service {
	t.Helper()
	cfg := Config{MacSSHTarget: "mac", BridgeAddress: "10.232.1.1", SocksPort: 1080, DatabaseHost: "db.corp.example.com", DatabasePort: 54321,
		RegistryProbeURL: "https://registry.tools.example.com/probe.pom", GitSSHHost: "ssh.git.tools.example.com", GitSSHPort: 2222, StateDir: t.TempDir()}
	service := New(fake, cfg)
	service.Dial = func(_ context.Context, address string) error {
		if reachable["dial:"+address] {
			return nil
		}
		return errors.New("unreachable " + address)
	}
	service.HTTPProbe = func(_ context.Context, rawURL, proxy string) error {
		if reachable["http:"+rawURL+"|"+proxy] {
			return nil
		}
		return errors.New("unreachable " + rawURL)
	}
	return service
}

func TestDirectRouteNeedsNoGateway(t *testing.T) {
	fake := &runner.Fake{}
	service := testService(t, map[string]bool{
		"dial:db.corp.example.com:54321": true, "http:https://registry.tools.example.com/probe.pom|": true, "dial:ssh.git.tools.example.com:2222": true,
	}, fake)
	status, err := service.Ensure(context.Background())
	if err != nil || status.Mode != ModeDirect || status.Running || status.SocksAddress != "" {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	if calls, _ := fake.Snapshot(); len(calls) != 0 {
		t.Fatalf("direct mode must not run ssh: %v", calls)
	}
	env := service.GuestEnvironment(status)
	if env["SOMEWHERE_NETWORK_MODE"] != ModeDirect || env["SOMEWHERE_SOCKS_PROXY"] != "" || env["SOMEWHERE_DB_HOST"] != "" {
		t.Fatalf("guest env %v", env)
	}
	state, err := LoadState(service.Config.StateDir)
	if err != nil || state.Mode != ModeDirect {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

func TestBuildRouteDoesNotRequireDatabase(t *testing.T) {
	fake := &runner.Fake{}
	service := testService(t, map[string]bool{
		"http:https://registry.tools.example.com/probe.pom|": true, "dial:ssh.git.tools.example.com:2222": true,
	}, fake)
	status, err := service.EnsureFor(context.Background(), Requirements{Registry: true, Git: true})
	if err != nil || status.Mode != ModeDirect {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	if status.Direct.Database {
		t.Fatalf("database should remain unavailable: %+v", status.Direct)
	}
	if calls, _ := fake.Snapshot(); len(calls) != 0 {
		t.Fatalf("build route must not start a gateway: %v", calls)
	}
}

// stagedRunner answers ssh -O check with failure until the master has been
// started. Status probes run concurrently, so it locks like runner.Fake does.
type stagedRunner struct {
	runner.Fake
	lock    sync.Mutex
	started bool
}

func (r *stagedRunner) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	r.Calls = append(r.Calls, command)
	joined := strings.Join(command.Args, " ")
	switch {
	case command.Name == "ssh" && strings.Contains(joined, "-O check"):
		if r.started {
			return runner.Result{}, nil
		}
		return runner.Result{}, errors.New("no master")
	case command.Name == "ssh" && strings.Contains(joined, "-M -S"):
		r.started = true
		// ssh -M creates the control socket; the fake creates a placeholder file.
		for index, arg := range command.Args {
			if arg == "-S" && index+1 < len(command.Args) {
				_ = os.WriteFile(command.Args[index+1], nil, 0o600)
			}
		}
		return runner.Result{}, nil
	case command.Name == "nc":
		return runner.Result{}, nil
	case command.Name == "ssh" && strings.Contains(joined, "dscacheutil"):
		return runner.Result{Stdout: []byte("10.50.0.7\n")}, nil
	}
	return runner.Result{}, nil
}

func TestForwardModeStartsGatewayAndExposesBridgeAddresses(t *testing.T) {
	fake := &stagedRunner{}
	reachable := map[string]bool{
		"dial:10.232.1.1:54321": true, "http:https://registry.tools.example.com/probe.pom|socks5://10.232.1.1:1080": true,
	}
	service := testService(t, reachable, &runner.Fake{})
	service.Runner = fake
	// The control socket must exist for masterRunning to consult ssh.
	status, err := service.Ensure(context.Background())
	if err != nil || status.Mode != ModeForward || status.SocksAddress != "10.232.1.1:1080" || status.DatabaseAddress != "10.232.1.1:54321" {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	var start []string
	for _, call := range fake.Calls {
		if call.Name == "ssh" && strings.Contains(strings.Join(call.Args, " "), "-M -S") {
			start = call.Args
		}
	}
	joined := strings.Join(start, " ")
	if !strings.Contains(joined, "-D 10.232.1.1:1080") || !strings.Contains(joined, "-L 10.232.1.1:54321:db.corp.example.com:54321") || !strings.HasSuffix(joined, " mac") || !strings.Contains(joined, "BatchMode=yes") {
		t.Fatalf("ssh master args %v", start)
	}
	env := service.GuestEnvironment(status)
	if env["SOMEWHERE_NETWORK_MODE"] != ModeForward || env["SOMEWHERE_SOCKS_PROXY"] != "10.232.1.1:1080" || env["SOMEWHERE_DB_HOST"] != "10.232.1.1" || env["SOMEWHERE_DB_PORT"] != "54321" {
		t.Fatalf("guest env %v", env)
	}
	if status.RegistryAddress != "10.50.0.7" || env["SOMEWHERE_HOSTS_EXTRA"] != "10.50.0.7 registry.tools.example.com" {
		t.Fatalf("registry address must be resolved through the Mac for the guest hosts file: %+v env=%v", status, env)
	}
}

func TestForwardBuildRouteDoesNotRequireDatabase(t *testing.T) {
	fake := &stagedRunner{}
	reachable := map[string]bool{
		"http:https://registry.tools.example.com/probe.pom|socks5://10.232.1.1:1080": true,
	}
	service := testService(t, reachable, &runner.Fake{})
	service.Runner = fake
	status, err := service.EnsureFor(context.Background(), Requirements{Registry: true, Git: true})
	if err != nil || status.Mode != ModeForward || status.Forward.Database {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestExternalSocksListenerIsReusedAndOnlyForwardIsOpened(t *testing.T) {
	fake := &stagedRunner{}
	reachable := map[string]bool{
		"dial:10.232.1.1:1080": true, "dial:10.232.1.1:54321": true, "http:https://registry.tools.example.com/probe.pom|socks5://10.232.1.1:1080": true,
	}
	service := testService(t, reachable, &runner.Fake{})
	service.Runner = fake
	status, err := service.Start(context.Background())
	if err != nil || status.Mode != ModeForward {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	for _, call := range fake.Calls {
		joined := strings.Join(call.Args, " ")
		if call.Name == "ssh" && strings.Contains(joined, "-M -S") && strings.Contains(joined, "-D ") {
			t.Fatalf("must not bind a second SOCKS listener: %v", call.Args)
		}
	}
}

func TestGatewayDownWhenMacCannotReachNetwork(t *testing.T) {
	fake := &stagedRunner{}
	service := testService(t, map[string]bool{}, &runner.Fake{})
	service.Runner = fake
	_, err := service.Start(context.Background())
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_GATEWAY_DOWN" {
		t.Fatalf("expected SW_GATEWAY_DOWN, got %v", err)
	}
	if _, err := LoadState(service.Config.StateDir); err != nil {
		t.Fatal(err)
	}
}

// TestRegistryHostPolicy pins what registryHost accepts. It is the one choke point
// the resolve call and the guest /etc/hosts pin share, and net/url does not
// filter for it: every rejected input below parses cleanly, with the
// metacharacter returned verbatim from Hostname().
func TestRegistryHostPolicy(t *testing.T) {
	for _, accepted := range []struct{ url, host string }{
		{"https://registry.tools.example.com/probe.pom", "registry.tools.example.com"},
		{"http://registry:8081/probe", "registry"}, // a port is stripped, not rejected
		{"http://10.50.0.7/probe", "10.50.0.7"},    // an IPv4 literal is resolvable and pinnable
		{"http://REGISTRY.example.com/a", "REGISTRY.example.com"},
	} {
		if got := registryHost(accepted.url); got != accepted.host {
			t.Errorf("registryHost(%q) = %q, want %q", accepted.url, got, accepted.host)
		}
	}
	for _, rejected := range []string{
		"http://a$(id)b/", "http://foo;id/", "http://a&b/", "http://a>b/",
		"http://a<b/", "http://a'b/", "http://a\"b/", "http://a*b/",
		"http://a(b)/", "http://a$IFSb/",
		"http://[::1]/",              // IPv6 literals keep their colons past Hostname()
		"http://[2001:db8::1]:8081/", // ...with or without a port
		"registry.example.com",       // no scheme, so Hostname() is empty
		"",
	} {
		if got := registryHost(rejected); got != "" {
			t.Errorf("registryHost(%q) = %q; a value that is not a usable host must be dropped", rejected, got)
		}
	}
}

// TestResolveThroughMacPassesTheHostAsAnArgument proves the remote command
// carries the host as argv rather than as script text. The hostile values are
// ones config validation and progetHost both reject, so this covers the quoting
// layer on its own: it must hold even if a caller reaches it directly.
func TestResolveThroughMacPassesTheHostAsAnArgument(t *testing.T) {
	if strings.Contains(resolveScript, "%s") || strings.Contains(resolveScript, "proget") {
		t.Fatal("the resolve script must not interpolate a host name")
	}
	if !strings.Contains(resolveScript, `"$1"`) {
		t.Fatal("the resolve script must read the host from $1")
	}
	for _, host := range []string{"registry.tools.example.com", "a$(id)b", "foo;id", "a b", "it's"} {
		fake := &runner.Fake{Responses: []runner.FakeResult{{Result: runner.Result{Stdout: []byte("10.50.0.7\n")}}}}
		service := Service{Runner: fake, Config: Config{MacSSHTarget: "mac"}}
		if got := service.resolveThroughMac(context.Background(), host); got != "10.50.0.7" {
			t.Fatalf("resolveThroughMac(%q) = %q", host, got)
		}
		calls, _ := fake.Snapshot()
		if len(calls) != 1 || calls[0].Name != "ssh" {
			t.Fatalf("calls=%+v", calls)
		}
		// sshd joins the arguments after the destination and hands them to the
		// remote login shell, so the host must already be one quoted word.
		want := "sh -c " + runner.ShellQuote(resolveScript) + " forge-resolve " + runner.ShellQuote(host)
		if remote := calls[0].Args[len(calls[0].Args)-1]; remote != want {
			t.Fatalf("remote command\n got %q\nwant %q", remote, want)
		}
		// And a real shell must read that quoted word back as the host itself,
		// with nothing expanded, split or executed.
		out, err := exec.Command("sh", "-c", `printf %s "$1"`, "forge-resolve", runner.ShellQuote(host)).Output()
		if err != nil {
			t.Fatalf("shell rejected the quoted host %q: %v", host, err)
		}
		if string(out) != runner.ShellQuote(host) {
			t.Fatalf("a shell read the quoted host as %q, want the literal %q", out, runner.ShellQuote(host))
		}
		out, err = exec.Command("sh", "-c", "printf %s "+runner.ShellQuote(host)).Output()
		if err != nil {
			t.Fatalf("shell rejected %q: %v", host, err)
		}
		if string(out) != host {
			t.Fatalf("one round of shell parsing turned %q into %q", host, out)
		}
	}
}

// TestGuestEnvironmentOmitsAnUnusableProGetHost keeps the /etc/hosts pin
// consistent with the resolve path: provisioning appends SOMEWHERE_HOSTS_EXTRA
// verbatim, where an address with no name is a malformed entry.
func TestGuestEnvironmentOmitsAnUnusableRegistryHost(t *testing.T) {
	base := Config{BridgeAddress: "10.232.1.1", SocksPort: 1080, DatabaseHost: "db.corp.example.com", DatabasePort: 54321}
	for _, scenario := range []struct {
		name, probeURL, address, want string
	}{
		{"usable host and address", "https://registry.example.com/p", "10.50.0.7", "10.50.0.7 registry.example.com"},
		{"host Somewhere would not resolve", "http://a$(id)b/p", "10.50.0.7", ""},
		{"no address resolved", "https://registry.example.com/p", "", ""},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			config := base
			config.RegistryProbeURL = scenario.probeURL
			env := Service{Config: config}.GuestEnvironment(Status{Mode: ModeForward, RegistryAddress: scenario.address})
			if env["SOMEWHERE_HOSTS_EXTRA"] != scenario.want {
				t.Fatalf("SOMEWHERE_HOSTS_EXTRA=%q, want %q", env["SOMEWHERE_HOSTS_EXTRA"], scenario.want)
			}
		})
	}
}

// TestRegistryHostLengthBoundary is the gateway half of the boundary check that
// config_test asserts for validation. probeHostPattern is mirrored in both
// packages, so an off-by-one in the shared tail bound has to fail here too
// rather than being masked by the other package's test.
func TestRegistryHostLengthBoundary(t *testing.T) {
	const maxHostLength = 253
	longest := strings.Repeat("a", maxHostLength)
	if got := registryHost("https://" + longest + "/probe.pom"); got != longest {
		t.Fatalf("a %d-character host was dropped (got %d characters)", maxHostLength, len(got))
	}
	tooLong := strings.Repeat("a", maxHostLength+1)
	if got := registryHost("https://" + tooLong + "/probe.pom"); got != "" {
		t.Fatalf("a %d-character host was accepted: %d characters", len(tooLong), len(got))
	}
}

func TestForwardHostStillPrefersAWorkingDirectRoute(t *testing.T) {
	fake := &stagedRunner{}
	service := testService(t, map[string]bool{
		"dial:db.corp.example.com:54321": true, "http:https://registry.tools.example.com/probe.pom|": true, "dial:ssh.git.tools.example.com:2222": true,
		"dial:10.232.1.1:1080": true, "dial:10.232.1.1:54321": true, "http:https://registry.tools.example.com/probe.pom|socks5://10.232.1.1:1080": true,
	}, &runner.Fake{})
	service.Runner = fake
	if err := service.saveState(Status{Mode: ModeForward}); err != nil {
		t.Fatal(err)
	}
	status := service.Status(context.Background())
	if status.Mode != ModeDirect || status.Running || status.SocksExternal || status.SocksAddress != "" || status.RegistryAddress != "" || status.Forward != (Probes{}) {
		t.Fatalf("a working direct route must win and report no gateway: %+v", status)
	}
	if len(fake.Calls) == 0 {
		t.Fatal("a host last in forward mode probes the gateway alongside the direct route")
	}
}

func TestReusingHTTPProbeKeepsTheConnectionAndStillProbesEachTime(t *testing.T) {
	var requests, connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("sign in"))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	probe := ReusingHTTPProbe()
	for range 3 {
		if err := probe(context.Background(), server.URL, ""); err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 3 || connections.Load() != 1 {
		t.Fatalf("requests=%d connections=%d; want 3 probes over 1 connection", requests.Load(), connections.Load())
	}
	server.Close()
	if err := probe(context.Background(), server.URL, ""); err == nil {
		t.Fatal("a route that went away must fail the probe")
	}
}

func TestModeMatchesStatusWithoutAskingTheMac(t *testing.T) {
	fake := &stagedRunner{started: true}
	service := testService(t, map[string]bool{
		"dial:10.232.1.1:54321": true, "http:https://registry.tools.example.com/probe.pom|socks5://10.232.1.1:1080": true,
	}, &runner.Fake{})
	service.Runner = fake
	if err := os.WriteFile(service.socket(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if mode := service.Mode(context.Background()); mode != ModeForward {
		t.Fatalf("mode = %q", mode)
	}
	for _, call := range fake.Calls {
		if strings.Contains(strings.Join(call.Args, " "), "dscacheutil") {
			t.Fatalf("Mode must not resolve through the Mac: %+v", call)
		}
	}
	if status := service.Status(context.Background()); status.Mode != ModeForward || status.RegistryAddress != "10.50.0.7" {
		t.Fatalf("Status still resolves the ProGet address: %+v", status)
	}
}

// TestSavedStateRoundTripsAndIsReplacedWhole: commands read gateway.json
// while another may be saving it, so a save replaces the file in one step
// with a private mode and leaves no temporary file behind.
func TestSavedStateRoundTripsAndIsReplacedWhole(t *testing.T) {
	service := testService(t, map[string]bool{}, &runner.Fake{})
	for _, status := range []Status{{Mode: ModeForward}, {Mode: ModeDirect}} {
		if err := service.saveState(status); err != nil {
			t.Fatal(err)
		}
		state, err := LoadState(service.Config.StateDir)
		if err != nil || state.Mode != status.Mode || state.SavedAt.IsZero() {
			t.Fatalf("state=%+v err=%v", state, err)
		}
		if want := map[string]string{ModeForward: "socks5://10.232.1.1:1080", ModeDirect: ""}[status.Mode]; state.SocksURL != want {
			t.Fatalf("socks url %q, want %q", state.SocksURL, want)
		}
	}
	info, err := os.Stat(filepath.Join(service.Config.StateDir, "gateway.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v err=%v", info.Mode().Perm(), err)
	}
	entries, err := os.ReadDir(service.Config.StateDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("state directory holds %v (err %v), want only gateway.json", entries, err)
	}
	if missing, err := LoadState(filepath.Join(t.TempDir(), "absent")); err != nil || missing.Mode != "" {
		t.Fatalf("missing state = %+v, %v", missing, err)
	}
}

// TestStateReadersNeverSeeAPartialSave: a reader racing a save must get the
// old or the new state, never a truncated file.
func TestStateReadersNeverSeeAPartialSave(t *testing.T) {
	service := testService(t, map[string]bool{}, &runner.Fake{})
	if err := service.saveState(Status{Mode: ModeDirect}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var group sync.WaitGroup
	group.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				_ = service.saveState(Status{Mode: ModeForward})
			}
		}
	})
	defer func() { close(done); group.Wait() }()
	for range 3000 {
		if _, err := LoadState(service.Config.StateDir); err != nil {
			t.Fatalf("a reader saw a partial state file: %v", err)
		}
	}
}
