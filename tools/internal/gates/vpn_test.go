package gates_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

// fakeGateway is a native work VPN gateway's HTTP API on a Unix socket: its control
// requests, health and hostname rules, with the tunnel in memory.
type fakeGateway struct {
	dir   string
	mu    sync.Mutex
	state string
	calls []string
}

// startGatewayAt serves a fake native gateway whose tunnel is connected at dir/control.sock
// until the test ends.
func startGatewayAt(t *testing.T, dir string) *fakeGateway {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	g := &fakeGateway{dir: dir, state: "connected"}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(g.serve), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return g
}

func (g *fakeGateway) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	reply := func(value any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /v1/control":
		var request struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		g.calls = append(g.calls, request.Action)
		switch request.Action {
		case "off":
			g.state = "off"
		case "on":
			g.state = "needs-code"
		}
		reply(map[string]any{"status": map[string]any{"protocol": 1, "desired_connected": true, "state": g.state, "work_access": "verified"}})
	case "GET /v1/health":
		reply(map[string]any{"services": map[string]string{"sw-vpnd": "active"}, "tunnel": "up", "vpn_dns": "ok", "problems": []string{}})
	case "GET /v1/rules":
		reply(map[string]any{
			"proxy_domains": []string{"corp.example.com"}, "direct_domains": []string{}, "dns_domains": []string{},
			"routes": []string{"10.20.0.0/16"}, "synthetic_prefix": "100.64.100.0/22", "direct_dns_server": "1.1.1.1",
			"dns_address": "100.64.0.1",
		})
	default:
		http.NotFound(w, r)
	}
}

// controlCalls are the control actions the gateway was sent, past status reads.
func (g *fakeGateway) controlCalls() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(g.calls), func(a string) bool { return a == "status" })
}

// startFakeRootHelper serves the root helper's JSON-line protocol on socketPath.
func startFakeRootHelper(t *testing.T, socketPath string) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write([]byte("{\"version\":1,\"running\":true,\"build\":\"abc1234\"}\n"))
			}(conn)
		}
	}()
}

// writeProfileTar creates a valid POSIX tar archive matching the cloud gateway's /etc/sw-vpn.
func writeProfileTar(t *testing.T, dest string) {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	entries := map[string]string{
		"ca.crt":       "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n",
		"cert.crt":     "-----BEGIN CERTIFICATE-----\ncert\n-----END CERTIFICATE-----\n",
		"key.key":      "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n",
		"ta.key":       "-----BEGIN OpenVPN Static key V1-----\nta\n-----END OpenVPN Static key V1-----\n",
		"client.conf":  "remote vpn.example.com 1194\nca /etc/sw-vpn/ca.crt\ncert /etc/sw-vpn/cert.crt\nkey /etc/sw-vpn/key.key\ntls-auth /etc/sw-vpn/ta.key 1\nverb 1\n",
		"gateway.json": `{"username":"example","routes":["10.20.0.0/16"],"dns_server":"10.20.0.2","dns_domains":["corp.internal"],"proxy_domains":["corp.example.com"]}`,
	}
	for name, body := range entries {
		hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// R2 commit 14 / P3c gate: the work VPN's native Rust host steps through forged's socket
// against a fake native gateway, a local Tailscale API mock, a fake Unix-socket root
// helper, and fake host binaries (tailscale, security, launchctl, sw-vpnd,
// sw-vpn-helper) on PATH — with no --forge CLI shim.
func TestTheVPNSetupChecklistsStepsRunThroughTheGatesAgainstAFakeGateway(t *testing.T) {
	var splitMu sync.Mutex
	splitDNS := map[string][]string{}
	tsAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/oauth/token":
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tailnet/-/dns/split-dns":
			splitMu.Lock()
			defer splitMu.Unlock()
			_ = json.NewEncoder(w).Encode(splitDNS)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v2/tailnet/-/dns/split-dns":
			var patch map[string][]string
			_ = json.NewDecoder(r.Body).Decode(&patch)
			splitMu.Lock()
			for k, v := range patch {
				splitDNS[k] = v
			}
			splitMu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tsAPI.Close()

	work := gates.ShortDir(t, "fvh")
	fakeBin := filepath.Join(work, "bin")
	if err := os.MkdirAll(fakeBin, 0o700); err != nil {
		t.Fatal(err)
	}
	tarPath := filepath.Join(work, "profile.tar")
	writeProfileTar(t, tarPath)

	launchDaemons := filepath.Join(work, "daemons")
	helperInstall := filepath.Join(work, "libexec")
	helperLegacy := filepath.Join(work, "libexec-legacy")
	resolverDir := filepath.Join(work, "resolver")
	for _, d := range []string{launchDaemons, helperInstall, resolverDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	helperSock := filepath.Join(work, "helper.sock")
	launchState := filepath.Join(work, "launchctl.loaded")

	scripts := map[string]string{
		"tailscale":     "#!/bin/sh\ncat '" + tarPath + "'\n",
		"security":      "#!/bin/sh\nprintf 'k123456:tskey-client-abcdefghijkl\\n'\n",
		"launchctl":     "#!/bin/sh\ncase \"$1\" in\nbootstrap) : > '" + launchState + "' ;;\nprint) [ -e '" + launchState + "' ] ;;\n*) exit 0 ;;\nesac\n",
		"sw-vpnd":       "#!/bin/sh\nexit 0\n",
		"sw-vpn-helper": "#!/bin/sh\nexit 0\n",
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(fakeBin, name), []byte(body), 0o700); err != nil { // #nosec G306 -- test fake binary.
			t.Fatal(err)
		}
	}

	guards := runtime.GOOS == "darwin"
	if guards {
		guardBody := "# Managed by Forge work VPN. Rule names fail when the gateway is unreachable.\nnameserver 100.64.0.1\n"
		if err := os.WriteFile(filepath.Join(resolverDir, "corp.example.com"), []byte(guardBody), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var gateway *fakeGateway
	approvals := "- {principal: \"*@*\", action: \"vpn.*\", resources: [\"*\"], scope: user}\n"
	h := gates.Start(t, gates.Options{
		Config:    "fleet:\n  local_name: gate\nvpn:\n  placement: native\n",
		Approvals: &approvals,
		Prepare: func(home string) error {
			gateway = startGatewayAt(t, filepath.Join(home, ".local", "state", "somewhere", "vpn-native"))
			return nil
		},
		Env: []string{
			"PATH=" + fakeBin + ":" + os.Getenv("PATH"),
			"SOMEWHERE_VPN_HARNESS_TAILSCALE_API_BASE=" + tsAPI.URL,
			"SOMEWHERE_VPN_HARNESS_LAUNCH_DAEMONS_DIR=" + launchDaemons,
			"SOMEWHERE_VPN_HARNESS_HELPER_INSTALL_DIR=" + helperInstall,
			"SOMEWHERE_VPN_HARNESS_HELPER_LEGACY_DIR=" + helperLegacy,
			"SOMEWHERE_VPN_HARNESS_HELPER_SOCKET=" + helperSock,
			"SOMEWHERE_VPN_HARNESS_RESOLVER_DIR=" + resolverDir,
			"SOMEWHERE_VPN_HARNESS_ACCOUNT=gate",
		},
	})
	intents := t.TempDir()

	// Before setup: profile, rename, root helper, gateway agent, and split DNS lack;
	// gateway, placement, (resolver guards on macOS), and switch hold.
	expectedLines := 13
	if guards {
		expectedLines = 14
	}
	checklist := readinessOnce(t, h, intents, expectedLines)
	if !strings.HasPrefix(checklist[0], "✗ profile: ") {
		t.Fatalf("expected profile lacking first, got:\n%s", strings.Join(checklist, "\n"))
	}

	placement := forge(h, intents, "vpn", "placement")
	if placement.err != nil || !strings.HasPrefix(placement.stdout, "placement: native\ngateway running: true\nvpn: connected\n") ||
		!strings.Contains(placement.stdout, "switch: on: ") {
		t.Fatalf("forge vpn placement: %v\n%s\n%s", placement.err, placement.stdout, placement.stderr)
	}

	setup := submit(t, h, "setup-gate", "vpn.setup.v1", map[string]any{})
	child, interaction := waitingChild(t, h, setup, "root-helper")
	if interaction.Kind != contract.InteractionKindLocalAdminPassword || interaction.Subject != "vpn-setup:root-helper" ||
		interaction.Place != contract.InteractionPlaceTerminal || interaction.Account == nil || *interaction.Account != "gate" ||
		!strings.Contains(interaction.Purpose, "sw vpn setup --privileged") {
		t.Fatalf("the root helper's request: %+v", interaction)
	}
	// Simulate forge vpn setup --privileged installing and starting the root helper.
	startFakeRootHelper(t, helperSock)
	if err := os.WriteFile(filepath.Join(launchDaemons, "dev.fairlycertain.somewhere.vpn-helper.plist"), []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	answerInteraction(t, h, child, "attempt-1")
	op := settledWithin(t, h, setup, 30*time.Second)
	if op.State != contract.OperationStateSucceeded {
		t.Fatalf("vpn.setup.v1 ended %s: %+v", op.State, op.Result)
	}
	var keys []string
	for _, c := range *op.Children {
		keys = append(keys, c.Key)
	}
	plan := []string{"profile", "rename", "root-helper", "gateway-agent", "gateway", "placement", "split-dns"}
	if guards {
		plan = append(plan, "resolver-guards")
	}
	if !slices.Equal(keys, plan) {
		t.Fatalf("the setup dispatched %v", keys)
	}
	// Verify native Rust steps wrote real artifacts: LaunchAgent targeting sw-vpnd native
	// and Split DNS patched on the Tailscale API.
	plist, err := os.ReadFile(filepath.Join(h.Home, "Library", "LaunchAgents", "dev.fairlycertain.somewhere.vpn-native.plist"))
	if err != nil || !strings.Contains(string(plist), "sw-vpnd") || !strings.Contains(string(plist), "<string>native</string>") {
		t.Fatalf("gateway LaunchAgent plist: err=%v\n%s", err, plist)
	}
	splitMu.Lock()
	gotSplit := slices.Clone(splitDNS["corp.example.com"])
	splitMu.Unlock()
	if !slices.Equal(gotSplit, []string{"100.64.0.1"}) {
		t.Fatalf("split DNS = %v, want [100.64.0.1]", gotSplit)
	}

	wantHeld := 8
	if guards {
		wantHeld = 9
	}
	held := readinessOnce(t, h, intents, wantHeld)
	for _, line := range held {
		if !strings.HasPrefix(line, "✓ ") {
			t.Fatalf("after setup the checklist reads\n%s", strings.Join(held, "\n"))
		}
	}
	if calls := gateway.controlCalls(); len(calls) != 0 {
		t.Fatalf("setup sent the gateway %v", calls)
	}
}

// readinessOnce is forge readiness vpn's lines once it prints count of them, checking the
// whole checklist again until then.
func readinessOnce(t *testing.T, h *gates.Harness, intents string, count int) []string {
	t.Helper()
	var r ran
	var lines []string
	if !wait.ForEvery(20*time.Second, 50*time.Millisecond, func() bool {
		r = forge(h, intents, "readiness", "vpn")
		lines = strings.Split(strings.TrimRight(r.stdout, "\n"), "\n")
		return r.err == nil && len(lines) == count
	}) {
		t.Fatalf("forge readiness vpn: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	return lines
}

// waitingChild is the parent's child keyed key once it waits on a person, and what it asks.
func waitingChild(t *testing.T, h *gates.Harness, parent, key string) (string, contract.Interaction) {
	t.Helper()
	var id string
	var op contract.Operation
	if !wait.ForEvery(20*time.Second, 20*time.Millisecond, func() bool {
		if id = childID(operationByID(t, h, parent), key); id == "" {
			return false
		}
		op = operationByID(t, h, id)
		return op.Interaction != nil && op.State == contract.OperationStateWaiting
	}) {
		t.Fatalf("%s never waited on a person: %+v", key, operationByID(t, h, parent))
	}
	return id, *op.Interaction
}

// answerInteraction answers an interaction's attempt with no code, as forge vpn setup
// --privileged does once the step's sudo path ran.
func answerInteraction(t *testing.T, h *gates.Harness, id, attempt string) {
	t.Helper()
	arguments := map[string]any{}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	schema, _ := kernel.KernelSchema(kernel.CapabilityAnswer)
	status, data, err := h.Do(http.MethodPost, "/v1/operations/"+id+"/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "capability": kernel.CapabilityAnswer, "key": attempt,
		"arguments": arguments, "authority": daemonID(t, h), "payload_digest": digest, "schema": schema,
	})
	if err != nil || status >= 300 {
		t.Fatalf("answer %s: %d %v %s", attempt, status, err, data)
	}
}

// settledWithin polls the Operation until it settles within timeout.
func settledWithin(t *testing.T, h *gates.Harness, id string, timeout time.Duration) contract.Operation {
	t.Helper()
	var op contract.Operation
	if !wait.ForEvery(timeout, 20*time.Millisecond, func() bool {
		op = operationByID(t, h, id)
		return !unsettled(op.State)
	}) {
		t.Fatalf("%s never settled: %+v", id, op)
	}
	return op
}
