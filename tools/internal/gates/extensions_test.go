package gates_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/extensions/testconn"
	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// Slice 8 against the Rust forged (rust-r2.md, commit 22): the module lifecycle over the
// harness's compiled test bundles, and the supervised external host running the test
// connector, cmd/forge-testconn's code, as an installed bundle's process.

// connectorArg makes this test binary, run again as an installed bundle's process, serve
// the test connector (testconn.Run) instead of the tests: its arguments are the mode, the
// manifest it serves and the address every fetch dials.
const connectorArg = "-forge-test-connector"

// TestMain serves the test connector when the harness's host spawns this binary.
func TestMain(m *testing.M) {
	if len(os.Args) == 5 && os.Args[1] == connectorArg {
		os.Exit(serveConnector(testconn.Mode(os.Args[2]), os.Args[3], os.Args[4]))
	}
	os.Exit(m.Run())
}

func serveConnector(mode testconn.Mode, manifest, address string) int {
	text, err := os.ReadFile(manifest) // #nosec G304 -- the manifest the test installed.
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	cfg := testconn.Config{Mode: mode, Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		// reach-owner's address is the daemon's socket, which it tries to reach as the owner.
		if mode == testconn.ReachOwner {
			network = "unix"
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}}
	if err := json.Unmarshal(text, &cfg.Manifest); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := testconn.Run(os.Stdin, os.Stdout, cfg); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// statusPage is what the probe fetches: longer than a result carries inline.
var statusPage = "<!doctype html><html><head><title>Environment status</title></head><body>" +
	strings.Repeat("<tr><td>qa56</td><td>running</td></tr>\n", 400) + "</body></html>\n"

// statusServer serves statusPage for the connector's fetches to dial.
func statusServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, statusPage)
	}))
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "http://")
}

const bundlesConfig = "fleet:\n  local_name: gate\ninstances:\n  - id: apple\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9313, state: running}\n"

// The harness's compiled test bundles and their capabilities (daemon/swd/src/test_bundles.rs).
const (
	transportBundle = "forge-test-transport"
	probeBundle     = "forge-test-probe"
	fetchCap        = "testconn.transport.fetch.v1"
	probeCap        = "testconn.compiled.probe.v1"
)

// connector is a test connector installed as forge-test-connector: the manifest the daemon
// loads, the manifest its process serves, the mode the process runs in and its trust.
type connector struct {
	mode    testconn.Mode
	loaded  testconn.Options
	served  *testconn.Options
	trust   string
	address string
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	text, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// install writes the connector's bundle directory beside forge.yaml into o.
func (c connector) install(t *testing.T, o *gates.Options) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m, schemas := testconn.Manifest(c.loaded)
	served := m
	if c.served != nil {
		served, _ = testconn.Manifest(*c.served)
	}
	trust := c.trust
	if trust == "" {
		trust = "trusted"
	}
	dir := ".config/somewhere/bundles/forge-test-connector/"
	if o.Files == nil {
		o.Files = map[string]string{}
	}
	if o.Executables == nil {
		o.Executables = map[string]string{}
	}
	o.Files[dir+"manifest.json"] = mustJSON(t, m)
	o.Files[dir+"schemas.json"] = mustJSON(t, schemas)
	// The host runs a copy of the executable from the process's private directory, so the
	// manifest it serves lies outside the home, at an absolute path.
	servedPath := filepath.Join(t.TempDir(), "served.json")
	if err := os.WriteFile(servedPath, []byte(mustJSON(t, served)), 0o600); err != nil {
		t.Fatal(err)
	}
	// reach-owner dials the daemon's socket: the private directory is under the state
	// directory's extensions, and the host clears the environment, so the wrapper names the
	// socket from its working directory. The path is relative: under macOS the working
	// directory resolves through /private, which pushes the absolute path past the 103 bytes
	// a Unix socket's path may have, and the connect would fail EINVAL before the box was asked.
	address := "'" + c.address + "'"
	if c.mode == testconn.ReachOwner {
		address = `"$(printf %s "${PWD#"${PWD%/extensions/*}"/}" | sed 's|[^/][^/]*|..|g')/sw-api.sock"`
	}
	script := fmt.Sprintf("#!/bin/sh\nexec '%s' %s '%s' '%s' %s\n", self, connectorArg, c.mode, servedPath, address)
	o.Executables[dir+"connector"] = script
	o.Files[dir+"install.json"] = mustJSON(t, map[string]string{"executable": "connector", "executable_sha256": sha256Hex(script), "trust": trust})
}

// sha256Hex is text's SHA-256 as an install record names an executable's.
func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// bundleHarness is a harness with the compiled test bundles, and the connector when given.
func bundleHarness(t *testing.T, c *connector, clock string) *gates.Harness {
	t.Helper()
	o := gates.Options{Config: bundlesConfig, ManualClock: clock, Files: map[string]string{
		".config/somewhere/harness-world.json": `{"test_bundles": true}`,
	}}
	if c != nil {
		c.install(t, &o)
	}
	return gates.Start(t, o)
}

// change submits a lifecycle Intent, which the socket's owner sends and the daemon runs as
// its own, and answers the settled Operation and the module's row.
func change(t *testing.T, h *gates.Harness, capability, key, bundle string) (contract.Operation, map[string]any) {
	t.Helper()
	id := submit(t, h, key, capability, map[string]any{"bundle": bundle})
	op := settledWithin(t, h, id, 20*time.Second)
	return op, moduleRow(t, h, bundle)
}

// moduleRow is bundle's row in the modules View.
func moduleRow(t *testing.T, h *gates.Harness, bundle string) map[string]any {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/modules", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("the modules View: %d %v %s", status, err, data)
	}
	var view struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatal(err)
	}
	for _, row := range view.Rows {
		if row["bundle"] == bundle {
			return row
		}
	}
	return nil
}

// descriptor is a capability's row in the registry View.
func descriptor(t *testing.T, h *gates.Harness, capability string) map[string]any {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/registry?capability="+url.QueryEscape(capability), nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("describe %s: %d %v %s", capability, status, err, data)
	}
	var view struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(data, &view); err != nil || len(view.Rows) != 1 {
		t.Fatalf("describe %s: %v %s", capability, err, data)
	}
	return view.Rows[0]
}

// envelope sends capability with arguments under key through the dynamic envelope, as a
// client with no type for it does from its descriptor, and answers the status and body.
func envelope(t *testing.T, h *gates.Harness, key, capability string, arguments map[string]any) (int, []byte) {
	t.Helper()
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	schema, _ := descriptor(t, h, capability)["schema_in"].(string)
	status, data, err := h.Do(http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": capability,
		"schema": schema, "authority": daemonID(t, h), "arguments": arguments, "payload_digest": digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	return status, data
}

// invoke sends capability through the envelope and answers the accepted Operation's ID.
func invoke(t *testing.T, h *gates.Harness, key, capability string, arguments map[string]any) string {
	t.Helper()
	status, data := envelope(t, h, key, capability, arguments)
	if status != http.StatusAccepted {
		t.Fatalf("%s %s: %d %s", capability, key, status, data)
	}
	return operationID(t, data)
}

// resultError is the Operation's result's error, empty when it has none.
func resultError(op contract.Operation) map[string]any {
	if op.Result == nil {
		return nil
	}
	e, _ := (*op.Result)["error"].(map[string]any)
	return e
}

func reasonOf(op contract.Operation) string {
	reason, _ := resultError(op)["reason"].(string)
	return reason
}

func messageOf(op contract.Operation) string {
	message, _ := resultError(op)["message"].(string)
	return message
}

// machineOf is the Operation's result's machine data: its machine member, or the members
// beside its state, as the Rust daemon writes them.
func machineOf(op contract.Operation) any {
	if op.Result == nil {
		return nil
	}
	if machine, ok := (*op.Result)["machine"]; ok {
		return machine
	}
	return *op.Result
}

// principalOf is who sent the Operation's Intent.
func principalOf(op contract.Operation) string {
	if op.Intent.Principal == nil {
		return ""
	}
	return *op.Intent.Principal
}

// refusedWith checks a refused envelope names reason.
func refusedWith(t *testing.T, status int, data []byte, reason string) {
	t.Helper()
	if status < 400 || !strings.Contains(string(data), reason) {
		t.Fatalf("want a refusal %s: %d %s", reason, status, data)
	}
}

// bundles reads what the control socket says of the test bundles.
func bundles(t *testing.T, h *gates.Harness) map[string]any {
	t.Helper()
	status, data, err := h.ControlDo(http.MethodGet, "/bundles", nil)
	var read map[string]any
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &read) != nil {
		t.Fatalf("/bundles: %d %v %s", status, err, data)
	}
	return read
}

// A compiled capability's declared timeout bounds its handler: one still running at its
// one-second timeout fails SW_EXTENSION_TIMEOUT within a few seconds, naming the module,
// and one that answers within it succeeds.
func TestACompiledCapabilitysTimeoutBoundsItsHandler(t *testing.T) {
	h := bundleHarness(t, nil, "")
	if op, row := change(t, h, "kernel.module.start.v1", "start-transport", transportBundle); op.State != contract.OperationStateSucceeded || row["state"] != "ready" {
		t.Fatalf("start: %s %v", op.State, row)
	}
	began := time.Now()
	slow := settledWithin(t, h, invoke(t, h, "fetch-slow", fetchCap, map[string]any{"url": "http://status.test/"}), 10*time.Second)
	waited := time.Since(began)
	if slow.State != contract.OperationStateFailed || reasonOf(slow) != "SW_EXTENSION_TIMEOUT" || !strings.Contains(messageOf(slow), transportBundle) || waited < time.Second || waited > 5*time.Second {
		t.Fatalf("the slow fetch: %s %s %q after %s", slow.State, reasonOf(slow), messageOf(slow), waited)
	}
	if fast := settledWithin(t, h, invoke(t, h, "fetch-fast", fetchCap, map[string]any{"url": "http://status.test/"}), 10*time.Second); fast.State != contract.OperationStateSucceeded {
		t.Fatalf("the fast fetch: %s %s", fast.State, reasonOf(fast))
	}
}

// A compiled handler that ignores its cancellation does not hold its worker past the
// timeout: the Operation fails SW_EXTENSION_TIMEOUT and the next invocation runs, while
// the wedged run goes on detached. Past two such runs a new invocation is refused
// SW_EXTENSION_BUSY with nothing run; when they return, their answers are discarded and
// reported late, and the capability runs again.
func TestAWedgedCompiledHandlerReleasesItsWorkerAtTheTimeout(t *testing.T) {
	h := bundleHarness(t, nil, "")
	released := false
	t.Cleanup(func() {
		if !released {
			_, _, _ = h.ControlDo(http.MethodPost, "/bundles/release", nil)
		}
	})
	if op, _ := change(t, h, "kernel.module.start.v1", "start-transport", transportBundle); op.State != contract.OperationStateSucceeded {
		t.Fatalf("start: %s", op.State)
	}
	fetch := func(key string) contract.Operation {
		return settledWithin(t, h, invoke(t, h, key, fetchCap, map[string]any{"url": "http://status.test/"}), 10*time.Second)
	}
	var wedged []string
	for i := range 2 {
		began := time.Now()
		op := fetch(fmt.Sprintf("fetch-wedged-%d", i))
		if op.State != contract.OperationStateFailed || reasonOf(op) != "SW_EXTENSION_TIMEOUT" || time.Since(began) > 4*time.Second {
			t.Fatalf("wedged fetch %d: %s %s after %s", i, op.State, reasonOf(op), time.Since(began))
		}
		wedged = append(wedged, op.ID)
		if i == 0 {
			if fast := fetch("fetch-fast-0"); fast.State != contract.OperationStateSucceeded {
				t.Fatalf("the worker was held: %s %s", fast.State, reasonOf(fast))
			}
		}
	}
	if busy := fetch("fetch-refused"); busy.State != contract.OperationStateFailed || reasonOf(busy) != "SW_EXTENSION_BUSY" {
		t.Fatalf("past the detached bound: %s %s", busy.State, reasonOf(busy))
	}
	status, data, err := h.ControlDo(http.MethodPost, "/bundles/release", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("release: %d %v %s", status, err, data)
	}
	released = true
	var late []any
	wait.ForEvery(5*time.Second, 20*time.Millisecond, func() bool {
		late, _ = bundles(t, h)["late"].([]any)
		return len(late) == 2
	})
	heard := fmt.Sprint(late)
	if len(late) != 2 || !strings.Contains(heard, wedged[0]) || !strings.Contains(heard, wedged[1]) {
		t.Fatalf("late answers %v, wedged %v", late, wedged)
	}
	for _, id := range wedged {
		if op := operationByID(t, h, id); reasonOf(op) != "SW_EXTENSION_TIMEOUT" {
			t.Fatalf("a late answer replaced the timeout of %s: %s", id, reasonOf(op))
		}
	}
	if again := fetch("fetch-again"); again.State != contract.OperationStateSucceeded {
		t.Fatalf("after the detached runs returned: %s %s", again.State, reasonOf(again))
	}
}

// A draining module whose start hook holds something, as a process is held, is started
// again after a restart as the daemon's own start keyed by the epoch, and stays draining:
// the probe in flight when the daemon stopped finishes on its pinned Generation, and a new
// probe is refused as draining before and after the restore.
func TestADrainingModuleIsStartedAgainThenDrainedAfterARestart(t *testing.T) {
	h := bundleHarness(t, nil, "2026-11-05T09:00:00Z")
	for _, b := range []string{transportBundle, probeBundle} {
		if op, row := change(t, h, "kernel.module.start.v1", "start-"+b, b); op.State != contract.OperationStateSucceeded || row["state"] != "ready" {
			t.Fatalf("start %s: %s %v", b, op.State, row)
		}
	}
	if read := bundles(t, h); read["spawned"] != float64(1) || read["running"] != true {
		t.Fatalf("the probe's process: %v", read)
	}
	arguments := map[string]any{"url": "http://status.test/"}
	probe := invoke(t, h, "probe-1", probeCap, arguments)
	pinned := operationByID(t, h, probe).Pinned
	_, row := change(t, h, "kernel.module.drain.v1", "drain-probe", probeBundle)
	inFlight, _ := row["in_flight"].([]any)
	if row["state"] != "draining" || len(inFlight) != 1 || inFlight[0] != probe {
		t.Fatalf("drain: %v", row)
	}
	h.Kill()
	h.Restart()
	status, data := envelope(t, h, "probe-before", probeCap, arguments)
	refusedWith(t, status, data, "SW_MODULE_DRAINING")
	wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		row = moduleRow(t, h, probeBundle)
		return row["generation"] == float64(3)
	})
	restore := operationByID(t, h, fmt.Sprint(row["operation"]))
	if restore.State != contract.OperationStateSucceeded || !strings.HasPrefix(restore.Intent.Key, "restore-"+probeBundle+"-") || row["state"] != "draining" {
		t.Fatalf("after the restart: %s %s, row %v", restore.State, restore.Intent.Key, row)
	}
	if read := bundles(t, h); read["spawned"] != float64(1) || read["running"] != true {
		t.Fatalf("the restored probe's process: %v", read)
	}
	status, data = envelope(t, h, "probe-after", probeCap, arguments)
	refusedWith(t, status, data, "SW_MODULE_DRAINING")
	if status, data, err := h.ControlDo(http.MethodPost, "/clock/advance", map[string]any{"seconds": 61}); err != nil || status != http.StatusOK {
		t.Fatalf("advance: %d %v %s", status, err, data)
	}
	done := settledWithin(t, h, probe, 10*time.Second)
	if done.State != contract.OperationStateSucceeded || mustJSON(t, done.Pinned) != mustJSON(t, pinned) {
		t.Fatalf("the probe in flight across the restart: %s %s, pinned %s", done.State, reasonOf(done), mustJSON(t, done.Pinned))
	}
	if op, row := change(t, h, "kernel.module.stop.v1", "stop-probe", probeBundle); op.State != contract.OperationStateSucceeded || row["state"] != "stopped" || bundles(t, h)["running"] != false {
		t.Fatalf("the stop after the drain: %s %v", op.State, row)
	}
}

// The supervised external host runs the test connector as an installed bundle's process:
// started through the daemon's own lifecycle, its row says what the host enforces,
// partial, and its descriptor names its bundle and host; a client with no type for it
// invokes it through the envelope; the invocation pauses on its transport's readiness with
// the reason while the transport is gone, and finishes on its pinned Generation when it
// returns, the body past the inline bound carried as head, tail, the bytes left out and
// the artifact that keeps it.
func TestTheSubprocessHostStartsInvokesAndPausesTheTestConnector(t *testing.T) {
	c := connector{mode: testconn.Serve, loaded: testconn.Options{Requires: []string{fetchCap}}, address: statusServer(t)}
	h := bundleHarness(t, &c, "")
	change(t, h, "kernel.module.start.v1", "start-transport", transportBundle)
	op, row := change(t, h, "kernel.module.start.v1", "start-connector", testconn.Bundle)
	isolation, _ := row["isolation"].(map[string]any)
	if op.State != contract.OperationStateSucceeded || row["state"] != "ready" || row["host"] != "subprocess" || isolation["enforcement"] != "partial" || isolation["trust"] != "trusted" {
		t.Fatalf("the started connector: %s %s %v", op.State, messageOf(op), row)
	}
	probe := descriptor(t, h, testconn.Probe)
	if probe["host"] != "subprocess" || probe["bundle"] != testconn.Bundle+"@"+testconn.Version {
		t.Fatalf("the descriptor: %v", probe)
	}
	for _, step := range []string{"drain", "stop", "uninstall"} {
		if op, _ := change(t, h, "kernel.module."+step+".v1", step+"-transport", transportBundle); op.State != contract.OperationStateSucceeded {
			t.Fatalf("%s the transport: %s %s", step, op.State, messageOf(op))
		}
	}
	id := invoke(t, h, "android-probe-subprocess", testconn.Probe, map[string]any{"url": testconn.Permitted, "expect_status": 200})
	accepted := operationByID(t, h, id)
	var paused contract.Operation
	wait.ForEvery(5*time.Second, 20*time.Millisecond, func() bool {
		paused = operationByID(t, h, id)
		return paused.State == contract.OperationStateWaiting
	})
	waiting := mustJSON(t, paused.Waiting)
	if paused.State != contract.OperationStateWaiting || !strings.Contains(waiting, "capability:"+fetchCap+":ready") || !strings.Contains(waiting, "requires "+fetchCap+", which is not ready") {
		t.Fatalf("the probe without its transport: %s %s", paused.State, waiting)
	}
	change(t, h, "kernel.module.start.v1", "start-transport-again", transportBundle)
	settled := settledWithin(t, h, id, 10*time.Second)
	if settled.State != contract.OperationStateSucceeded || mustJSON(t, settled.Pinned) != mustJSON(t, accepted.Pinned) {
		t.Fatalf("the settled probe: %s %s, pinned %s and %s", settled.State, messageOf(settled), mustJSON(t, settled.Pinned), mustJSON(t, accepted.Pinned))
	}
	var data struct {
		Status  int  `json:"status"`
		Matched bool `json:"matched"`
		Body    struct {
			Head     string `json:"head"`
			Tail     string `json:"tail"`
			Omitted  int    `json:"omitted_bytes"`
			Artifact string `json:"artifact"`
		} `json:"body"`
	}
	machine := mustJSON(t, machineOf(settled))
	if err := json.Unmarshal([]byte(machine), &data); err != nil {
		t.Fatalf("the result: %v %s", err, machine)
	}
	if data.Status != http.StatusOK || !data.Matched || data.Body.Artifact == "" || data.Body.Omitted != len(statusPage)-len(data.Body.Head)-len(data.Body.Tail) ||
		!strings.HasPrefix(statusPage, data.Body.Head) || !strings.HasSuffix(statusPage, data.Body.Tail) {
		t.Fatalf("the probe's result: %s", machine)
	}
	t.Logf("the probe answered %d; %d of %d bytes kept in %s", data.Status, data.Body.Omitted, len(statusPage), data.Body.Artifact)
}

// A connector that is killed, never answers, floods its output or exits during hello fails
// only its own Operations with a typed reason, and an untrusted one is refused before
// anything runs; the daemon serves throughout.
func TestAConnectorThatCrashesStallsFloodsOrExitsInHelloFailsOnlyItsOwnOperations(t *testing.T) {
	address := statusServer(t)
	arguments := map[string]any{"url": testconn.Permitted}
	start := func(h *gates.Harness) (contract.Operation, map[string]any) {
		return change(t, h, "kernel.module.start.v1", "start-connector", testconn.Bundle)
	}

	t.Run("killed", func(t *testing.T) {
		h := bundleHarness(t, &connector{mode: testconn.Killed, address: address}, "")
		started, _ := start(h)
		died := settledWithin(t, h, invoke(t, h, "android-probe-killed", testconn.Probe, arguments), 10*time.Second)
		if died.State != contract.OperationStateFailed || reasonOf(died) != "SW_EXTENSION_EXITED" || !strings.Contains(messageOf(died), "signal: killed") {
			t.Fatalf("the killed invocation: %s %s %q", died.State, reasonOf(died), messageOf(died))
		}
		var row map[string]any
		wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
			row = moduleRow(t, h, testconn.Bundle)
			return row["state"] == "ready" && row["operation"] != started.ID
		})
		restart := operationByID(t, h, fmt.Sprint(row["operation"]))
		if row["state"] != "ready" || restart.Intent.Key != "restart-"+started.ID {
			log, _ := os.ReadFile(filepath.Clean(h.Log)) // #nosec G304 -- the harness's own log.
			t.Fatalf("after the kill: %v, %s\n%s", row, restart.Intent.Key, log)
		}
		status, data, err := h.Do(http.MethodGet, "/v1/operations/"+started.ID, nil)
		if err != nil || status != http.StatusOK {
			t.Fatalf("the daemon after the kill: %d %v %s", status, err, data)
		}
	})

	t.Run("silent", func(t *testing.T) {
		h := bundleHarness(t, &connector{mode: testconn.Silent, loaded: testconn.Options{TimeoutSeconds: 1}, address: address}, "")
		start(h)
		timedOut := settledWithin(t, h, invoke(t, h, "android-probe-silent", testconn.Probe, arguments), 10*time.Second)
		if timedOut.State != contract.OperationStateFailed || reasonOf(timedOut) != "SW_EXTENSION_TIMEOUT" {
			t.Fatalf("the silent invocation: %s %s", timedOut.State, reasonOf(timedOut))
		}
		if row := moduleRow(t, h, testconn.Bundle); row["state"] != "ready" {
			t.Fatalf("the silent connector's module: %v", row)
		}
	})

	t.Run("flood", func(t *testing.T) {
		h := bundleHarness(t, &connector{mode: testconn.Flood, address: address}, "")
		started, _ := start(h)
		flooded := settledWithin(t, h, invoke(t, h, "android-probe-flood", testconn.Probe, arguments), 10*time.Second)
		if flooded.State != contract.OperationStateFailed || reasonOf(flooded) != "SW_EXTENSION_PROTOCOL" {
			t.Fatalf("the flood: %s %s %q", flooded.State, reasonOf(flooded), messageOf(flooded))
		}
		var exited map[string]any
		wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
			row := moduleRow(t, h, testconn.Bundle)
			if row["operation"] == started.ID {
				return false
			}
			exited = row
			return true
		})
		stop := operationByID(t, h, fmt.Sprint(exited["operation"]))
		if !strings.HasPrefix(stop.Intent.Key, "exited-") && !strings.HasPrefix(stop.Intent.Key, "restart-") {
			t.Fatalf("after the flood: %v, %s", exited, stop.Intent.Key)
		}
	})

	t.Run("exit-in-hello", func(t *testing.T) {
		h := bundleHarness(t, &connector{mode: testconn.ExitInHello, address: address}, "")
		op, row := start(h)
		detail := fmt.Sprint(row["detail"])
		if op.State != contract.OperationStateFailed || row["state"] != "failed" || !strings.Contains(detail, "exit status 3") ||
			!strings.Contains(detail, "unwound session, process, stderr, stdout, stdin, executable copy, working directory") {
			t.Fatalf("exit during hello: %s %v", op.State, row)
		}
	})

	// An untrusted bundle installs prebuilt and signed (K4 phase 2), and runs in the second
	// tier's box; live-untrusted proves that box. The connector's install record names no
	// signer, so it does not load: Phase 4 (I4) records a durable boot_failure row in the
	// modules View with state=failed, reason=SW_EXTENSION_INSTALL and zero capabilities,
	// never offering or starting the bundle, and the log says why.
	t.Run("untrusted", func(t *testing.T) {
		h := bundleHarness(t, &connector{mode: testconn.Serve, trust: "untrusted", address: address}, "")
		row := moduleRow(t, h, testconn.Bundle)
		caps, _ := row["capabilities"].([]any)
		if row == nil || row["boot_failure"] != true || row["state"] != "failed" ||
			row["reason"] != "SW_EXTENSION_INSTALL" || len(caps) != 0 {
			t.Fatalf("an unsigned untrusted bundle must appear only as a failed boot_failure with no capabilities: %v", row)
		}
		var text []byte
		if !wait.ForEvery(10*time.Second, 100*time.Millisecond, func() bool {
			text, _ = os.ReadFile(h.Log) // #nosec G304 -- the harness's own log.
			return strings.Contains(string(text), "names no signer")
		}) {
			t.Fatalf("the log never said the untrusted bundle names no signer:\n%s", text)
		}
	})
}

// A connector that never answers holds at most its module's declared two places, so a third
// invocation waits for a place in arrival order rather than running, its wait counted against
// its own timeout, while the daemon's routes keep answering; the two it holds fail at its
// manifest's timeout, and the third fails at its own, never having run past it (K2 phase 1:
// the call limit's queue in place of the refusal at once).
func TestASlowConnectorHoldsOnlyItsModulesPlacesAndTheControlRoutesKeepAnswering(t *testing.T) {
	h := bundleHarness(t, &connector{mode: testconn.Silent, loaded: testconn.Options{TimeoutSeconds: 3, InFlight: 2}, address: statusServer(t)}, "")
	if op, _ := change(t, h, "kernel.module.start.v1", "start-connector", testconn.Bundle); op.State != contract.OperationStateSucceeded {
		t.Fatalf("start: %s %s", op.State, messageOf(op))
	}
	var ids []string
	for i := range 3 {
		id := invoke(t, h, fmt.Sprintf("android-probe-slow-%d", i), testconn.Probe, map[string]any{"url": testconn.Permitted})
		ids = append(ids, id)
		// Each arrives once the one before it holds a place in the connector, so the third is
		// the one that waits.
		if i < 2 && !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
			log, _ := os.ReadFile(filepath.Clean(h.Log)) // #nosec G304 -- the harness's own log.
			return strings.Contains(string(log), "forge-testconn: holds "+id)
		}) {
			t.Fatalf("the connector never took invocation %d: %s %s", i, operationByID(t, h, id).State, reasonOf(operationByID(t, h, id)))
		}
	}
	began := time.Now()
	for _, route := range []string{"/v1/views/modules", "/v1/views/registry?domain=testconn", "/v1/views/machines"} {
		if status, body, err := h.Do(http.MethodGet, route, nil); err != nil || status != http.StatusOK {
			t.Fatalf("%s while the connector hangs: %d %v %s", route, status, err, body)
		}
	}
	if elapsed := time.Since(began); elapsed > 2*time.Second {
		t.Fatalf("the routes took %s while the connector hung", elapsed)
	}
	for i, id := range ids {
		op := settledWithin(t, h, id, 10*time.Second)
		reason := reasonOf(op)
		// Each ends at its deadline, the third's wait for a place counted against its own,
		// by the daemon's clock: never sooner than its timeout after it was accepted.
		if ended := settledAt(t, h, id); ended.Sub(op.AcceptedAt.Truncate(time.Millisecond)) < 3*time.Second {
			t.Fatalf("an invocation ended before its timeout: %d %s %s, %s after it was accepted", i, op.State, reason, ended.Sub(op.AcceptedAt))
		}
		if reason == "SW_EXTENSION_TIMEOUT" || (i == 2 && reason == "SW_EXTENSION_BUSY") {
			continue
		}
		t.Fatalf("invocation %d: %s %s %q", i, op.State, reason, messageOf(op))
	}
	// The limit is two: until the first's timeout frees its place, the connector held the
	// first two and not the third. The third may take that place later, so the count reads
	// the log's stamps, not the log at a moment.
	first := operationByID(t, h, ids[0]).AcceptedAt.Truncate(time.Millisecond)
	if held := heldBefore(t, h, first.Add(3*time.Second)); strings.Join(held, ",") != ids[0]+","+ids[1] {
		t.Fatalf("before the first invocation's timeout the connector held %v, not %v", held, ids[:2])
	}
}

// heldBefore is the invocations the silent connector said it holds, in order, in log lines
// stamped before before.
func heldBefore(t *testing.T, h *gates.Harness, before time.Time) []string {
	t.Helper()
	log, _ := os.ReadFile(filepath.Clean(h.Log)) // #nosec G304 -- the harness's own log.
	var held []string
	for line := range strings.Lines(string(log)) {
		_, rest, ok := strings.Cut(line, "forge-testconn: holds ")
		if !ok {
			continue
		}
		stamp, _, _ := strings.Cut(line, " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			t.Fatalf("a log line without its stamp: %q", line)
		}
		if id, _, _ := strings.Cut(rest, " "); at.Before(before) {
			held = append(held, id)
		}
	}
	return held
}

// settledAt is when the settled Operation's journal says it settled.
func settledAt(t *testing.T, h *gates.Harness, id string) time.Time {
	t.Helper()
	for _, e := range journal(t, h, id) {
		var at struct {
			At time.Time `json:"at"`
		}
		if e.Kind == "settled" && json.Unmarshal(e.Body, &at) == nil {
			return at.At
		}
	}
	t.Fatalf("the journal of %s has no settled entry", id)
	return time.Time{}
}

// A bundle whose manifest names a secret is refused when the daemon reads it,
// SW_MANIFEST_SECRET (K3, F143): a bundle holds no secret, and secret.redeem is gone, so
// it is never offered and never starts — Phase 4 (I4) records it in the modules View only
// as a failed boot_failure row with zero capabilities. A process serving another manifest
// than the one installed is refused at hello; nothing of either runs.
func TestABundleThatNamesASecretIsNeverOfferedAndHelloChecksTheManifest(t *testing.T) {
	address := statusServer(t)
	named := testconn.Options{Secrets: []string{"accounts:test-token"}}
	none := bundleHarness(t, &connector{mode: testconn.Serve, loaded: named, address: address}, "")
	row := moduleRow(t, none, testconn.Bundle)
	caps, _ := row["capabilities"].([]any)
	if row == nil || row["boot_failure"] != true || row["state"] != "failed" ||
		row["reason"] != "SW_MANIFEST_SECRET" || len(caps) != 0 {
		t.Fatalf("a bundle that names a secret must appear only as a failed boot_failure with no capabilities: %v", row)
	}
	other := bundleHarness(t, &connector{mode: testconn.Serve, loaded: testconn.Options{TimeoutSeconds: 5}, served: &testconn.Options{}, address: address}, "")
	op, row := change(t, other, "kernel.module.start.v1", "start-connector", testconn.Bundle)
	if reasonOf(op) != "SW_EXTENSION_HELLO" || !strings.Contains(fmt.Sprint(row["detail"]), "not the manifest's") {
		t.Fatalf("another manifest: %s %v", reasonOf(op), row)
	}
}

// F142's gate row (provider-kinds-k2.md, "Gate rows"): an installed executable replaced
// after its install record was written does not start. The start fails
// SW_EXTENSION_DIGEST naming both digests, and the replaced script, which would leave a
// mark before it ran the connector, never runs.
func TestAnExecutableReplacedAfterInstallDoesNotStart(t *testing.T) {
	h := bundleHarness(t, &connector{mode: testconn.Serve, address: statusServer(t)}, "")
	marker := filepath.Join(t.TempDir(), "ran")
	path := filepath.Join(h.Home, ".config", "somewhere", "bundles", testconn.Bundle, "connector")
	text, err := os.ReadFile(path) // #nosec G304 -- the executable this test installed.
	if err != nil {
		t.Fatal(err)
	}
	replaced := strings.Replace(string(text), "#!/bin/sh\n", "#!/bin/sh\ntouch '"+marker+"'\n", 1)
	if err := os.WriteFile(path, []byte(replaced), 0o700); err != nil { // #nosec G306 -- the test bundle's process, replaced.
		t.Fatal(err)
	}
	op, _ := change(t, h, "kernel.module.start.v1", "start-replaced", testconn.Bundle)
	if op.State != contract.OperationStateFailed || reasonOf(op) != "SW_EXTENSION_DIGEST" || !strings.Contains(messageOf(op), "not the install record's "+sha256Hex(string(text))) {
		t.Fatalf("the replaced executable's start: %s %s %q", op.State, reasonOf(op), messageOf(op))
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("the replaced executable ran: %v", err)
	}
}

// F141's gate row: a bundle's process cannot reach the daemon's socket and be taken as the
// owner. The connector's reach-owner mode sends GET /v1/daemon with the local API's header
// to the socket's path from inside its box: the connect fails, ENOENT on Linux, where the
// socket's directory is an empty one in the box, so no request reaches the guard. The row
// names the box.
func TestABundleIsNotTheOwnerAtTheSocket(t *testing.T) {
	h := bundleHarness(t, &connector{mode: testconn.ReachOwner}, "")
	op, row := change(t, h, "kernel.module.start.v1", "start-connector", testconn.Bundle)
	isolation, _ := row["isolation"].(map[string]any)
	confinement := map[string]string{"linux": "bwrap", "darwin": "sandbox-exec"}[runtime.GOOS]
	if op.State != contract.OperationStateSucceeded || isolation["confinement"] != confinement {
		t.Fatalf("the start: %s %s %v", op.State, messageOf(op), row)
	}
	reach := settledWithin(t, h, invoke(t, h, "reach-owner", testconn.Probe, map[string]any{"url": testconn.Permitted}), 10*time.Second)
	refused := map[string]string{"linux": "no such file or directory", "darwin": "operation not permitted"}[runtime.GOOS]
	if reach.State != contract.OperationStateFailed || reasonOf(reach) != "TESTCONN_FETCH" || !strings.Contains(messageOf(reach), refused) {
		t.Fatalf("the bundle reached the socket: %s %s %q", reach.State, reasonOf(reach), messageOf(reach))
	}
}

// mcpResult is what these tests read from a tools/call result.
type mcpResult struct {
	IsError           bool           `json:"isError"`
	StructuredContent map[string]any `json:"structuredContent"`
	Meta              map[string]any `json:"_meta"`
}

func (r mcpResult) operation() string {
	op, _ := r.Meta["dev.fairlycertain.somewhere/operation"].(string)
	return op
}

// The daemon's owner starts the connector through forge mcp call, which runs the
// lifecycle as the daemon's own, and invokes it through the same export: the probe answers
// 200. The confirm capability's ask waits in the decisions queue as the Operation's
// interaction, and an answer resumes the same invocation, which answers 200; a second
// invocation cancelled while its ask waits settles cancelled, and the connector says it
// fetched nothing.
func TestTheConfirmAskIsAnsweredAndInASecondCallCancelled(t *testing.T) {
	h := bundleHarness(t, &connector{mode: testconn.Serve, address: statusServer(t)}, "")
	intents := t.TempDir()
	call := func(args ...string) mcpResult {
		t.Helper()
		r := forge(h, intents, append([]string{"mcp", "call"}, args...)...)
		var result mcpResult
		if err := json.Unmarshal([]byte(r.stdout), &result); err != nil {
			t.Fatalf("forge mcp call %v: %v %v\n%s\n%s", args, err, r.err, r.stdout, r.stderr)
		}
		return result
	}
	started := call("kernel.module.start.v1", `{"bundle":"forge-test-connector"}`)
	if started.IsError || principalOf(operationByID(t, h, started.operation())) != daemonID(t, h) {
		t.Fatalf("the owner's start: %+v", started)
	}
	probe := call(testconn.Probe, `{"url":"`+testconn.Permitted+`"}`)
	if probe.IsError || !strings.Contains(mustJSON(t, probe.StructuredContent), `"status":200`) {
		t.Fatalf("the probe through the export: %+v", probe)
	}
	t.Logf("forge mcp call %s answered %s", testconn.Probe, mustJSON(t, probe.StructuredContent)[:80])

	asked := func(key string) string {
		t.Helper()
		id := invoke(t, h, key, testconn.Confirm, map[string]any{"url": testconn.Permitted})
		if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
			for _, row := range decisionRows(t, h) {
				if row["operation"] == id {
					return true
				}
			}
			return false
		}) {
			t.Fatalf("the confirm %s never waited in the decisions queue: %s", key, mustJSON(t, operationByID(t, h, id)))
		}
		return id
	}

	first := asked("confirm-1")
	answerInteraction(t, h, first, "attempt-1")
	answered := settledWithin(t, h, first, 10*time.Second)
	if answered.State != contract.OperationStateSucceeded || !strings.Contains(mustJSON(t, machineOf(answered)), `"status":200`) {
		t.Fatalf("the answered confirm: %s %s", answered.State, mustJSON(t, answered.Result))
	}

	second := asked("confirm-2")
	if r := forge(h, intents, "operation", "cancel", second); r.err != nil {
		t.Fatalf("cancel: %v %s", r.err, r.stderr)
	}
	cancelled := settledWithin(t, h, second, 10*time.Second)
	if cancelled.State != contract.OperationStateCancelled {
		t.Fatalf("the cancelled confirm: %s %s", cancelled.State, reasonOf(cancelled))
	}
	if !wait.ForEvery(5*time.Second, 50*time.Millisecond, func() bool {
		log, _ := os.ReadFile(filepath.Clean(h.Log)) // #nosec G304 -- the harness's own log.
		return strings.Contains(string(log), "ended cancelled") && strings.Contains(string(log), "nothing was fetched")
	}) {
		t.Fatal("the connector did not say the cancelled ask fetched nothing")
	}
}
