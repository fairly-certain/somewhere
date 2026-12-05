package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// daemonHome is a temporary home with a forge and the forged beside it, as a release
// installs them, and a daemonSetup over it whose systemctl and builds answer from replies.
type daemonHome struct {
	t       *testing.T
	setup   daemonSetup
	runner  *runner.Keyed
	offered string
}

func newDaemonHome(t *testing.T, offeredVersion string) *daemonHome {
	t.Helper()
	home, err := os.MkdirTemp("", "fdh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	// The offered build's path is resolved, as on macOS, where the temporary directory is
	// under the /var symlink.
	if home, err = filepath.EvalSymlinks(home); err != nil {
		t.Fatal(err)
	}
	versions := filepath.Join(home, ".local", "share", "somewhere", "versions", offeredVersion, "linux-amd64")
	if err := os.MkdirAll(versions, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"somewhere", "swd"} {
		if err := os.WriteFile(filepath.Join(versions, name), []byte("#!/bin/sh\n# "+name+" "+offeredVersion+"\n"), 0o755); err != nil { // #nosec G306 -- a test executable.
			t.Fatal(err)
		}
	}
	offered := filepath.Join(versions, "swd")
	// The socket is in a directory of its own: under the home its path is longer than
	// macOS allows.
	sockets, err := os.MkdirTemp("", "fds")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockets) })
	keyed := &runner.Keyed{Replies: map[string]runner.KeyedReply{}}
	// The waits run on a launchdClock: every state the fake daemon and runners answer
	// changes synchronously inside a request or a command, never with time, so a wait
	// that runs out (nothing answers as the next build) does so at once instead of
	// sitting out the real wait.
	clock := &launchdClock{now: time.Date(2026, 11, 3, 6, 0, 0, 0, time.UTC)}
	h := &daemonHome{t: t, runner: keyed, offered: offered, setup: daemonSetup{
		home: home, goos: "linux", uid: 501, run: keyed,
		self:      func() (string, error) { return filepath.Join(versions, "somewhere"), nil },
		principal: func() (string, error) { return "owner@host", nil },
		socket:    filepath.Join(sockets, "sw-api.sock"),
		poll:      10 * time.Millisecond, wait: 2 * time.Second,
		now: clock.Now, after: clock.After,
	}}
	h.build(offered, offeredVersion)
	keyed.Replies["systemctl --user is-active swd.socket"] = runner.KeyedReply{Result: runner.Result{Stdout: []byte("inactive\n"), ExitCode: 3}, Err: errors.New("exit status 3")}
	keyed.Replies["systemctl --user daemon-reload"] = runner.Stdout("")
	keyed.Replies["systemctl --user enable --now swd.socket"] = runner.Stdout("")
	keyed.Replies["systemctl --user enable swd.service"] = runner.Stdout("")
	return h
}

// newLaunchdHome is a daemonHome on macOS, where launchctl answers and launchd does not
// know the agent yet.
func newLaunchdHome(t *testing.T, offeredVersion string) *daemonHome {
	t.Helper()
	h := newDaemonHome(t, offeredVersion)
	h.setup.goos = "darwin"
	h.build(h.offered, offeredVersion)
	h.runner.Replies["launchctl print gui/501/"+DaemonAgentLabel] = runner.KeyedReply{
		Result: runner.Result{Stderr: []byte(`Could not find service "` + DaemonAgentLabel + `" in domain for user gui: 501`), ExitCode: 113}, Err: errors.New("exit status 113"),
	}
	h.runner.Replies["launchctl bootstrap gui/501 "] = runner.Stdout("")
	h.runner.Replies["launchctl bootout gui/501/"+DaemonAgentLabel] = runner.Stdout("")
	return h
}

// loaded makes launchctl print report the agent loaded in state.
func (h *daemonHome) loaded(state string) {
	h.runner.Replies["launchctl print gui/501/"+DaemonAgentLabel] = runner.Stdout("gui/501/" + DaemonAgentLabel + " = {\n\tactive count = 0\n\tstate = " + state + "\n}\n")
}

// build answers path's identity and store check as a forged of release for the home's
// platform, activated by its init system.
func (h *daemonHome) build(path, release string) {
	activation := map[string]string{"linux": "systemd", "darwin": "launchd"}[h.setup.goos]
	identity, _ := json.Marshal(map[string]string{"product": "somewhere", "command": "swd", "version": release, "commit": "c0ffee", "os": h.setup.goos, "arch": runtime.GOARCH, "activation": activation})
	h.runner.Replies[path+" --version"] = runner.Stdout(string(identity))
	h.runner.Replies[path+" --check-store"] = runner.Stdout(`{"readable":true}`)
}

// fakeDaemon answers the daemon View on the home's socket as row and takes give-way, after
// which it answers as next.
type fakeDaemon struct {
	mu      sync.Mutex
	row     kernel.DaemonRow
	next    kernel.DaemonRow
	gaveWay []string
	// log is the file the row names as the daemon's log, none when empty.
	log string
}

func (h *daemonHome) serve(row, next kernel.DaemonRow) *fakeDaemon {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(h.setup.socket), 0o700); err != nil {
		h.t.Fatal(err)
	}
	listener, err := net.Listen("unix", h.setup.socket)
	if err != nil {
		h.t.Fatal(err)
	}
	d := &fakeDaemon{row: row, next: next}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		d.mu.Lock()
		row, log := d.row, d.log
		d.mu.Unlock()
		current, _ := json.Marshal(row)
		if log != "" {
			var members map[string]any
			_ = json.Unmarshal(current, &members)
			members["log"] = log
			current, _ = json.Marshal(members)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor": row.Daemon + ":" + strconv.FormatInt(row.Epoch, 10) + ":9", "arguments": map[string]string{"daemon": row.Daemon},
			"rows": []kernel.LatestRow{{Key: row.Daemon, Current: current, ObservedAt: time.Date(2026, 11, 3, 6, 0, 0, 0, time.UTC)}},
		})
	})
	mux.HandleFunc("POST /v1/operations/{id}/intents", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.row.API.Max < 2 {
			// The contract-1 daemon's mapping refuses a contract-2 Intent, as the gate saw.
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "failed", "reason": "SW_INTENT_SHAPE", "message": "contract version 2 is not one this daemon speaks"}})
			return
		}
		d.gaveWay = append(d.gaveWay, r.PathValue("id")+" "+in["capability"].(string))
		d.row = d.next
		w.WriteHeader(http.StatusAccepted)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	h.t.Cleanup(func() { _ = server.Close() })
	return d
}

// speaks is the API range of a daemon that speaks the installer's contract version.
var speaks = kernel.APIRange{Min: 9, Max: 9}

// older is the API range of a daemon built before the installer's contract version, which
// refuses the give-way Intent the installer writes.
var older = kernel.APIRange{Min: 2, Max: 2}

// stop is the init system stopping the daemon: it exits on the SIGTERM and the next
// connection starts the next build.
func (d *fakeDaemon) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.row = d.next
}

// initStop is the home's runner with the init system's stop command wired to the fake
// daemon: running a command that starts with on stops it.
type initStop struct {
	*runner.Keyed
	on     string
	daemon *fakeDaemon
}

func (r initStop) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	result, err := r.Keyed.Run(ctx, command)
	if strings.HasPrefix(strings.Join(append([]string{command.Name}, command.Args...), " "), r.on) {
		r.daemon.stop()
	}
	return result, err
}

// fakeLaunchctl is launchctl with the agent's state: a bootout leaves launchd still
// finding the agent for linger more prints, as a job that is still exiting does, and the
// first failures bootstraps fail with error 5, as one did under a running daemon. Steps is
// the order of what it was asked and answered, and bootstrapped the plist each bootstrap
// read. Every call is also recorded by the Keyed runner it wraps.
type fakeLaunchctl struct {
	*runner.Keyed
	plist    string
	mu       sync.Mutex
	loaded   bool
	linger   int
	leaving  int
	failures int
	// printOut is what launchctl print answers for a loaded agent; empty is a running one.
	printOut string
	steps    []string
	read     []string
}

func (f *fakeLaunchctl) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	result, err := f.Keyed.Run(ctx, command)
	if command.Name != "launchctl" || len(command.Args) == 0 {
		return result, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch command.Args[0] {
	case "print":
		if !f.loaded {
			f.steps = append(f.steps, "print: not found")
			return runner.Result{Stderr: []byte("Could not find service"), ExitCode: 113}, errors.New("exit status 113")
		}
		if f.leaving > 0 {
			f.leaving--
			f.loaded = f.leaving > 0
		}
		f.steps = append(f.steps, "print: loaded")
		if f.printOut != "" {
			return runner.Result{Stdout: []byte(f.printOut)}, nil
		}
		return runner.Result{Stdout: []byte("state = running\n")}, nil
	case "bootout":
		f.steps = append(f.steps, "bootout")
		f.leaving = f.linger
		f.loaded = f.linger > 0
		return runner.Result{}, nil
	case "bootstrap":
		content, _ := os.ReadFile(f.plist)
		f.read = append(f.read, string(content))
		if f.loaded || f.failures > 0 {
			f.failures = max(f.failures-1, 0)
			f.steps = append(f.steps, "bootstrap: error 5")
			return runner.Result{Stderr: []byte("Bootstrap failed: 5: Input/output error"), ExitCode: 5}, errors.New("exit status 5")
		}
		f.loaded = true
		f.steps = append(f.steps, "bootstrap")
		return runner.Result{}, nil
	}
	return result, err
}

func (f *fakeLaunchctl) sequence() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	steps := slices.Clone(f.steps)
	f.steps = nil
	return steps
}

func reason(err error) string {
	var forge *clierror.Error
	if errors.As(err, &forge) {
		return forge.Code
	}
	return ""
}

// A first install keeps the offered build in its versioned directory, points the symlink
// at it, writes the units privately and enables the socket, and writes the owner's saved
// approval; a second install of the same build reuses the directory and leaves the
// approvals the owner edited alone.
func TestDaemonInstallKeepsTheBuildRepointsTheLinkAndWritesTheUnits(t *testing.T) {
	h := newDaemonHome(t, "v1.4.0")
	result, err := h.setup.install(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Build != "swd v1.4.0 c0ffee" || result.Kept || result.GaveWay || result.Before != nil {
		t.Fatalf("result %+v", result)
	}
	target, err := os.Readlink(h.setup.link())
	if err != nil || target != result.Installed || !strings.HasPrefix(target, filepath.Join(h.setup.builds(), "v1.4.0-")) {
		t.Fatalf("link %s -> %s, installed %s: %v", h.setup.link(), target, result.Installed, err)
	}
	if got, _ := os.ReadFile(target); !strings.Contains(string(got), "swd v1.4.0") {
		t.Fatalf("the installed build: %s", got)
	}
	socket, _ := os.ReadFile(filepath.Join(h.setup.unitDir(), "swd.socket"))
	service, _ := os.ReadFile(filepath.Join(h.setup.unitDir(), "swd.service"))
	for _, want := range []string{"ListenStream=%h/.local/state/somewhere/sw-api.sock", "SocketMode=0600", "DirectoryMode=0700", "WantedBy=sockets.target"} {
		if !strings.Contains(string(socket), want) {
			t.Errorf("swd.socket lacks %q:\n%s", want, socket)
		}
	}
	for _, want := range []string{"ExecStart=%h/.local/bin/swd --tailnet\n", "\nRestart=on-failure\n", "\nStartLimitBurst=5\n", "\n[Install]\nWantedBy=default.target\n", "Environment=PATH=" + filepath.Join(h.setup.home, ".local", "bin") + ":", "\nStandardOutput=journal\n", "\nStandardError=journal\n"} {
		if !strings.Contains(string(service), want) {
			t.Errorf("swd.service lacks %q:\n%s", want, service)
		}
	}
	if strings.Contains(string(service), h.setup.logPath()) || strings.Contains(string(service), "swd.log") {
		t.Errorf("swd.service still routes output to swd.log:\n%s", service)
	}
	for _, unit := range result.Units {
		if info, err := os.Stat(unit); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", unit, info.Mode(), err)
		}
	}
	if h.runner.Count("systemctl --user enable --now swd.socket") != 1 || h.runner.Count("systemctl --user enable swd.service") != 1 || h.runner.Count("systemctl --user daemon-reload") != 1 {
		t.Fatalf("systemctl calls %+v", h.runner.Snapshot())
	}
	approvals, err := os.ReadFile(h.setup.approvalsPath())
	if err != nil || result.Approvals != h.setup.approvalsPath() {
		t.Fatalf("approvals %s: %v", result.Approvals, err)
	}
	saved, err := kernel.ParseSaved(h.setup.approvalsPath(), approvals)
	if err != nil || len(saved.Patterns) != 4 ||
		saved.Patterns[0].Principal != "owner@host" || saved.Patterns[0].Action != "machine.*" ||
		saved.Patterns[1].Principal != "owner@host" || saved.Patterns[1].Action != "workspace.*" ||
		saved.Patterns[2].Principal != "owner@host" || saved.Patterns[2].Action != "claims.assert.v1" ||
		saved.Patterns[3].Principal != "owner@host" || saved.Patterns[3].Action != "claims.retract.v1" {
		t.Fatalf("saved approvals %+v: %v", saved, err)
	}

	edited := []byte("# the owner's own\n")
	if err := os.WriteFile(h.setup.approvalsPath(), edited, 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := h.setup.install(t.Context(), "")
	if err != nil || again.Installed != result.Installed || again.Approvals != "" {
		t.Fatalf("the second install %+v: %v", again, err)
	}
	if got, _ := os.ReadFile(h.setup.approvalsPath()); string(got) != string(edited) {
		t.Fatalf("the edited approvals were rewritten: %s", got)
	}
}

// A running older build under the socket unit is asked to give way after the repoint, and
// install reports the next build answering at the next epoch.
func TestDaemonInstallSendsGiveWayToARunningOlderBuild(t *testing.T) {
	h := newDaemonHome(t, "v1.5.0")
	h.runner.Replies["systemctl --user is-active swd.socket"] = runner.Stdout("active\n")
	d := h.serve(
		kernel.DaemonRow{Daemon: "dmn_one", Epoch: 3, Build: "swd v1.4.0 aaaa", API: speaks},
		kernel.DaemonRow{Daemon: "dmn_one", Epoch: 4, Build: "swd v1.5.0 c0ffee", API: speaks},
	)
	result, err := h.setup.install(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !result.GaveWay || result.Before == nil || result.Before.Epoch != 3 || result.After == nil || result.After.Epoch != 4 || result.After.Build != result.Build {
		t.Fatalf("result %+v before %+v after %+v", result, result.Before, result.After)
	}
	if len(d.gaveWay) != 1 || d.gaveWay[0] != "dmn_one kernel.operation.give-way.v1" {
		t.Fatalf("give-way %v", d.gaveWay)
	}
}

// A running daemon whose API range lacks the installer's contract version cannot admit its
// give-way Intent, so systemd stops the service, keeping the socket, and the next
// connection starts the new build at the next epoch. No Intent is sent.
func TestDaemonInstallStopsTheServiceWhenTheRunningDaemonSpeaksAnotherContract(t *testing.T) {
	h := newDaemonHome(t, "v1.5.0")
	h.runner.Replies["systemctl --user is-active swd.socket"] = runner.Stdout("active\n")
	h.runner.Replies["systemctl --user stop swd.service"] = runner.Stdout("")
	d := h.serve(
		kernel.DaemonRow{Daemon: "dmn_one", Epoch: 3, Build: "swd v1.4.0 aaaa", API: older},
		kernel.DaemonRow{Daemon: "dmn_one", Epoch: 4, Build: "swd v1.5.0 c0ffee", API: speaks},
	)
	h.setup.run = initStop{Keyed: h.runner, on: "systemctl --user stop swd.service", daemon: d}
	result, err := h.setup.install(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !result.GaveWay || result.Before == nil || result.Before.API != older || result.After == nil || result.After.Epoch != 4 || result.After.Build != result.Build {
		t.Fatalf("result %+v before %+v after %+v", result, result.Before, result.After)
	}
	if len(d.gaveWay) != 0 || h.runner.Count("systemctl --user stop swd.service") != 1 || h.runner.Count("systemctl --user stop swd.socket") != 0 {
		t.Fatalf("give-way %v; calls %+v", d.gaveWay, h.runner.Snapshot())
	}
}

// A daemon serving its own socket with no init system, which speaks another contract, is
// left running and install says how to stop it; nothing is installed.
func TestDaemonInstallRefusesAForegroundDaemonThatSpeaksAnotherContract(t *testing.T) {
	h := newDaemonHome(t, "v1.5.0")
	d := h.serve(kernel.DaemonRow{Daemon: "dmn_one", Epoch: 3, Build: "swd v1.4.0 aaaa", API: older}, kernel.DaemonRow{})
	_, err := h.setup.install(t.Context(), "")
	if reason(err) != "SW_DAEMON_CONTRACT" || !strings.Contains(err.Error(), "contract 2..2, not 9") || len(d.gaveWay) != 0 {
		t.Fatalf("install: %v; give-way %v", err, d.gaveWay)
	}
}

// A running newer release is kept and nothing is installed; a development override is
// installed whatever runs.
func TestDaemonInstallKeepsANewerRunningRelease(t *testing.T) {
	h := newDaemonHome(t, "v1.4.0")
	h.runner.Replies["systemctl --user is-active swd.socket"] = runner.Stdout("active\n")
	d := h.serve(kernel.DaemonRow{Daemon: "dmn_one", Epoch: 3, Build: "swd v1.10.0 bbbb", API: speaks}, kernel.DaemonRow{Daemon: "dmn_one", Epoch: 4, Build: "swd v1.4.0 c0ffee", API: speaks})
	result, err := h.setup.install(t.Context(), "")
	if err != nil || !result.Kept || result.Installed != "" || len(d.gaveWay) != 0 || h.runner.Count("systemctl --user enable") != 0 {
		t.Fatalf("result %+v: %v", result, err)
	}
	if _, err := os.Lstat(h.setup.link()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the link was made for a kept build: %v", err)
	}
	result, err = h.setup.install(t.Context(), h.offered)
	if err != nil || result.Kept || !result.GaveWay || len(d.gaveWay) != 1 {
		t.Fatalf("the override %+v: %v", result, err)
	}
}

// A build that cannot read the store's schema Generations is refused with the Generation
// it names, and nothing is installed.
func TestDaemonInstallRefusesABuildThatCannotReadTheStore(t *testing.T) {
	h := newDaemonHome(t, "v1.4.0")
	h.runner.Replies[h.offered+" --check-store"] = runner.KeyedReply{
		Result: runner.Result{Stderr: []byte(`forged: the store's leases table has schema "sha256:99", which this build does not know`), ExitCode: 1},
		Err:    errors.New("exit status 1"),
	}
	_, err := h.setup.install(t.Context(), "")
	if reason(err) != "SW_DAEMON_BUILD_SCHEMA" || !strings.Contains(err.Error(), "leases table") {
		t.Fatalf("install: %v", err)
	}
	if _, err := os.Lstat(h.setup.link()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused build was linked: %v", err)
	}
}

func TestDaemonInstallSurfacesConfigValidationFailureInsteadOfBuildSchema(t *testing.T) {
	h := newDaemonHome(t, "v1.4.0")
	h.runner.Replies[h.offered+" --check-store"] = runner.KeyedReply{
		Result: runner.Result{Stderr: []byte(`SW_CONFIG_VALIDATION_FAILED: /home/dev/.config/somewhere/config.toml: TOML parse error at line 12`), ExitCode: 1},
		Err:    errors.New("exit status 1"),
	}
	_, err := h.setup.install(t.Context(), "")
	if reason(err) != "SW_CONFIG_VALIDATION_FAILED" {
		t.Fatalf("install returned %q (%v), want SW_CONFIG_VALIDATION_FAILED", reason(err), err)
	}
	if !strings.Contains(err.Error(), "config.toml") {
		t.Fatalf("expected config error detail in message, got: %v", err)
	}
	var typed *clierror.Error
	if !errors.As(err, &typed) || !strings.Contains(typed.Hint, "sw config validate") {
		t.Fatalf("expected sw config validate hint, got: %+v", typed)
	}
	if _, statErr := os.Lstat(h.setup.link()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("a build rejected for invalid config was linked: %v", statErr)
	}
}

// A build that cannot read the store as a whole, as the Rust forged cannot read the Go
// daemon's, is installed: its first start renames the store and its identity aside and
// starts a new daemon, which install names. An opening it does not know is refused.
func TestDaemonInstallNamesAStoreTheBuildRenamesAside(t *testing.T) {
	h := newDaemonHome(t, "v1.4.0")
	h.runner.Replies[h.offered+" --check-store"] = runner.Stdout(`{"readable":false,"opening":"replaced","entries":0,"live":0}`)
	result, err := h.setup.install(t.Context(), "")
	if err != nil || result.Opening != storeReplaced || result.Installed == "" {
		t.Fatalf("install %+v: %v", result, err)
	}
	if !slices.ContainsFunc(result.Notes, func(note string) bool {
		return strings.Contains(note, h.setup.store()) && strings.Contains(note, "renames the store and its identity aside") && strings.Contains(note, "sw fleet adopt")
	}) {
		t.Fatalf("notes %q", result.Notes)
	}

	for _, opening := range []storeOpening{storeKept, storeConverted} {
		h.runner.Replies[h.offered+" --check-store"] = runner.Stdout(`{"readable":true,"opening":"` + string(opening) + `","entries":4,"live":1}`)
		result, err := h.setup.install(t.Context(), "")
		if err != nil || result.Opening != opening {
			t.Fatalf("install over a %s store %+v: %v", opening, result, err)
		}
		if !slices.ContainsFunc(result.Notes, func(note string) bool {
			return strings.Contains(note, h.setup.store()) && strings.Contains(note, "is kept")
		}) {
			t.Fatalf("a %s store's notes %q", opening, result.Notes)
		}
	}

	h.runner.Replies[h.offered+" --check-store"] = runner.Stdout(`{"readable":true,"opening":"migrated"}`)
	if _, err := h.setup.install(t.Context(), ""); reason(err) != "SW_DAEMON_BUILD_INVALID" {
		t.Fatalf("an unknown opening: %v", err)
	}
}

// The daemon answering after an install is the next build when it is a later epoch of the
// same daemon, or another daemon, as the first start on a store renamed aside is at epoch 1.
func TestTheNextDaemonIsALaterEpochOrANewIdentity(t *testing.T) {
	before := &DaemonRunning{Daemon: "dmn_a", Epoch: 113, Serving: 113}
	for _, c := range []struct {
		now  DaemonRunning
		want bool
	}{
		{DaemonRunning{Daemon: "dmn_a", Epoch: 114, Serving: 114}, true},
		{DaemonRunning{Daemon: "dmn_a", Epoch: 113, Serving: 114}, false},
		{DaemonRunning{Daemon: "dmn_a", Epoch: 113, Serving: 113}, false},
		{DaemonRunning{Daemon: "dmn_b", Epoch: 1, Serving: 1}, true},
	} {
		if got := c.now.succeeds(before); got != c.want {
			t.Errorf("%+v after %+v: %v", c.now, before, got)
		}
	}
	if !(&DaemonRunning{Daemon: "dmn_a", Epoch: 1}).succeeds(nil) {
		t.Error("any daemon succeeds none")
	}
}

// A build that neither has the recovery revision an Operation in flight pins nor an
// interrupted history proving it resumes it is refused naming the Operation. Nothing is
// installed: the link still points at the build that accepted the work, which stays, and
// the hint names it with the two remedies, finish or abandon (S14's install check for
// this machine).
func TestDaemonInstallRefusesABuildThatCannotRunWhatTheStorePins(t *testing.T) {
	h := newDaemonHome(t, "v1.4.0")
	earlier := filepath.Join(h.setup.builds(), "v1.3.0-0123456789ab", "swd")
	if err := os.MkdirAll(filepath.Dir(earlier), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(earlier, []byte("#!/bin/sh\n# swd v1.3.0\n"), 0o755); err != nil { // #nosec G306 -- a test executable.
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(h.setup.link()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(earlier, h.setup.link()); err != nil {
		t.Fatal(err)
	}
	h.runner.Replies[h.offered+" --check-store"] = runner.KeyedReply{
		Result: runner.Result{Stderr: []byte(`forged: stale-generation (SW_GENERATION_PINNED): Operations in flight pin code this build lacks: op_01 pins test.workflow.v1 recovery revision sha256:0a; this build's is sha256:0b, and no interrupted history of it proves this build resumes it`), ExitCode: 1},
		Err:    errors.New("exit status 1"),
	}
	_, err := h.setup.install(t.Context(), "")
	if reason(err) != "SW_DAEMON_BUILD_PINNED" || !strings.Contains(err.Error(), "op_01 pins test.workflow.v1 recovery revision") {
		t.Fatalf("install: %v", err)
	}
	var refusal *clierror.Error
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Hint, "finish under the running build, "+earlier) || !strings.Contains(refusal.Hint, "abandon them") || strings.Contains(refusal.Hint, "operation migrate") {
		t.Fatalf("the remedies are finish under %s or abandon: %#v", earlier, err)
	}
	if target, err := os.Readlink(h.setup.link()); err != nil || target != earlier {
		t.Fatalf("a refused install moved the link: %s, %v", target, err)
	}
	if _, err := os.Stat(earlier); err != nil {
		t.Fatalf("the build the work needs was removed: %v", err)
	}
}

// Install refuses an executable at the link that is not its symlink, a build that is not
// forged, and a platform without systemd.
func TestDaemonInstallRefusesWhatItDoesNotOwn(t *testing.T) {
	h := newDaemonHome(t, "v1.4.0")
	if err := os.MkdirAll(filepath.Dir(h.setup.link()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.setup.link(), []byte("mine"), 0o755); err != nil { // #nosec G306 -- a test executable.
		t.Fatal(err)
	}
	if _, err := h.setup.install(t.Context(), ""); reason(err) != "SW_DAEMON_INSTALL_COLLISION" {
		t.Fatalf("over an unrelated executable: %v", err)
	}
	h.runner.Replies[h.offered+" --version"] = runner.Stdout(`{"product":"somewhere","command":"forge","os":"linux","arch":"` + runtime.GOARCH + `"}`)
	if _, err := h.setup.install(t.Context(), ""); reason(err) != "SW_DAEMON_BUILD_INVALID" {
		t.Fatalf("a forge offered as forged: %v", err)
	}
	h.setup.goos = "windows"
	if _, err := h.setup.install(t.Context(), ""); reason(err) != "SW_DAEMON_UNSUPPORTED" {
		t.Fatalf("on windows: %v", err)
	}
}

// Status reads the link, the units, the running daemon and the approvals; uninstall stops
// and removes the units and keeps every piece of data.
func TestDaemonStatusAndUninstallKeepTheData(t *testing.T) {
	h := newDaemonHome(t, "v1.4.0")
	if _, err := h.setup.install(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	h.runner.Replies["systemctl --user is-active swd.socket"] = runner.Stdout("active\n")
	h.runner.Replies["systemctl --user is-active swd.service"] = runner.Stdout("active\n")
	h.runner.Replies["systemctl --user is-enabled swd.socket"] = runner.Stdout("enabled\n")
	h.serve(kernel.DaemonRow{Daemon: "dmn_one", Epoch: 1, Build: "swd v1.4.0 c0ffee", API: speaks}, kernel.DaemonRow{})
	target, _ := os.Readlink(h.setup.link())
	h.build(h.setup.link(), "v1.4.0")
	status, err := h.setup.status(t.Context())
	if err != nil || status.Target != target || status.Version != "swd v1.4.0 c0ffee" || status.Socket != "active" || status.Enabled != "enabled" ||
		status.Running == nil || status.Running.Build != "swd v1.4.0 c0ffee" || !status.ApprovalsFile {
		t.Fatalf("status %+v: %v", status, err)
	}

	h.runner.Replies["systemctl --user disable --now swd.socket swd.service"] = runner.Stdout("")
	removed, err := h.setup.uninstall(context.Background())
	if err != nil || len(removed) != 2 {
		t.Fatalf("uninstall %v: %v", removed, err)
	}
	for _, kept := range []string{h.setup.approvalsPath(), h.setup.link(), target} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("uninstall removed %s: %v", kept, err)
		}
	}
	if h.runner.Count("systemctl --user disable --now swd.socket swd.service") != 1 {
		t.Fatalf("calls %+v", h.runner.Snapshot())
	}
}

// Interface finding 1 of 2026-11-08: under the evaluation harness forge daemon status named
// the default log, which did not exist, and models went looking at the process list.
// Status names the log the answering daemon says it writes, and says when a log it names
// is absent.
func TestDaemonStatusNamesTheLogTheDaemonWrites(t *testing.T) {
	h := newDaemonHome(t, "v1.4.0")
	d := h.serve(kernel.DaemonRow{Daemon: "dmn_one", Epoch: 1, Build: "swd dev unknown", API: speaks}, kernel.DaemonRow{})
	status, err := h.setup.status(t.Context())
	if err != nil || status.Log != h.setup.logPath() || status.LogFile {
		t.Fatalf("a daemon that names no log: %+v %v", status, err)
	}
	var out strings.Builder
	if err := writeDaemonStatus(&out, status); err != nil || !strings.Contains(out.String(), h.setup.logPath()+" absent: swd has written no log there") {
		t.Fatalf("an absent log is not said to be absent: %v\n%s", err, out.String())
	}
	written := filepath.Join(t.TempDir(), "state", "swd.log")
	if err := os.MkdirAll(filepath.Dir(written), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(written, []byte("daemon.start\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.log = written
	d.mu.Unlock()
	status, err = h.setup.status(t.Context())
	if err != nil || status.Log != written || !status.LogFile || status.Running == nil || status.Running.Log != written {
		t.Fatalf("status does not name the daemon's own log: %+v %v", status, err)
	}
	out.Reset()
	if err := writeDaemonStatus(&out, status); err != nil || !strings.Contains(out.String(), "Log:       "+written+"\n") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

// The unavailable hint names the retry with the same Intent key first, since the next
// connection starts forged again, and the status only after a second failure.
func TestTheUnavailableHintNamesTheRetryFirst(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "sw-api.sock")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := newDaemonClient(socket).unreachable(errors.New("EOF"))
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_DAEMON_UNAVAILABLE" {
		t.Fatalf("%v", err)
	}
	retry, status := strings.Index(typed.Hint, "same Intent key"), strings.Index(typed.Hint, "sw daemon status")
	if retry < 0 || status < retry {
		t.Fatalf("the hint does not name the retry before the status: %s", typed.Hint)
	}
}

func TestANewerDaemonVersionIsKnownOnlyWithinAKind(t *testing.T) {
	for _, c := range []struct {
		running, offered string
		newer            bool
	}{
		{"v1.10.0", "v1.9.9", true},
		{"v1.9.9", "v1.10.0", false},
		{"v1.2.3", "v1.2.3", false},
		{"dev-20261103T060000Z-abcdef1", "dev-20261102T060000Z-abcdef1", true},
		{"dev-20261102T060000Z-abcdef1", "dev-20261103T060000Z-abcdef1", false},
		{"v2.0.0", "dev", false},
		{"dev", "v1.0.0", false},
	} {
		if got := newerDaemonVersion(c.running, c.offered); got != c.newer {
			t.Errorf("newerDaemonVersion(%s, %s) = %t", c.running, c.offered, got)
		}
	}
	if buildVersion("swd v1.2.3 abc") != "v1.2.3" || buildVersion("forged v1.2.3 abc") != "" || buildVersion("sw 1") != "" {
		t.Fatal("buildVersion")
	}
}

// On macOS a first install keeps and links the build as on Linux, writes the launchd agent
// privately with the socket under Sockets, the symlink as its program and its stdout/stderr
// routed to ~/Library/Logs/forged-launchd.log separately from swd.log, and bootstraps it
// into the user's gui domain; a second install of the same agent while launchd holds it
// neither boots it out nor bootstraps it again.
func TestDaemonInstallOnMacOSWritesAndBootstrapsTheLaunchdAgent(t *testing.T) {
	h := newLaunchdHome(t, "v1.4.0")
	result, err := h.setup.install(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	plist := filepath.Join(h.setup.home, "Library", "LaunchAgents", DaemonAgentLabel+".plist")
	if result.InitSystem != "launchd" || len(result.Units) != 1 || result.Units[0] != plist || result.Approvals == "" || result.GaveWay {
		t.Fatalf("result %+v", result)
	}
	if target, err := os.Readlink(h.setup.link()); err != nil || target != result.Installed {
		t.Fatalf("link -> %s: %v", target, err)
	}
	content, err := os.ReadFile(plist)
	if err != nil {
		t.Fatal(err)
	}
	serviceLog := (launchdAgent{h.setup}).serviceLogPath()
	for _, want := range []string{
		"<key>Label</key>\n\t<string>" + DaemonAgentLabel + "</string>",
		"<key>ProgramArguments</key>\n\t<array>\n\t\t<string>" + h.setup.link() + "</string>\n\t\t<string>--tailnet</string>\n\t</array>",
		"<key>PATH</key>\n\t\t<string>" + filepath.Join(h.setup.home, ".local", "bin") + ":",
		"<key>Listeners</key>\n\t\t<dict>\n\t\t\t<key>SockPathName</key>\n\t\t\t<string>" + h.setup.socket + "</string>\n\t\t\t<key>SockPathMode</key>\n\t\t\t<integer>384</integer>",
		"<key>RunAtLoad</key>\n\t<true/>", "<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>",
		"<key>StandardOutPath</key>\n\t<string>" + serviceLog + "</string>", "<key>StandardErrorPath</key>\n\t<string>" + serviceLog + "</string>",
	} {
		if !strings.Contains(string(content), want) {
			t.Errorf("the plist lacks %q:\n%s", want, content)
		}
	}
	if strings.Contains(string(content), h.setup.logPath()) || strings.Contains(string(content), "swd.log") {
		t.Errorf("the plist still routes output to swd.log:\n%s", content)
	}
	if info, err := os.Stat(filepath.Dir(serviceLog)); err != nil || !info.IsDir() {
		t.Fatalf("launchd log directory %s was not created: %v", filepath.Dir(serviceLog), err)
	}
	if info, err := os.Stat(plist); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the plist's mode: %v %v", info.Mode(), err)
	}
	if h.runner.Count("launchctl bootstrap gui/501 "+plist) != 1 || h.runner.Count("launchctl bootout") != 0 || h.runner.Count("systemctl") != 0 {
		t.Fatalf("calls %+v", h.runner.Snapshot())
	}

	h.loaded("not running")
	again, err := h.setup.install(t.Context(), "")
	if err != nil || again.Installed != result.Installed || h.runner.Count("launchctl bootstrap") != 1 || h.runner.Count("launchctl bootout") != 0 {
		t.Fatalf("the second install %+v: %v; calls %+v", again, err, h.runner.Snapshot())
	}
}

// While launchd holds the socket for an unchanged agent, a running older build is asked to
// give way and the next connection starts the new one; an agent that changed is booted
// out and bootstrapped again, and the SIGTERM launchd sends the running daemon is its
// give-way, so no Intent is sent.
func TestDaemonInstallOnMacOSGivesWayOrReplacesTheAgent(t *testing.T) {
	h := newLaunchdHome(t, "v1.5.0")
	if _, err := h.setup.install(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	launchctl := &fakeLaunchctl{Keyed: h.runner, plist: filepath.Join(h.setup.home, "Library", "LaunchAgents", DaemonAgentLabel+".plist"), loaded: true}
	h.setup.run = launchctl
	d := h.serve(kernel.DaemonRow{Daemon: "dmn_one", Epoch: 3, Build: "swd v1.4.0 aaaa", API: speaks}, kernel.DaemonRow{Daemon: "dmn_one", Epoch: 4, Build: "swd v1.5.0 c0ffee", API: speaks})
	result, err := h.setup.install(t.Context(), "")
	if err != nil || !result.GaveWay || result.After == nil || result.After.Epoch != 4 || len(d.gaveWay) != 1 || h.runner.Count("launchctl bootout") != 0 {
		t.Fatalf("result %+v: %v; give-way %v", result, err, d.gaveWay)
	}

	plist := result.Units[0]
	if err := os.WriteFile(plist, []byte("<plist>an older agent</plist>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.row = kernel.DaemonRow{Daemon: "dmn_one", Epoch: 4, Build: "swd v1.4.0 aaaa", API: speaks}
	d.mu.Unlock()
	h.setup.wait = 100 * time.Millisecond
	replaced, err := h.setup.install(t.Context(), "")
	if err != nil || !replaced.GaveWay || len(d.gaveWay) != 1 || h.runner.Count("launchctl bootout gui/501/"+DaemonAgentLabel) != 1 || h.runner.Count("launchctl bootstrap") != 2 {
		t.Fatalf("replaced %+v: %v; give-way %v; calls %+v", replaced, err, d.gaveWay, h.runner.Snapshot())
	}
	if content, _ := os.ReadFile(plist); !strings.Contains(string(content), "<key>Sockets</key>") {
		t.Fatalf("the agent was not rewritten: %s", content)
	}
}

// Replacing the agent under a running daemon boots it out, waits until launchd no longer
// finds it, writes the new plist, and only then bootstraps; a bootstrap that fails with
// error 5, as one did once live and left the agent unloaded, is asked once more after a
// short wait. A second failure is reported with both of launchd's answers.
func TestDaemonInstallOnMacOSReplacesTheAgentInOrderAndRetriesABootstrap(t *testing.T) {
	h := newLaunchdHome(t, "v1.5.0")
	plist := filepath.Join(h.setup.home, "Library", "LaunchAgents", DaemonAgentLabel+".plist")
	launchctl := &fakeLaunchctl{Keyed: h.runner, plist: plist}
	h.setup.run = launchctl
	if _, err := h.setup.install(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	launchctl.sequence()

	older := "<plist>an older agent</plist>\n"
	if err := os.WriteFile(plist, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	launchctl.linger, launchctl.failures, launchctl.read = 2, 1, nil
	if _, err := h.setup.install(t.Context(), ""); err != nil {
		t.Fatalf("the replace: %v; steps %v", err, launchctl.sequence())
	}
	steps := launchctl.sequence()
	bootout := slices.Index(steps, "bootout")
	want := []string{"bootout", "print: loaded", "print: loaded", "print: not found", "bootstrap: error 5", "bootstrap"}
	if bootout < 0 || !slices.Equal(steps[bootout:], want) {
		t.Fatalf("steps %v, want %v after the first check", steps, want)
	}
	if len(launchctl.read) != 2 || strings.Contains(launchctl.read[0], "an older agent") || !strings.Contains(launchctl.read[0], "<key>Sockets</key>") {
		t.Fatalf("a bootstrap read the plist before it was written: %q", launchctl.read)
	}

	if err := os.WriteFile(plist, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	launchctl.linger, launchctl.failures = 0, 2
	_, err := h.setup.install(t.Context(), "")
	if reason(err) != "SW_DAEMON_INSTALL_FAILED" || !strings.Contains(err.Error(), "failed twice") || strings.Count(err.Error(), "Input/output error") != 2 {
		t.Fatalf("two refused bootstraps: %v", err)
	}
	if steps := launchctl.sequence(); !slices.Equal(steps[len(steps)-2:], []string{"bootstrap: error 5", "bootstrap: error 5"}) {
		t.Fatalf("steps %v", steps)
	}

	// A job launchd never lets go of is reported, and nothing is bootstrapped over it.
	launchctl.mu.Lock()
	launchctl.loaded, launchctl.linger = true, 1<<30
	launchctl.mu.Unlock()
	if err := os.WriteFile(plist, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	// This wait runs on the real clock, as production's does (nil now and after).
	h.setup.wait, h.setup.now, h.setup.after = 50*time.Millisecond, nil, nil
	_, err = h.setup.install(t.Context(), "")
	if reason(err) != "SW_DAEMON_INSTALL_FAILED" || !strings.Contains(err.Error(), "still holds") {
		t.Fatalf("a job that never goes: %v", err)
	}
	if steps := launchctl.sequence(); slices.ContainsFunc(steps, func(s string) bool { return strings.HasPrefix(s, "bootstrap") }) {
		t.Fatalf("bootstrapped over a job still loaded: %v", steps)
	}
}

// On macOS a running daemon that speaks another contract is sent SIGTERM through launchd,
// which keeps the socket, and the next connection starts the new build. No Intent is sent
// and the unchanged agent is neither booted out nor bootstrapped again.
func TestDaemonInstallOnMacOSKillsADaemonThatSpeaksAnotherContract(t *testing.T) {
	h := newLaunchdHome(t, "v1.5.0")
	if _, err := h.setup.install(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	h.loaded("running")
	h.runner.Replies["launchctl kill TERM gui/501/"+DaemonAgentLabel] = runner.Stdout("")
	d := h.serve(kernel.DaemonRow{Daemon: "dmn_one", Epoch: 7, Build: "swd v1.4.0 aaaa", API: older}, kernel.DaemonRow{Daemon: "dmn_one", Epoch: 8, Build: "swd v1.5.0 c0ffee", API: speaks})
	h.setup.run = initStop{Keyed: h.runner, on: "launchctl kill TERM", daemon: d}
	result, err := h.setup.install(t.Context(), "")
	if err != nil || !result.GaveWay || result.After == nil || result.After.Epoch != 8 || len(d.gaveWay) != 0 {
		t.Fatalf("result %+v: %v; give-way %v", result, err, d.gaveWay)
	}
	if h.runner.Count("launchctl kill TERM gui/501/"+DaemonAgentLabel) != 1 || h.runner.Count("launchctl bootout") != 0 || h.runner.Count("launchctl bootstrap") != 1 {
		t.Fatalf("calls %+v", h.runner.Snapshot())
	}
}

// On macOS a forged that does not report launchd activation, as one built without cgo, is
// refused before anything is installed.
func TestDaemonInstallOnMacOSRefusesABuildWithoutLaunchdActivation(t *testing.T) {
	h := newLaunchdHome(t, "v1.4.0")
	h.runner.Replies[h.offered+" --version"] = runner.Stdout(`{"product":"somewhere","command":"swd","version":"v1.4.0","commit":"c0ffee","os":"darwin","arch":"` + runtime.GOARCH + `","activation":"none"}`)
	if _, err := h.setup.install(t.Context(), ""); reason(err) != "SW_DAEMON_BUILD_INVALID" || !strings.Contains(err.Error(), "launchd") {
		t.Fatalf("install: %v", err)
	}
	if _, err := os.Lstat(h.setup.link()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused build was linked: %v", err)
	}
}

// On macOS status reads launchctl print's state, and uninstall boots the agent out and
// removes its plist, keeping every piece of data.
func TestDaemonStatusAndUninstallOnMacOS(t *testing.T) {
	h := newLaunchdHome(t, "v1.4.0")
	result, err := h.setup.install(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	h.loaded("running")
	h.serve(kernel.DaemonRow{Daemon: "dmn_one", Epoch: 1, Build: "swd v1.4.0 c0ffee", API: speaks}, kernel.DaemonRow{})
	h.build(h.setup.link(), "v1.4.0")
	status, err := h.setup.status(t.Context())
	if err != nil || status.InitSystem != "launchd" || status.Socket != "listening" || status.Service != "running" || status.Enabled != "loaded" ||
		status.Version != "swd v1.4.0 c0ffee" || status.Running == nil || status.Running.Epoch != 1 {
		t.Fatalf("status %+v: %v", status, err)
	}
	removed, err := h.setup.uninstall(t.Context())
	if err != nil || len(removed) != 1 || removed[0] != result.Units[0] || h.runner.Count("launchctl bootout gui/501/"+DaemonAgentLabel) != 1 {
		t.Fatalf("uninstall %v: %v; calls %+v", removed, err, h.runner.Snapshot())
	}
	for _, kept := range []string{h.setup.approvalsPath(), h.setup.link(), result.Installed} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("uninstall removed %s: %v", kept, err)
		}
	}
	if _, err := os.Stat(result.Units[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the plist stayed: %v", err)
	}
}

func TestTheRestartPolicyReadsTheInstalledUnitAndAgent(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	s := daemonSetup{home: home, goos: "linux", run: &runner.Keyed{Replies: map[string]runner.KeyedReply{"systemctl --user show": runner.Stdout("success")}}}
	unitAgent := systemdAgent{s}
	if holds, detail := unitAgent.restartPolicy(t.Context()); holds || !strings.Contains(detail, "not installed") {
		t.Fatalf("no unit: %v %q", holds, detail)
	}
	path := filepath.Join(s.unitDir(), daemonServiceUnit)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("[Service]\nType=simple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if holds, _ := unitAgent.restartPolicy(t.Context()); holds {
		t.Fatal("a unit with no restart policy held")
	}
	if err := os.WriteFile(path, []byte("[Service]\nType=simple\nRestart=on-failure\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if holds, detail := unitAgent.restartPolicy(t.Context()); !holds {
		t.Fatalf("the policy did not hold: %q", detail)
	}
	plistAgent := launchdAgent{daemonSetup{home: home, goos: "darwin"}}
	if err := os.MkdirAll(filepath.Dir(plistAgent.plistPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plistAgent.plistPath(), []byte("<key>KeepAlive</key>\n<false/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if holds, _ := plistAgent.restartPolicy(t.Context()); holds {
		t.Fatal("an agent with KeepAlive false held")
	}
}

// Finding F203: forged writes and rotates swd.log itself and mirrors errors (and fallback
// writes when the store's volume fails, F51) to stderr, so swd.service must route stdout
// and stderr to the systemd journal instead of appending to swd.log.
func TestSystemdUnitRoutesOutputToJournalSeparatelyFromForgedLog(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	s := daemonSetup{
		home: home,
		goos: "linux",
		run:  &runner.Keyed{Replies: map[string]runner.KeyedReply{"systemctl --user show": runner.Stdout("start-limit-hit")}},
	}
	if _, err := s.writeUnits(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(s.unitDir(), daemonServiceUnit))
	if err != nil {
		t.Fatal(err)
	}
	unit := string(raw)
	for _, want := range []string{"\nStandardOutput=journal\n", "\nStandardError=journal\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("swd.service lacks %q:\n%s", want, unit)
		}
	}
	for _, forbidden := range []string{"StandardOutput=append:", "StandardError=append:", s.logPath(), "swd.log"} {
		if strings.Contains(unit, forbidden) {
			t.Errorf("swd.service must not contain %q:\n%s", forbidden, unit)
		}
	}
	holds, detail := (systemdAgent{s}).restartPolicy(t.Context())
	if holds || !strings.Contains(detail, "swd.log") || !strings.Contains(detail, "journalctl --user -u swd.service") {
		t.Fatalf("start-limit-hit detail should name both swd.log and the journal: holds=%v detail=%q", holds, detail)
	}
}

func TestDaemonUninstallSucceedsCleanlyOnHeadlessHostWithoutSystemdUserBus(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	noBusErr := runner.KeyedReply{
		Result: runner.Result{Stderr: []byte("Failed to connect to user scope bus via local transport: No such file or directory\n")},
		Err:    errors.New("exit status 1"),
	}
	fakeRun := &runner.Keyed{Replies: map[string]runner.KeyedReply{
		"systemctl --user disable --now swd.socket swd.service": noBusErr,
		"systemctl --user daemon-reload":                        noBusErr,
	}}
	var warn bytes.Buffer
	s := daemonSetup{home: home, goos: "linux", run: fakeRun, warn: &warn}
	written, err := s.writeUnits()
	if err != nil || len(written) != 2 {
		t.Fatalf("writeUnits: %v (%v)", written, err)
	}

	// First uninstall removes both unit files and exits cleanly despite no user bus.
	removed, err := s.uninstall(t.Context())
	if err != nil {
		t.Fatalf("headless uninstall should succeed after removing unit files, got: %v", err)
	}
	if len(removed) != 2 {
		t.Fatalf("expected 2 removed unit files, got %v", removed)
	}
	for _, path := range written {
		if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("unit %s still exists after uninstall: %v", path, statErr)
		}
	}
	if !strings.Contains(warn.String(), "--foreground") || !strings.Contains(warn.String(), "loginctl enable-linger") {
		t.Fatalf("expected headless fallback note on stderr, got: %q", warn.String())
	}

	// Idempotent second uninstall with no units left also succeeds cleanly.
	removed2, err := s.uninstall(t.Context())
	if err != nil || len(removed2) != 0 {
		t.Fatalf("idempotent headless uninstall failed: removed=%v err=%v", removed2, err)
	}

	// Genuine non-bus systemctl failure must still fail and include trimmed stderr.
	otherErr := runner.KeyedReply{
		Result: runner.Result{Stderr: []byte("Access denied by policy\n")},
		Err:    errors.New("exit status 1"),
	}
	sErr := daemonSetup{
		home: home,
		goos: "linux",
		run: &runner.Keyed{Replies: map[string]runner.KeyedReply{
			"systemctl --user disable --now swd.socket swd.service": otherErr,
			"systemctl --user daemon-reload":                        otherErr,
		}},
	}
	_, err = sErr.uninstall(t.Context())
	if reason(err) != "SW_DAEMON_UNINSTALL_FAILED" || !strings.Contains(err.Error(), "Access denied by policy") {
		t.Fatalf("expected SW_DAEMON_UNINSTALL_FAILED with stderr, got: %v", err)
	}
}

func TestDaemonInstallAutoBootstrapsLocalProviderOnFreshHost(t *testing.T) {
	t.Run("fresh darwin host with Apple container CLI seeds local apple provider", func(t *testing.T) {
		h := newLaunchdHome(t, "v1.4.0")
		h.setup.detectRuntime = func(goos, home string) detectedRuntime {
			return detectZeroPrivRuntime(initPlatformHooks{
				goos:      func() string { return goos },
				lookupEnv: func(string) (string, bool) { return "", false },
				lookPath: func(name string) (string, error) {
					if name == "container" {
						return "/usr/local/bin/container", nil
					}
					return "", os.ErrNotExist
				},
			}, home, "auto")
		}

		res, err := h.setup.install(t.Context(), "")
		if err != nil {
			t.Fatalf("darwin install: %v", err)
		}
		if res.BootstrappedProvider != "local (apple)" {
			t.Fatalf("BootstrappedProvider = %q, want %q", res.BootstrappedProvider, "local (apple)")
		}
		cfgPath := filepath.Join(h.setup.home, ".config", "somewhere", "config.toml")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("expected %s to be written: %v", cfgPath, err)
		}
		var parsed struct {
			Instances []struct {
				ID   string `toml:"id"`
				Kind string `toml:"kind"`
			} `toml:"instances"`
		}
		if _, err := toml.Decode(string(raw), &parsed); err != nil {
			t.Fatalf("invalid config.toml: %v\n%s", err, raw)
		}
		if len(parsed.Instances) != 1 || parsed.Instances[0].ID != "local" || parsed.Instances[0].Kind != "apple" {
			t.Fatalf("unexpected instances in config.toml: %+v\n%s", parsed.Instances, raw)
		}
	})

	t.Run("fresh linux host with valid Docker socket seeds local docker provider and preserves other keys", func(t *testing.T) {
		h := newDaemonHome(t, "v1.4.0")
		cfgPath := filepath.Join(h.setup.home, ".config", "somewhere", "config.toml")
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte("editor = \"zed\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sockDir, err := os.MkdirTemp("", "swdk")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		dockerSock := filepath.Join(sockDir, "docker.sock")
		ln, err := net.Listen("unix", dockerSock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		h.setup.detectRuntime = func(goos, home string) detectedRuntime {
			return detectZeroPrivRuntime(initPlatformHooks{
				goos: func() string { return goos },
				lookupEnv: func(k string) (string, bool) {
					if k == "DOCKER_HOST" {
						return "unix://" + dockerSock, true
					}
					return "", false
				},
				statPath:  os.Stat,
				lstatPath: os.Lstat,
				dialUnix:  dialUnixSocket,
				lookPath:  func(string) (string, error) { return "", os.ErrNotExist },
			}, home, "auto")
		}

		res, err := h.setup.install(t.Context(), "")
		if err != nil {
			t.Fatalf("linux install: %v", err)
		}
		if res.BootstrappedProvider != "local (docker)" {
			t.Fatalf("BootstrappedProvider = %q, want %q", res.BootstrappedProvider, "local (docker)")
		}
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `editor = "zed"`) {
			t.Fatalf("existing non-provider key was lost:\n%s", raw)
		}
		kind, found, err := config.InstanceKind(cfgPath, "local")
		if err != nil || !found || kind != "docker" {
			t.Fatalf("InstanceKind(local) = (%q, %v, %v), want (docker, true, nil)", kind, found, err)
		}
	})

	t.Run("fresh host with no available runtime does not write config.toml", func(t *testing.T) {
		h := newDaemonHome(t, "v1.4.0")
		h.setup.detectRuntime = func(string, string) detectedRuntime {
			return detectedRuntime{Kind: "docker", Available: false, Detail: "none"}
		}
		res, err := h.setup.install(t.Context(), "")
		if err != nil {
			t.Fatalf("install: %v", err)
		}
		if res.BootstrappedProvider != "" {
			t.Fatalf("expected no bootstrapped provider, got %q", res.BootstrappedProvider)
		}
		cfgPath := filepath.Join(h.setup.home, ".config", "somewhere", "config.toml")
		if _, statErr := os.Stat(cfgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("config.toml should not be created when no runtime is available, stat err=%v", statErr)
		}
	})

	t.Run("running same-build daemon gives way when local provider is bootstrapped", func(t *testing.T) {
		h := newDaemonHome(t, "v1.4.0")
		h.runner.Replies["systemctl --user is-active swd.socket"] = runner.Stdout("active\n")
		before := kernel.DaemonRow{Daemon: "dmn_boot", Build: "swd v1.4.0 c0ffee", Epoch: 1, API: speaks}
		after := kernel.DaemonRow{Daemon: "dmn_boot", Build: "swd v1.4.0 c0ffee", Epoch: 2, API: speaks}
		d := h.serve(before, after)

		// First install the same binary so replaced == false.
		if _, err := h.setup.keep(t.Context(), h.offered, "v1.4.0"); err != nil {
			t.Fatal(err)
		}
		installed, err := h.setup.keep(t.Context(), h.offered, "v1.4.0")
		if err != nil {
			t.Fatal(err)
		}
		if err := h.setup.repoint(installed); err != nil {
			t.Fatal(err)
		}

		h.setup.detectRuntime = func(string, string) detectedRuntime {
			return detectedRuntime{Kind: "docker", Available: true, Detail: "Docker socket"}
		}

		res, err := h.setup.install(t.Context(), "")
		if err != nil {
			t.Fatalf("install: %v", err)
		}
		if res.BootstrappedProvider != "local (docker)" || !res.GaveWay {
			t.Fatalf("expected BootstrappedProvider=local (docker) and GaveWay=true, got %+v", res)
		}
		d.mu.Lock()
		gaveWay := append([]string(nil), d.gaveWay...)
		d.mu.Unlock()
		if len(gaveWay) != 1 {
			t.Fatalf("expected daemon give-way so swd reloads bootstrapped provider, got %v", gaveWay)
		}
	})
}

func TestDaemonInstallLeavesExistingProviderConfigUntouched(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		content  string
	}{
		{
			name:     "existing instances in config.toml",
			filename: "config.toml",
			content:  "[[instances]]\nid = \"boat\"\nkind = \"boat\"\n",
		},
		{
			name:     "existing backend key in config.toml",
			filename: "config.toml",
			content:  "backend = \"firecracker\"\n",
		},
		{
			name:     "existing firecracker section in config.toml",
			filename: "config.toml",
			content:  "[firecracker]\narch = \"amd64\"\n",
		},
		{
			name:     "existing apple section in config.toml",
			filename: "config.toml",
			content:  "[apple]\nimage = \"local/base\"\n",
		},
		{
			name:     "existing instances in config.yaml",
			filename: "config.yaml",
			content:  "instances:\n  - id: gcp\n    kind: gcp\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newDaemonHome(t, "v1.4.0")
			cfgPath := filepath.Join(h.setup.home, ".config", "somewhere", tc.filename)
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			probed := false
			h.setup.detectRuntime = func(string, string) detectedRuntime {
				probed = true
				return detectedRuntime{Kind: "docker", Available: true, Detail: "Docker socket"}
			}

			res, err := h.setup.install(t.Context(), "")
			if err != nil {
				t.Fatalf("install: %v", err)
			}
			if probed {
				t.Fatal("detectRuntime should not be called when a provider or host backend is already configured")
			}
			if res.BootstrappedProvider != "" {
				t.Fatalf("BootstrappedProvider = %q, want empty", res.BootstrappedProvider)
			}
			got, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.content {
				t.Fatalf("existing %s was modified:\ngot:\n%s\nwant:\n%s", tc.filename, got, tc.content)
			}
		})
	}
}
