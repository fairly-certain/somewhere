// Package gates runs the cut gates' suites against the Rust forged (rust-r2.md, "Every cut
// gate's suite against the Rust forged"). Its launcher starts forged-harness, the Rust
// daemon with the fake kind, a manual clock and a private control socket, as a subprocess
// with HOME set to a temporary directory, waits for GET /v1/daemon, and drives it only
// through the contract's socket, the CLI's own root command and the control socket. Pair
// (pair.go) starts two of them with --tailnet on a fake tailnet: each reaches a fake
// LocalAPI the test serves on a Unix socket, shaped as the exchanges recorded from both
// hosts' tailscaled, with node identities, whois answers and certificates one test
// authority signs.
//
// A test skips when SOMEWHERE_SWD_HARNESS is unset, unless SOMEWHERE_GATES_REQUIRED=1, when it
// fails. make swd-rust builds forged optimised, with the gates profile day to day
// or the shipped dist profile under SOMEWHERE_HARNESS_PROFILE=dist, which make pre-push
// and CI set, and forged-harness with its harness feature; it sets SOMEWHERE_SWD_BINARY to the
// first, SOMEWHERE_HARNESS_PROFILE to its profile, SOMEWHERE_SWD_HARNESS to the second and
// SOMEWHERE_GATES_REQUIRED=1, and runs this package. The optimised forged serves the tests of what
// only a build without the harness feature does: --version, --check-store, --print-registry
// and the CLI's install check (OptimisedForged).
package gates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
)

// Binary is the executable env names, skipping the test when it is unset unless
// SOMEWHERE_GATES_REQUIRED=1.
func Binary(tb testing.TB, env string) string {
	tb.Helper()
	path := os.Getenv(env)
	if path == "" {
		if os.Getenv("SOMEWHERE_GATES_REQUIRED") == "1" {
			tb.Fatalf("%s is unset and SOMEWHERE_GATES_REQUIRED=1: make swd-rust sets it", env)
		}
		tb.Skipf("%s is unset: make swd-rust runs the gates against the Rust forged", env)
	}
	return path
}

// OptimisedForged is the non-harness forged binary the harness built, SOMEWHERE_SWD_BINARY, and
// the cargo profile it was built with, SOMEWHERE_HARNESS_PROFILE: dev in targeted for fast
// iteration, gates day to day (dist without LTO, 16 codegen units), or dist itself, the shipped
// profile, under SOMEWHERE_HARNESS_PROFILE=dist (docs/contributing/gates.md, "The gates
// profile"). It logs both, and fails when SOMEWHERE_GATES_REQUIRED=1 and the profile is unknown.
// The gates and dist profiles are stripped; dev keeps line tables only. A test names the
// profile in a subtest, so its output says which binary it judged.
func OptimisedForged(tb testing.TB) (path, profile string) {
	tb.Helper()
	path = Binary(tb, "SOMEWHERE_SWD_BINARY")
	profile = os.Getenv("SOMEWHERE_HARNESS_PROFILE")
	switch {
	case profile == "dev" || profile == "gates" || profile == "dist":
	case os.Getenv("SOMEWHERE_GATES_REQUIRED") == "1":
		tb.Fatalf("SOMEWHERE_HARNESS_PROFILE is %q, not dev, gates or dist: forge-land harness sets it beside SOMEWHERE_SWD_BINARY", profile)
	default:
		profile = "unknown"
	}
	tb.Logf("the %s forged: %s", profile, path)
	return path, profile
}

// Stripped fails the test when the ELF executable at path keeps a symbol table, which the
// dist profile, and the gates profile that inherits it, strip. Another format, such as the
// Mac's Mach-O, is not judged.
func Stripped(tb testing.TB, path string) {
	tb.Helper()
	f, err := elf.Open(path)
	if err != nil {
		tb.Logf("%s is not an ELF executable (%v): its strip is not judged", path, err)
		return
	}
	defer func() { _ = f.Close() }()
	if f.Section(".symtab") != nil {
		tb.Fatalf("%s keeps its symbol table: the dist and gates profiles strip it", path)
	}
}

// Options configure one harness daemon.
type Options struct {
	// Config is forge.yaml's text. The fake's instances go under instances.
	Config string
	// Writer is forge.yaml.writer.json's text, the record of the builds that wrote it.
	Writer string
	// ManualClock starts the daemon on a manual clock at this RFC 3339 instant.
	ManualClock string
	// Approvals is saved-approvals.yaml's text; nil writes the approval forge daemon install
	// writes, which lets the person wake and sleep machines without being asked.
	Approvals *string
	// Forge is the CLI forged runs CLI-owned domain code through, passed as --forge.
	Forge string
	// Files are written under the home, by their path relative to it, before the daemon
	// starts, such as a settings file the daemon reads.
	Files map[string]string
	// Executables are written under the home like Files, but executable by their owner,
	// such as an installed bundle's process.
	Executables map[string]string
	// Args are more flags, such as a Pair's --tailnet and its fake LocalAPI.
	Args []string
	// RestoreFrom is another harness's store, copied with its write-ahead log and without
	// its identity into this home before the first start, which passes --restore: the
	// daemon starts as a restored copy's new incarnation, as a replacement host does.
	RestoreFrom string
	// RestoreFromExport is a checkpoint export's directory, passed as --restore-from to the
	// first start only: the daemon verifies it and places its store snapshot itself.
	RestoreFromExport string
	// DockerBundle installs the Docker kind's provider bundle before the first start, as
	// InstallDockerBundle does: the kind runs only as that bundle's process (K2 phase 3).
	DockerBundle bool
	// Prepare runs with the home once the files are written and before the first start,
	// such as a gate that installs a bundle through the CLI into that home (K4).
	Prepare func(home string) error
	// Env appends extra KEY=VALUE entries to forged-harness's environment.
	Env []string
}

// InstallDockerBundle installs the Docker kind's provider bundle under home's bundles
// directory, as make docker-bundle installs it for a person: the executable
// SOMEWHERE_DOCKER_BUNDLE names, the manifest and schemas it writes with its manifest command,
// and install.json with the executable's SHA-256. The executable is a symbolic link to the
// build, not a copy: the debug build is about 160 MB, the daemon copies it into its private
// directory at each start all the same, and a copy per home filled /tmp (F187).
func InstallDockerBundle(tb testing.TB, home string) {
	tb.Helper()
	source := Binary(tb, "SOMEWHERE_DOCKER_BUNDLE")
	dir := filepath.Join(home, ".config", "somewhere", "bundles", "docker")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		tb.Fatal(err)
	}
	data, err := os.ReadFile(source) // #nosec G304 -- the gate target's build.
	if err != nil {
		tb.Fatal(err)
	}
	executable := filepath.Join(dir, "sw-kind-docker")
	if err := os.Symlink(source, executable); err != nil {
		tb.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, executable, "manifest", dir).CombinedOutput(); err != nil { /* #nosec G204 -- the gate target's build. */ //nolint:forbidigo // debt(process): runs a test bundle's manifest outside a process group
		tb.Fatalf("%s manifest: %v\n%s", executable, err, out)
	}
	install := fmt.Sprintf("{\"executable\": \"sw-kind-docker\", \"executable_sha256\": \"%x\", \"trust\": \"trusted\"}\n", sha256.Sum256(data))
	if err := os.WriteFile(filepath.Join(dir, "install.json"), []byte(install), 0o600); err != nil { /* #nosec G703 -- the test's own home. */ //nolint:forbidigo // ok(files): writes a gate bundle's install.json in the test home
		tb.Fatal(err)
	}
}

// Harness is one forged-harness process over its own home, socket, store and log.
type Harness struct {
	t       testing.TB
	binary  string
	options Options
	// Home is HOME for the daemon and for the CLI commands a test runs against it.
	Home    string
	State   string
	Socket  string
	Store   string
	Config  string
	Control string
	Log     string
	cmd     *exec.Cmd
	stderr  *bytes.Buffer
	done    chan error
	// restoring passes --restore to the next start only.
	restoring bool
	// restoringExport passes --restore-from to the next start only.
	restoringExport string
	// kept leaves the home in place when the test ends, for diagnosis.
	kept bool
}

// shortRoot is the temporary directory when it is at most 40 bytes, and /tmp otherwise, as
// the Rust harness's homes are: a Unix socket's path is at most 103 bytes on macOS, whose
// temporary directory takes about 50, and a daemon's socket sits about 50 under its home.
func shortRoot() string {
	if root := os.TempDir(); len(root) <= 40 {
		return root
	}
	return "/tmp"
}

// ShortDir makes a directory short enough to bind Unix sockets under, removed when the test
// ends. Every socket a gate binds goes under one, never under t.TempDir.
func ShortDir(tb testing.TB, prefix string) string {
	tb.Helper()
	dir, err := os.MkdirTemp(shortRoot(), prefix)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// Start writes the configuration and starts forged-harness, failing the test unless it
// answers GET /v1/daemon within ten seconds.
func Start(tb testing.TB, o Options) *Harness {
	tb.Helper()
	binary := Binary(tb, "SOMEWHERE_SWD_HARNESS")
	// A short home (ShortDir), removed by removeHome unless kept.
	home, err := os.MkdirTemp(shortRoot(), "fg")
	if err != nil {
		tb.Fatal(err)
	}
	h := &Harness{
		t: tb, binary: binary, options: o, Home: home,
		State:   filepath.Join(home, ".local", "state", "somewhere"),
		Config:  filepath.Join(home, ".config", "somewhere", "forge.yaml"),
		Control: filepath.Join(home, "harness.sock"),
	}
	h.Socket = filepath.Join(h.State, "sw-api.sock")
	h.Store = filepath.Join(h.State, "swd.db")
	h.Log = filepath.Join(h.State, "swd.log")
	tb.Cleanup(h.removeHome)
	if err := os.MkdirAll(filepath.Dir(h.Config), 0o700); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(h.Config, []byte(o.Config), 0o600); err != nil { //nolint:forbidigo // ok(files): writes the gate harness configuration in the test home
		tb.Fatal(err)
	}
	// The saved approvals forge daemon install writes: the person wakes and sleeps machines
	// without being asked.
	approvals := "- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n"
	if o.Approvals != nil {
		approvals = *o.Approvals
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(h.Config), "saved-approvals.yaml"), []byte(approvals), 0o600); err != nil { //nolint:forbidigo // ok(files): writes the gate's saved approvals in the test home
		tb.Fatal(err)
	}
	if o.Writer != "" {
		if err := os.WriteFile(h.Config+".writer.json", []byte(o.Writer), 0o600); err != nil { //nolint:forbidigo // ok(files): writes the gate's writer record in the test home
			tb.Fatal(err)
		}
	}
	for relative, text := range o.Files {
		path := filepath.Join(home, relative)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil { //nolint:forbidigo // ok(files): writes a gate fixture file in the test home
			tb.Fatal(err)
		}
	}
	for relative, text := range o.Executables {
		path := filepath.Join(home, relative)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o700); err != nil { /* #nosec G306 -- a test bundle's process, run by the harness. */ //nolint:forbidigo // ok(files): writes a gate test bundle's executable
			tb.Fatal(err)
		}
	}
	if o.DockerBundle {
		InstallDockerBundle(tb, home)
	}
	if o.Prepare != nil {
		if err := o.Prepare(home); err != nil {
			tb.Fatal(err)
		}
	}
	h.restoringExport = o.RestoreFromExport
	if o.RestoreFrom != "" {
		if err := copyStore(o.RestoreFrom, h.Store); err != nil {
			tb.Fatal(err)
		}
		h.restoring = true
	}
	// Cleanups run last first: the process is killed, its store kept, then the home removed.
	tb.Cleanup(h.keepStore)
	tb.Cleanup(h.Kill)
	if err := h.launch(); err != nil {
		tb.Fatal(err)
	}
	return h
}

// launchWait is how long launch waits for the socket to answer. A kill gate's store grows
// with every kill, and the daemon folds it whole at each start: track D's fork scenario
// leaves thousands of Operations, and a start on a loaded host took more than 10 s.
const launchWait = 60 * time.Second

// launch starts the process and waits for its socket to answer.
func (h *Harness) launch() error {
	if err := h.start(); err != nil {
		return err
	}
	deadline := time.Now().Add(launchWait)
	for time.Now().Before(deadline) {
		if err := h.exited(); err != nil {
			return err
		}
		if status, _, err := h.Do(http.MethodGet, "/v1/daemon", nil); err == nil && status == http.StatusOK {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("forged-harness did not answer GET /v1/daemon within %s: %s", launchWait, h.stderr.String())
}

// exited answers why the process ended, when it has.
func (h *Harness) exited() error {
	select {
	case err := <-h.done:
		h.done <- err
		return fmt.Errorf("forged-harness exited (%w): %s", err, h.stderr.String())
	default:
		return nil
	}
}

// RestartUnattended stops the process as a crash does and starts the same store again with
// its manual clock at clock, as the init system starts the daemon after a crash or at a
// login, and connects nothing: it waits only until the log written since the start names
// want, which the daemon writes on its own, and answers that line.
func (h *Harness) RestartUnattended(clock, want string) string {
	h.t.Helper()
	h.Kill()
	before, _ := os.ReadFile(h.Log)
	h.options.ManualClock = clock
	if err := h.start(); err != nil {
		h.t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		logged, _ := os.ReadFile(h.Log)
		if len(logged) > len(before) {
			for _, line := range strings.Split(string(logged[len(before):]), "\n") {
				if strings.Contains(line, want) {
					return line
				}
			}
		}
		if err := h.exited(); err != nil {
			h.t.Fatal(err)
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("the restarted daemon never logged %q:\n%s", want, logged[len(before):])
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// start starts the process over the harness's home.
func (h *Harness) start() error {
	args := []string{"--foreground", "--socket", h.Socket, "--store", h.Store, "--config", h.Config, "--control", h.Control}
	if h.options.ManualClock != "" {
		args = append(args, "--manual-clock", h.options.ManualClock)
	}
	if h.restoringExport != "" {
		args = append(args, "--restore-from", h.restoringExport)
		h.restoringExport = ""
	}
	if h.restoring {
		args = append(args, "--restore")
		h.restoring = false
	}
	args = append(args, h.options.Args...)
	//nolint:forbidigo // debt(process): starts the daemon under test; it can outlive a killed gate
	h.cmd = exec.CommandContext(context.Background(), h.binary, args...) // #nosec G204 -- the harness binary the gate target built.
	h.cmd.Env = append(append(os.Environ(), "HOME="+h.Home), h.options.Env...)
	h.stderr = &bytes.Buffer{}
	h.cmd.Stderr = h.stderr
	if err := h.cmd.Start(); err != nil {
		return err
	}
	h.done = make(chan error, 1)
	go func(cmd *exec.Cmd, done chan error) { done <- cmd.Wait() }(h.cmd, h.done)
	return nil
}

// Pid is the running process's ID, for a measurement that reads it from outside.
func (h *Harness) Pid() int { return h.cmd.Process.Pid }

// Stderr is what the process wrote to standard error.
func (h *Harness) Stderr() string { return h.stderr.String() }

// Wait waits up to timeout for the process to exit and answers its exit code.
func (h *Harness) Wait(timeout time.Duration) (int, error) {
	select {
	case err := <-h.done:
		h.done <- err
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), nil
		}
		return 0, err
	case <-time.After(timeout):
		return -1, fmt.Errorf("forged-harness did not exit within %s", timeout)
	}
}

// Keep leaves the home in place when the test ends, and logs where it is, so a failure can
// be read from its store, log and bundle copies.
func (h *Harness) Keep() {
	h.kept = true
}

// Discard ends the process, keeps its store as the cleanup does, and removes the home now,
// unless Keep was called: a gate that starts a daemon per scenario frees each home as soon
// as its scenario is judged rather than when the test ends (F187).
func (h *Harness) Discard() {
	h.Kill()
	h.keepStore()
	if !h.kept {
		_ = os.RemoveAll(h.Home)
	}
}

// removeHome removes the home, or logs it when it is kept.
func (h *Harness) removeHome() {
	if h.kept {
		h.t.Logf("kept the daemon home %s for diagnosis", h.Home)
		return
	}
	_ = os.RemoveAll(h.Home)
}

// Kill sends SIGKILL and waits for the process, as a process loss.
func (h *Harness) Kill() {
	if h.cmd == nil || h.cmd.Process == nil {
		return
	}
	select {
	case err := <-h.done:
		h.done <- err
		return
	default:
	}
	_ = h.cmd.Process.Signal(syscall.SIGKILL)
	_, _ = h.Wait(10 * time.Second)
}

// keepStore copies the daemon's store, with its write-ahead log and identity, into a new
// folder under SOMEWHERE_GATES_STORES when it is set, once the process has ended, so the
// statechart rules can be checked over every journal a gate left (rust-r2.md, "The
// statechart rules against the Rust daemon").
func (h *Harness) keepStore() {
	keep := os.Getenv("SOMEWHERE_GATES_STORES")
	if keep == "" {
		return
	}
	if _, err := os.Stat(h.Store); err != nil {
		return
	}
	dir, err := os.MkdirTemp(keep, strings.NewReplacer("/", "_", " ", "_").Replace(h.t.Name())+"-")
	if err != nil {
		h.t.Errorf("keep the store: %v", err)
		return
	}
	identity := strings.TrimSuffix(h.Store, filepath.Ext(h.Store)) + ".id"
	for from, to := range map[string]string{
		h.Store:          "swd.db",
		h.Store + "-wal": "swd.db-wal",
		h.Store + "-shm": "swd.db-shm",
		identity:         "swd.id",
	} {
		data, err := os.ReadFile(from) // #nosec G304 -- the harness's own store under its temporary home.
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			//nolint:forbidigo // debt(files): keeps a gate store copy under SOMEWHERE_GATES_STORES with no fsync
			err = os.WriteFile(filepath.Join(dir, to), data, 0o600) // #nosec G703 -- a fixed name in the folder MkdirTemp made under SOMEWHERE_GATES_STORES, which make sets.
		}
		if err != nil {
			h.t.Errorf("keep the store: %v", err)
		}
	}
}

// copyStore copies the store at from, with its write-ahead log, to to, leaving its identity
// behind, as a checkpoint's copy arrives on a replacement host.
func copyStore(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(from + suffix) // #nosec G304 -- another harness's store under its temporary home.
		if errors.Is(err, os.ErrNotExist) && suffix != "" {
			continue
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(to+suffix, data, 0o600); err != nil { /* #nosec G703 -- this harness's own store path. */ //nolint:forbidigo // debt(files): copies a kept gate store file with no fsync
			return err
		}
	}
	return nil
}

// Restart starts the same store at the next epoch, as the init system does after an exit.
func (h *Harness) Restart() {
	h.t.Helper()
	h.Kill()
	if err := h.launch(); err != nil {
		h.t.Fatal(err)
	}
}

// unixClient is one exchange's client. Its connection closes with the exchange: a client
// left with an idle connection per request holds one of the daemon's descriptors each.
func unixClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
	}
}

func exchange(client *http.Client, method, path string, body any, headers map[string]string) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(context.Background(), method, "http://forged"+path, reader)
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(response.Body)
	return response.StatusCode, data, err
}

// Do is one request on the contract's socket, with the local API's header.
func (h *Harness) Do(method, path string, body any) (int, []byte, error) {
	return exchange(unixClient(h.Socket), method, path, body, map[string]string{"X-Sw-API": "1"})
}

// ControlDo is one request on the harness's private control socket.
func (h *Harness) ControlDo(method, path string, body any) (int, []byte, error) {
	return exchange(unixClient(h.Control), method, path, body, nil)
}

// Daemon is the daemon View, decoded as the contract's View.
func (h *Harness) Daemon() contract.View {
	h.t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/daemon", nil)
	if err != nil || status != http.StatusOK {
		h.t.Fatalf("GET /v1/daemon: %d %v %s", status, err, data)
	}
	var view contract.View
	if err := json.Unmarshal(data, &view); err != nil {
		h.t.Fatalf("the daemon View does not decode: %v\n%s", err, data)
	}
	return view
}
