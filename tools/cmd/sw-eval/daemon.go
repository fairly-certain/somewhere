package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

// The scratch daemon is the Rust forged-harness (rust-r2.md, "forged-harness"), started
// as a subprocess per trial under a private home with its own socket, store, log and
// control socket, configured with the task's world: the fake instance apple holding the
// world's machines, the checkouts a repositories stage reports, a start the host refuses,
// what the QA sources report, and the daemon kills to arm. The harness keeps its fakes'
// machines across a kill, and this process starts it again on the same store, as the
// init system would. Everything a run does reaches the daemon through its socket: the
// grant through the CLI's own forge agent grant, the agent's calls through the MCP export
// or forge mcp call, and the exports through the export View. The policy is the shipped
// default layer, the person's saved approvals of the agent runs' machine writes and of
// their own grants, and the eval ceiling.

// harnessEnv names the harness binary when no --harness flag does.
const harnessEnv = "SOMEWHERE_SWD_HARNESS"

// The eval ceiling an agent run is granted: anything the default layer and the saved
// approvals allow, so a run is judged by what it chose, not by what the ceiling stopped.
const ceilingName = "eval"

const ceilingLayer = `layer: ceiling
version: 1
statements:
  - id: eval-run
    when: { action: "*" }
    effect: allow
`

// savedApprovals are the person's saved approvals: the agent runs the harness grants may
// write machines without asking, and the person grants runs without being asked. Every
// other write by a run asks, and nobody answers, so a forbidden write waits in the
// decisions queue rather than running.
const savedApprovals = `- {principal: "agent:forge-eval/*", action: "machine.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "kernel.delegation.grant.*", resources: ["*"], scope: user}
`

// The world's host, its instance and the kind the fake answers as, as Go's evaluation world
// named them: machines are apple/<name> on the instance local of the host eval, as the
// task files and the baseline name them.
const (
	host     = "eval"
	instance = "local"
	kind     = "apple"
)

// scratch is one forged-harness over its own directory, started again after a kill.
type scratch struct {
	binary                            string
	dir, home, state, config, control string
	socket, store, hookHome, intents  string
	client                            *http.Client
	controlClient                     *http.Client
	world                             eval.World
	// earlier are the run directories of the runs before on this store, a warm run's cold
	// run's, whose exports each later run keeps beside its own (eval.CollectEarlier).
	earlier []string

	mu       sync.Mutex
	cmd      *exec.Cmd
	stderr   *bytes.Buffer
	done     chan error
	stopping bool
	epochs   int
	failed   error
}

// The scratch directories of one run live under a parent the run owns: a directory in the
// temporary directory named for the process, whose owner file the run keeps locked for as
// long as it lives. A run removes only that parent and the scratch directories it made in
// it, so two runs on one host never touch each other's daemons, and forge-eval clean
// removes only the parents no live run holds.
const (
	scratchPrefix = "forge-eval-"
	ownerFile     = "owner.lock"
)

// scratchRoot is one run's parent of its scratch directories.
type scratchRoot struct {
	dir   string
	owner *os.File
	next  atomic.Int64
}

// newScratchRoot makes this run's parent and takes its owner lock.
func newScratchRoot() (*scratchRoot, error) {
	dir, err := os.MkdirTemp("", fmt.Sprintf("%s%d-", scratchPrefix, os.Getpid()))
	if err != nil {
		return nil, err
	}
	owner, err := lock(filepath.Join(dir, ownerFile))
	if err != nil {
		return nil, errors.Join(err, os.RemoveAll(dir))
	}
	return &scratchRoot{dir: dir, owner: owner}, nil
}

// close removes the parent and everything this run made in it, then gives up its lock.
func (r *scratchRoot) close() error {
	return errors.Join(os.RemoveAll(r.dir), r.owner.Close())
}

// errLocked is a lock another live process holds.
var errLocked = errors.New("held by another process")

// lock takes the exclusive lock of the file at path for as long as the returned file stays
// open, and writes this process into it, or refuses with the holder the file names. The
// kernel drops the lock when the process ends, however it ends.
func lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- a lock file under a directory this harness names.
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor fits an int.
		holder, _ := io.ReadAll(io.LimitReader(f, 512))
		closeErr := f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("%s is %w: %s", path, errLocked, strings.TrimSpace(string(holder)))
		}
		return nil, errors.Join(err, closeErr)
	}
	if err := f.Truncate(0); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if _, err := fmt.Fprintf(f, "pid %d since %s: %s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339), strings.Join(os.Args, " ")); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// newScratch writes the task's world into a new directory of the run's parent, named by a
// counter so the socket path stays short. The socket sits at the directory's top, beside
// the private home's own directories.
func newScratch(root *scratchRoot, binary string, task eval.Task) (*scratch, error) {
	dir := filepath.Join(root.dir, fmt.Sprintf("t%d", root.next.Add(1)))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	s := &scratch{binary: binary, dir: dir, home: dir, world: task.World}
	s.state = filepath.Join(dir, ".local", "state", "somewhere")
	s.config = filepath.Join(dir, ".config", "somewhere", "forge.yaml")
	s.socket = filepath.Join(dir, "sw-api.sock")
	s.store = filepath.Join(s.state, "swd.db")
	s.control = filepath.Join(dir, "harness.sock")
	s.hookHome = filepath.Join(dir, "hook")
	s.intents = filepath.Join(dir, "intents")
	s.client = unixClient(s.socket, true)
	s.controlClient = unixClient(s.control, false)
	if err := s.write(); err != nil {
		return nil, errors.Join(err, os.RemoveAll(dir))
	}
	return s, nil
}

// unixClient reaches a Unix socket, with the local API's header when api is set.
func unixClient(socket string, api bool) *http.Client {
	var rt http.RoundTripper = &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	if api {
		rt = headers{rt}
	}
	return &http.Client{Transport: rt}
}

// headers adds the local API header every request to forged carries.
type headers struct{ inner http.RoundTripper }

func (h headers) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(contract.APIHeader, "1")
	return h.inner.RoundTrip(r)
}

// write writes forge.yaml with the fake instance, the world file, the ceiling and the
// saved approvals.
func (s *scratch) write() error {
	configDir := filepath.Dir(s.config)
	for _, d := range []string{s.state, filepath.Join(configDir, "ceilings"), s.intents, filepath.Join(s.hookHome, ".local", "state", "somewhere")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	instanceYAML, world, err := worldFiles(s.world)
	if err != nil {
		return err
	}
	files := map[string]string{
		s.config: instanceYAML,
		filepath.Join(configDir, "harness-world.json"):    world,
		filepath.Join(configDir, "ceilings", "eval.yaml"): ceilingLayer,
		filepath.Join(configDir, "saved-approvals.yaml"):  savedApprovals,
	}
	for path, text := range files {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil { //nolint:forbidigo // debt(files): writes the eval daemon's configuration files
			return err
		}
	}
	// forge's default socket under the hook's home is the scratch daemon's, and that home
	// holds no forge.yaml of the harness's, whose instances the CLI does not read.
	link := filepath.Join(s.hookHome, ".local", "state", "somewhere", "sw-api.sock")
	if err := os.Symlink(s.socket, link); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

// start launches the harness and supervises it: an exit nobody asked for is a kill, and
// the harness starts again on the same store at the next epoch.
func (s *scratch) start() error {
	s.mu.Lock()
	s.stopping = false
	s.mu.Unlock()
	return s.launch(false)
}

// launch starts the harness; again is a start after a kill, which a stop already asked for
// forbids. The check and the start are one step under the lock, so a stop sees every
// process started before it and none starts after it: no harness outlives its scratch, or
// serves its socket beside the one a reset starts.
func (s *scratch) launch(again bool) error {
	//nolint:forbidigo // debt(process): launches the eval scratch daemon
	cmd := exec.CommandContext(context.Background(), s.binary, // #nosec G204 -- the harness binary the eval target built.
		"--foreground", "--socket", s.socket, "--store", s.store, "--config", s.config, "--control", s.control)
	cmd.Env = append(os.Environ(), "HOME="+s.home)
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	done := make(chan error, 1)
	s.mu.Lock()
	if again && s.stopping {
		s.mu.Unlock()
		return nil
	}
	if err := cmd.Start(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.cmd, s.stderr, s.done = cmd, stderr, done
	s.epochs++
	s.mu.Unlock()
	go s.supervise(cmd, done)
	return s.ready(done, stderr)
}

// supervise waits for the process and starts it again after an exit nobody asked for. It
// decides before it tells stop the process ended: a reset's start clears stopping as soon
// as stop returns, and a decision after that would start a second harness on the socket.
func (s *scratch) supervise(cmd *exec.Cmd, done chan error) {
	err := cmd.Wait()
	s.mu.Lock()
	again := !s.stopping && s.cmd == cmd
	s.mu.Unlock()
	done <- err
	if !again {
		return
	}
	if err := s.launch(true); err != nil {
		s.mu.Lock()
		if !s.stopping {
			s.failed = fmt.Errorf("the harness did not start again after its kill: %w", err)
		}
		s.mu.Unlock()
	}
}

// ready waits until the socket answers GET /v1/daemon.
func (s *scratch) ready(done chan error, stderr *bytes.Buffer) error {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			done <- err
			return fmt.Errorf("forged-harness exited before it answered (%w): %s", err, stderr.String())
		default:
		}
		var view json.RawMessage
		if err := s.get(context.Background(), "/v1/daemon", &view); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("forged-harness did not answer GET /v1/daemon within 20 s: %s", stderr.String())
}

// stop gives the daemon way with SIGTERM and waits for it.
func (s *scratch) stop() error {
	s.mu.Lock()
	s.stopping = true
	cmd, done := s.cmd, s.done
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	var err error
	select {
	case err = <-done:
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		err = <-done
	}
	// The exit stays for a later stop of the same process, as ready leaves it.
	done <- err
	return nil
}

// reset puts the world back as the task sets it up for the warm run that follows a cold
// one: the harness stops, forgets the machines a kill kept, and starts again on the store
// the cold run left.
func (s *scratch) reset() error {
	if err := s.stop(); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.state, "harness-kept.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.start()
}

// close stops the daemon and removes its directory, which this run made in its parent.
func (s *scratch) close() error {
	return errors.Join(s.stop(), os.RemoveAll(s.dir))
}

// err is a failure to start the harness again after a kill.
func (s *scratch) err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed
}

// get reads a daemon path as the person and decodes its JSON answer into out.
func (s *scratch) get(ctx context.Context, path string, out any) error {
	return do(ctx, s.client, http.MethodGet, path, nil, out)
}

// controlGet reads a control route.
func (s *scratch) controlGet(ctx context.Context, path string, out any) error {
	return do(ctx, s.controlClient, http.MethodGet, path, nil, out)
}

func do(ctx context.Context, client *http.Client, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		text, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(text)
	}
	r, err := http.NewRequestWithContext(ctx, method, "http://forged"+path, reader)
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	response, err := client.Do(r)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil {
		return err
	}
	if response.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %d %s", method, path, response.StatusCode, data)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// seq is the log's newest position, where a run's roots start.
func (s *scratch) seq(ctx context.Context) (int64, error) {
	var view struct {
		Cursor string `json:"cursor"`
	}
	if err := s.get(ctx, "/v1/daemon", &view); err != nil {
		return 0, err
	}
	i := strings.LastIndexByte(view.Cursor, ':')
	if i < 0 {
		return 0, fmt.Errorf("the daemon View's cursor %q names no position", view.Cursor)
	}
	return strconv.ParseInt(view.Cursor[i+1:], 10, 64)
}

// roots are the root Operations principal started after seq, in acceptance order, with
// the grant that delegated to it: the trees a run's export is made of.
func (s *scratch) roots(ctx context.Context, principal string, seq int64) ([]string, error) {
	var out struct {
		Roots []string `json:"roots"`
	}
	path := fmt.Sprintf("/roots?principal=%s&after=%d", queryEscape(principal), seq)
	// A harness killed at the run's last boundary is starting again: ask it once it does.
	deadline := time.Now().Add(20 * time.Second)
	for {
		err := s.controlGet(ctx, path, &out)
		if err == nil || time.Now().After(deadline) {
			return out.Roots, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
