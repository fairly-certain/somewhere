package gates_test

// How the live Firecracker gates share the host's runtime (quality-loop.md, Q2, "The check
// tiers"). Each scenario of the kill and track D gates has a disposable machine of its own,
// so the gates, and the scenarios of one gate, run at once:
//
//   - Every Firecracker gate holds firecrackerLiveLock shared, and each machine's own lock
//     exclusively, so two runs that use one machine wait for each other and runs on other
//     machines do not. live-firecracker-runtime-kill kills the runtime itself, so it holds
//     firecrackerLiveLock exclusively: it waits for every other Firecracker gate to end, and
//     they wait for it. Every gate takes the shared lock before its machines' locks, so no
//     two runs wait on each other in a circle.
//   - The kill and track D gates carry over each scenario that passed with the same harness,
//     gate test binary, installed forge CLI and installed runtime (live_run_test.go), unless
//     SOMEWHERE_FIRECRACKER_KILL_FRESH=1.
//   - Up to SOMEWHERE_FIRECRACKER_KILL_PARALLEL scenarios run at once, the longest first. The
//     default is what this host carries: memory and disk for each scenario's machine and its
//     copy, and the runtime's rule that a new machine needs its data plus 64 GiB free.
//   - A gate watches the other gates' machine locks while it runs. Timings measured beside
//     another gate do not reach the scorecard.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

// firecrackerLiveLock is the lock every live Firecracker gate holds for its whole run: shared
// by the gates that each use machines of their own, exclusive by the runtime-kill gate.
var firecrackerLiveLock = filepath.Join(os.TempDir(), "forge-firecracker-live-gate.lock")

// machineLockPrefix and machineLockSuffix frame a machine's own lock file name.
const (
	machineLockPrefix = "forge-firecracker-live-machine-"
	machineLockSuffix = ".lock"
)

// machineLock is the lock a run holds exclusively while it uses machine, in dir.
func machineLock(dir, machine string) string {
	return filepath.Join(dir, machineLockPrefix+machine+machineLockSuffix)
}

// acquire takes the lock at path in mode how (syscall.LOCK_SH or LOCK_EX), calling waiting
// once if another holder makes it wait, and answers its release. The kernel drops the lock
// if the process dies.
func acquire(path string, how int, waiting func()) (func(), error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- a fixed name in the system temporary directory.
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), how|syscall.LOCK_NB); err != nil {
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = file.Close()
			return nil, err
		}
		waiting()
		if err := syscall.Flock(int(file.Fd()), how); err != nil {
			_ = file.Close()
			return nil, err
		}
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}

// holdLock takes the lock at path in mode how for the rest of t, waiting while another run
// holds it in a mode that excludes this one.
func holdLock(t *testing.T, path string, how int) {
	t.Helper()
	mode := map[int]string{syscall.LOCK_SH: "shared", syscall.LOCK_EX: "exclusive"}[how]
	release, err := acquire(path, how, func() {
		t.Logf("another live gate holds %s: waiting for it to end before this run takes it %s", path, mode)
	})
	if err != nil {
		t.Fatalf("the live gate's lock %s: %v", path, err)
	}
	t.Cleanup(release)
}

// lockFirecrackerGate is an ordinary Firecracker gate's hold: shared, so the gates on other
// machines run beside it, and the runtime-kill gate waits for it.
func lockFirecrackerGate(t *testing.T) {
	t.Helper()
	holdLock(t, firecrackerLiveLock, syscall.LOCK_SH)
}

// lockFirecrackerRuntime is the runtime-kill gate's hold: exclusive, as it kills the runtime
// every other gate's machines run on.
func lockFirecrackerRuntime(t *testing.T) {
	t.Helper()
	holdLock(t, firecrackerLiveLock, syscall.LOCK_EX)
}

// lockFirecrackerMachine holds machine's own lock for the rest of t: a second run that uses
// the same machine waits. Take it after the gate's hold.
func lockFirecrackerMachine(t *testing.T, machine string) {
	t.Helper()
	ours(t, machine)
	holdLock(t, machineLock(os.TempDir(), machine), syscall.LOCK_EX)
}

// besideWatch notes the other Firecracker gates' machines in use while a gate runs: a
// machine whose lock another run holds.
type besideWatch struct {
	dir  string
	mine map[string]bool
	mu   sync.Mutex
	seen map[string]bool
}

func newBesideWatch(dir string, mine []string) *besideWatch {
	w := &besideWatch{dir: dir, mine: map[string]bool{}, seen: map[string]bool{}}
	for _, m := range mine {
		w.mine[m] = true
	}
	return w
}

// probe looks once at every machine lock in the folder that is not the gate's own, and notes
// each one another run holds. It takes each lock shared for an instant only, so it never
// keeps a run waiting longer than that.
func (w *besideWatch) probe() {
	paths, _ := filepath.Glob(filepath.Join(w.dir, machineLockPrefix+"*"+machineLockSuffix))
	for _, path := range paths {
		machine := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), machineLockPrefix), machineLockSuffix)
		if w.mine[machine] {
			continue
		}
		file, err := os.Open(path) // #nosec G304 -- a gate's lock file in the system temporary directory.
		if err != nil {
			continue
		}
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
			w.mu.Lock()
			w.seen[machine] = true
			w.mu.Unlock()
		} else if err == nil {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		}
		_ = file.Close()
	}
}

// names is every other gate's machine seen in use, sorted.
func (w *besideWatch) names() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for m := range w.seen {
		out = append(out, "a gate on "+m)
	}
	sort.Strings(out)
	return out
}

// watchBeside probes every five seconds until t ends, and once more as it ends.
func watchBeside(t *testing.T, mine []string) *besideWatch {
	t.Helper()
	w := newBesideWatch(os.TempDir(), mine)
	w.probe()
	done := make(chan struct{})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-done:
				return
			case <-time.After(5 * time.Second):
				w.probe()
			}
		}
	}()
	t.Cleanup(func() {
		close(done)
		<-ended
	})
	return w
}

// fcStatus is the part of the runtime's GET /v1/status that names what it is.
type fcStatus struct {
	Protocol       int    `json:"protocol"`
	RegistrySchema int    `json:"registry_schema"`
	RegistryID     string `json:"registry_id"`
}

// pinnedRuntime is the root-owned copy the runtime's unit runs, pinned by its SHA-256
// (cli/internal/assets/host/install-runtime-linux.sh), as systemctl show prints ExecStart.
var pinnedRuntime = regexp.MustCompile(`path=\S*/runtime/([0-9a-f]{64})/(?:somewhere|sw-machined)\b`)

// runtimeIdentity is the installed runtime as a pass record keys it: its pinned binary's
// digest from the unit's ExecStart, and its protocol, registry schema and registry from its
// status. A runtime installed again from other code has another digest; one whose registry
// was made again has another registry.
func runtimeIdentity(status fcStatus, execStart string) (string, error) {
	match := pinnedRuntime.FindStringSubmatch(execStart)
	if match == nil {
		return "", fmt.Errorf("sw-machined.service runs no pinned runtime binary: ExecStart is %q", strings.TrimSpace(execStart))
	}
	if status.Protocol == 0 || status.RegistrySchema == 0 || status.RegistryID == "" {
		return "", fmt.Errorf("the runtime's status names no protocol, registry schema or registry: %+v", status)
	}
	return fmt.Sprintf("binary sha256 %s, protocol %d, registry schema %d, registry %s", match[1], status.Protocol, status.RegistrySchema, status.RegistryID), nil
}

// identity reads the installed runtime's identity, read only: its status and its unit.
func (r fcRuntime) identity(t *testing.T) (string, error) {
	t.Helper()
	var status fcStatus
	r.get(t, "/v1/status", &status)
	out, err := exec.Command("systemctl", "show", "-p", "ExecStart", "--value", "sw-machined.service").Output()
	if err != nil {
		return "", fmt.Errorf("systemctl show sw-machined.service: %w", err)
	}
	return runtimeIdentity(status, string(out))
}

// fcScenarioMemory is the memory one Firecracker scenario takes: its machine's 2 GiB, a fork
// row's copy of 2 GiB, and its test daemon with room to spare.
const fcScenarioMemory = 2*o6Memory<<20 + 512<<20

// fcScenarioDisk is the disk one scenario may take: its machine, a copy and their captures,
// all ZFS clones of the published base that grow by what the rows write. Not yet measured.
const fcScenarioDisk = 32 << 30

// fcNewMachineHeadroom is the runtime's rule that a new machine needs its data plus this much
// free on the runtime's file system (cli/internal/machined/disks_native.go).
const fcNewMachineHeadroom = 64 << 30

// fcWidth is the Firecracker kill and track D gates' width rule. Track D has four scenarios.
var fcWidth = widthRule{env: "SOMEWHERE_FIRECRACKER_KILL_PARALLEL", memory: fcScenarioMemory, disk: fcScenarioDisk, headroom: fcNewMachineHeadroom, most: 4}

// fcRuntimeState is the folder the runtime keeps its state and disks under.
const fcRuntimeState = "/var/lib/sw-machined"

// diskFree is the space free to an unprivileged writer on the file system holding path, or on
// / when path cannot be read, or zero.
func diskFree(path string) uint64 {
	for _, p := range []string{path, "/"} {
		var s syscall.Statfs_t
		if syscall.Statfs(p, &s) == nil {
			return s.Bavail * uint64(s.Bsize) // #nosec G115 -- a block size is positive.
		}
	}
	return 0
}

// fcKillNames is every scenario name the Firecracker kill and track D gates have: the names
// SOMEWHERE_FIRECRACKER_KILL_ONLY may give, which it shares between them.
func fcKillNames() []string {
	var out []string
	for _, s := range fcScenarios {
		out = append(out, s.name)
	}
	for _, s := range tdScenarios {
		out = append(out, s.name)
	}
	return out
}

// chooseNamed is the scenarios of all that only names, in the gate's order, or every one
// when only is empty. A name in known that this gate does not have is left to the gate that
// has it; a name in neither is refused.
func chooseNamed[S any](only string, all []S, name func(S) string, known []string) ([]S, error) {
	if only == "" {
		return all, nil
	}
	named := map[string]bool{}
	for _, n := range strings.Split(only, ",") {
		if n = strings.TrimSpace(n); n != "" {
			named[n] = true
		}
	}
	var unknown []string
	for n := range named {
		if !slices.Contains(known, n) {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("SOMEWHERE_FIRECRACKER_KILL_ONLY names %v, which no Firecracker kill scenario is", unknown)
	}
	var out []S
	for _, s := range all {
		if named[name(s)] {
			out = append(out, s)
		}
	}
	return out, nil
}

// planFirecrackerRun chooses the gate's scenarios, keys each by what this run tests, decides
// which it carries over and how many run at once, watches for other gates beside it, and
// says so before any runs. machine names each scenario's machine; mode names a setting that
// changes a scenario's rows, or is empty.
func planFirecrackerRun[S any](t *testing.T, r fcRuntime, gate liveGate, all []S, name func(S) string, machine, mode func(string) string) killPlan[S] {
	t.Helper()
	chosen, err := chooseNamed(os.Getenv("SOMEWHERE_FIRECRACKER_KILL_ONLY"), all, name, fcKillNames())
	if err != nil {
		t.Fatal(err)
	}
	parallel, why, err := fcWidth.width(os.Getenv(fcWidth.env), runtime.NumCPU(), memAvailable(), diskFree(fcRuntimeState))
	if err != nil {
		t.Fatal(err)
	}
	var tested killPassKey
	digestsOf(t, map[*string]string{
		&tested.Harness: os.Getenv("SOMEWHERE_SWD_HARNESS"),
		&tested.Gate:    executable(t),
		&tested.CLI:     installedForge(),
	})
	passes := os.Getenv(gate.passesEnv)
	identity, err := r.identity(t)
	if err != nil {
		// Without the runtime's identity a pass cannot say what it tested, so none is read
		// or kept.
		t.Logf("the runtime's identity: %v; no pass record is read or kept", err)
		passes = ""
	}
	tested.Runtime = identity
	plan := newKillPlan(gate, chosen, name, func(n string) killPassKey {
		key := tested
		key.Mode = mode(n)
		return key
	}, passes, os.Getenv(gate.freshEnv) == "1")
	if err != nil {
		for i := range plan.scenarios {
			plan.scenarios[i].why = "runs now: the runtime's identity cannot be read, so no pass record is read or kept"
		}
	}
	plan.parallel, plan.why = parallel, why
	var mine []string
	for _, s := range all {
		mine = append(mine, machine(name(s)))
	}
	plan.beside = watchBeside(t, mine).names
	plan.announce()
	return plan
}

// startFirecrackerScenario sets up scenario p on a machine of its own: it takes the machine's
// lock, makes the machine through the installed CLI and owns its removal, starts the
// scenario's test daemon with options and adopts the machine. The scenario's rows land in
// result however it ends. Once the machine is removed, which runs after every other cleanup
// of the scenario, a scenario that finished with every row passed and its machine gone writes
// its pass record.
func startFirecrackerScenario[S any](t *testing.T, stop *liveStop, r fcRuntime, plan killPlan[S], p killPlanned[S], result *killResult, machine string, options gates.Options, metric string) *fcDriver {
	t.Helper()
	stop.check()
	result.started = true
	if plan.passes != "" {
		// A scenario that runs again stands on its new rows alone.
		if err := forgetPass(plan.passes, p.name); err != nil {
			t.Fatalf("the pass record of %s: %v", p.name, err)
		}
	}
	var d *fcDriver
	// Registered first, so it runs last.
	t.Cleanup(func() {
		if d == nil {
			return
		}
		result.rows, result.notes = d.rows, d.readNotes(d.others)
		if result.complete {
			plan.keepPass(t, p, d.rows, result.notes)
		}
	})
	// The scenario's retried reads are its own, written beside its own rows.
	r = r.scenario()
	lockFirecrackerMachine(t, machine)
	r.make(t, machine)
	made, _ := r.observed(t, machine)
	stop.own(machine+" on the Firecracker runtime", func() bool { return r.remove(t, machine) })
	before := r.others(t, made.Machine.ID)
	h := gates.Start(t, options)
	t.Cleanup(func() {
		if t.Failed() {
			h.Keep()
		}
	})
	d = &fcDriver{
		killDriver: &killDriver{t: t, h: h, schemas: map[string]string{}, metric: metric, stop: stop},
		runtime:    r, machine: machine, id: made.Machine.ID, before: before,
	}
	d.adopt()
	return d
}

// finish judges what the scenario did to every other machine, the last of its rows' checks,
// and marks it complete.
func (d *fcDriver) finish(result *killResult) {
	requests := map[string]bool{}
	for _, op := range d.sent {
		requests[startRequestID(op)] = true
	}
	d.compare(d.before, d.runtime.others(d.t, d.id), requests)
	result.complete = true
}
