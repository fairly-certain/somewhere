// Package build runs the builds Forge launches inside a guest (frontend
// dependency install, MIS compile, service builds) under one contract: a
// kernel-enforced memory ceiling, a deadline, a per-machine lock, a recorded
// peak and a classified outcome. A build that cannot fit fails alone, with a
// reason, instead of taking the machine down.
package build

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Outcome classes. Each one has a different fix, so each gets its own hint.
const (
	ClassOK      = "ok"
	ClassOOM     = "oom"
	ClassTimeout = "timeout"
	ClassNetwork = "network"
	ClassEnv     = "environment"
	ClassCompile = "compile"
	ClassUnknown = "unknown"
	// ClassMissingJDK is a build that never started because the JDK it names is not
	// installed, and ClassDependency one that never started because a prerequisite it
	// needs failed, which BlockedBy names: both are recorded at preparation.
	ClassMissingJDK = "missing-jdk"
	ClassDependency = "dependency"
)

// DefaultTimeout bounds one build when the configuration sets none.
const DefaultTimeout = 30 * time.Minute

// Spec describes one build to run.
type Spec struct {
	// Name labels the build in records and hints: fe, mis, assessment.
	Name    string
	Command runner.Command
	// Timeout bounds the whole build; zero selects DefaultTimeout.
	Timeout time.Duration
	// CeilingMiB is the memory limit for the build's cgroup; zero means no
	// kernel limit (the build still gets a record).
	CeilingMiB int
	// StateDir is ~/.local/state/somewhere; records go under builds/<name>.
	StateDir string
	// HomeDir and Username identify the guest user the scoped build runs as.
	HomeDir  string
	Username string
	// Stdout and Stderr receive the build output alongside the saved log.
	Stdout, Stderr io.Writer
	// Offline marks a build that must not download, for the hint text.
	Offline bool
	// Slots is how many builds may run at once on this machine; zero means one.
	Slots int
	// Wait receives one line when the build waits for a slot or is admitted.
	Wait io.Writer
	// NoWait fails instead of waiting for a slot.
	NoWait bool
	// RetryNetwork reruns the build once when it failed to reach a registry
	// or repository; an OOM or compile failure is never retried, since the
	// result would be the same.
	RetryNetwork bool
}

// Record is what one build left behind.
type Record struct {
	Name      string `json:"name" yaml:"name"`
	Class     string `json:"class" yaml:"class"`
	ExitCode  int    `json:"exit_code" yaml:"exit_code"`
	Started   string `json:"started" yaml:"started"`
	Elapsed   string `json:"elapsed" yaml:"elapsed"`
	PeakMiB   int    `json:"peak_mib,omitempty" yaml:"peak_mib,omitempty"`
	LimitMiB  int    `json:"limit_mib,omitempty" yaml:"limit_mib,omitempty"`
	OOMKills  int    `json:"oom_kills,omitempty" yaml:"oom_kills,omitempty"`
	Enforced  bool   `json:"enforced" yaml:"enforced"`
	Log       string `json:"log,omitempty" yaml:"log,omitempty"`
	Reason    string `json:"reason,omitempty" yaml:"reason,omitempty"`
	Hint      string `json:"hint,omitempty" yaml:"hint,omitempty"`
	WaitedFor string `json:"waited_for,omitempty" yaml:"waited_for,omitempty"`
	Retried   bool   `json:"retried,omitempty" yaml:"retried,omitempty"`
	Unmanaged string `json:"unmanaged,omitempty" yaml:"unmanaged,omitempty"`
	// Command and Dir are the build's argv and working directory; its
	// environment is never recorded, since it can carry credentials.
	Command []string `json:"command,omitempty" yaml:"command,omitempty"`
	Dir     string   `json:"dir,omitempty" yaml:"dir,omitempty"`
	// Invocation is the Forge command line that started the build, such as
	// forge stack mis-run or forge stack build mis.
	Invocation []string `json:"invocation,omitempty" yaml:"invocation,omitempty"`
	// BlockedBy names the prerequisite whose failure kept this build from starting.
	BlockedBy  string `json:"blocked_by,omitempty" yaml:"blocked_by,omitempty"`
	ScopeUnit  string `json:"-" yaml:"-"`
	statsPath  string
	statsRead  bool
	logFile    *os.File
	cancelled  bool
	deadlineAt time.Time
}

// Runner executes builds. Tests replace Enforce and Now.
type Runner struct {
	Commands runner.Runner
	// Enforce reports whether the host can put a build in a memory-limited
	// scope (sudo -n and systemd-run present). Nil probes once per process.
	Enforce func() bool
	Now     func() time.Time
}

// Run executes spec and returns its record. The error is the build's own
// failure, already wrapped with the class and hint; the record is complete
// either way. A network failure is retried once when the spec asks for it.
func (r Runner) Run(ctx context.Context, spec Spec) (Record, error) {
	record, err := r.runOnce(ctx, spec)
	if err != nil && spec.RetryNetwork && record.Class == ClassNetwork && ctx.Err() == nil {
		if spec.Wait != nil {
			_, _ = fmt.Fprintf(spec.Wait, "forge build: %s could not reach a registry; retrying once\n", spec.Name)
		}
		retried, retryErr := r.runOnce(ctx, spec)
		retried.Retried = true
		return retried, retryErr
	}
	return record, err
}

func (r Runner) runOnce(ctx context.Context, spec Spec) (Record, error) {
	now := r.now()
	record := Record{Name: spec.Name, Started: now.UTC().Format(time.RFC3339), LimitMiB: spec.CeilingMiB,
		Command: append([]string{spec.Command.Name}, spec.Command.Args...), Dir: spec.Command.Dir, Invocation: invocation()}
	lease, waited, err := acquire(ctx, spec)
	if err != nil {
		// No compiler ran, and the record still says why.
		record.Class, record.Reason = ClassUnknown, err.Error()
		_ = record.save(spec)
		return record, err
	}
	defer lease.close()
	if waited >= 250*time.Millisecond {
		record.WaitedFor = max(waited.Round(time.Second), time.Second).String()
	}
	record.Unmanaged = unmanagedSummary(ctx, r.Commands)
	if record.Unmanaged != "" && spec.Wait != nil {
		_, _ = fmt.Fprintf(spec.Wait, "forge build: unmanaged build processes also use this machine: %s\n", record.Unmanaged)
	}
	command, err := r.prepare(spec, &record)
	if err != nil {
		record.Class, record.Reason = ClassUnknown, err.Error()
		_ = record.save(spec)
		return record, err
	}
	// Standard input survives sudo's descriptor filtering. The stats wrapper
	// retains this lock descriptor and restores null input for the build tool.
	command.Stdin = lease.file
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	buildCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	record.deadlineAt = r.now().Add(timeout)
	result, runErr := r.Commands.Run(buildCtx, command)
	if record.logFile != nil {
		_ = record.logFile.Close()
	}
	if buildCtx.Err() != nil && record.ScopeUnit != "" {
		// The deadline killed what it could reach; the scope stops the rest.
		_, _ = r.Commands.Run(context.WithoutCancel(ctx), runner.Command{Name: "sudo", Args: []string{"-n", "systemctl", "stop", record.ScopeUnit}, DiscardOutput: true})
	}
	record.Elapsed = r.now().Sub(now).Truncate(time.Second).String()
	record.ExitCode = result.ExitCode
	record.cancelled = errors.Is(buildCtx.Err(), context.DeadlineExceeded)
	readStats(&record)
	// Output went to the log (and the caller's writers), so the log's tail is
	// what the classifier reads.
	classify(&record, runErr, logTail(record.Log), spec)
	_ = record.save(spec)
	if runErr == nil && record.Class == ClassOK {
		return record, nil
	}
	return record, record.Error(spec)
}

// Prepared records a build that failed before its compiler started: a missing JDK, a
// failed prerequisite or a preparation write. The record has the class, reason and hint,
// the command it would have run, no log, and its error is the build's typed error.
func (r Runner) Prepared(spec Spec, class, reason, hint, blockedBy string) (Record, error) {
	record := Record{Name: spec.Name, Class: class, ExitCode: -1, Started: r.now().UTC().Format(time.RFC3339), LimitMiB: spec.CeilingMiB,
		Reason: reason, Hint: hint, BlockedBy: blockedBy, Command: append([]string{spec.Command.Name}, spec.Command.Args...),
		Dir: spec.Command.Dir, Invocation: invocation()}
	if err := os.MkdirAll(filepath.Join(spec.StateDir, "builds", spec.Name), 0o700); err == nil {
		_ = record.save(spec)
	}
	return record, record.Error(spec)
}

func (r Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// prepare builds the command to execute: the user's command wrapped in a
// stats-recording shell, inside a memory-limited scope when the host allows.
func (r Runner) prepare(spec Spec, record *Record) (runner.Command, error) {
	directory := filepath.Join(spec.StateDir, "builds", spec.Name)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return runner.Command{}, fmt.Errorf("cannot create the build record directory: %w", err)
	}
	stamp := r.now().UTC().Format("20060102T150405Z")
	record.Log = filepath.Join(directory, stamp+".log")
	logFile, err := os.OpenFile(record.Log, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return runner.Command{}, fmt.Errorf("cannot create the build log: %w", err)
	}
	record.logFile = logFile
	record.statsPath = filepath.Join(directory, stamp+".stats")
	stdout, stderr := io.Writer(logFile), io.Writer(logFile)
	if spec.Stdout != nil {
		stdout = io.MultiWriter(spec.Stdout, logFile)
	}
	if spec.Stderr != nil {
		stderr = io.MultiWriter(spec.Stderr, logFile)
	}
	inner := spec.Command
	if spec.CeilingMiB > 0 && r.enforce() {
		record.Enforced = true
		record.ScopeUnit = "forge-build-" + spec.Name + "-" + nonce() + ".scope"
	}
	// The wrapper reads its own cgroup's peak and OOM count after the build
	// exits, while the scope still exists.
	wrapped := []string{"-c", statsScript, "forge-build", record.statsPath, record.ScopeUnit, inner.Name}
	wrapped = append(wrapped, inner.Args...)
	command := runner.Command{Name: "/bin/sh", Args: wrapped, Dir: inner.Dir, Env: inner.Env, PublicEnv: inner.PublicEnv, Stdout: stdout, Stderr: stderr}
	if record.Enforced {
		bounded := spec
		if bounded.Timeout <= 0 {
			bounded.Timeout = DefaultTimeout
		}
		command = scopedCommand(bounded, command, record.ScopeUnit, true)
	}
	return command, nil
}

// Scoped wraps command in a transient systemd scope with a memory ceiling,
// for long-running services that want the same protection as builds.
func Scoped(spec Spec, command runner.Command, unit string) runner.Command {
	return scopedCommand(spec, command, unit, false)
}

// CanEnforce reports whether this guest can run memory-limited scopes.
func CanEnforce() bool { return canEnforce() }

// scoped wraps command in a transient systemd scope with a memory ceiling. The
// scope is created through sudo because container and VM execs have no user
// session bus; the command itself runs as the guest user with its own
// environment, since sudo resets it.
func scopedCommand(spec Spec, command runner.Command, unit string, protectReporter bool) runner.Command {
	username := spec.Username
	if username == "" {
		if current, err := user.Current(); err == nil {
			username = current.Username
		}
	}
	home := spec.HomeDir
	if home == "" {
		home = filepath.Join("/home", username)
	}
	// --uid alone selects the user's primary group; naming the group after
	// the user broke on machines whose users belong to staff.
	// Keep the stats wrapper alive after a worker OOM, regardless of the
	// manager's default policy. The scope remains memory-limited and timed.
	args := []string{"-n"}
	if protectReporter {
		// Set the inherited score while privileged, before systemd-run drops UID.
		// The build child resets itself; only the reporting shell stays protected.
		args = append(args, "choom", "--adjust", "-1000", "--")
	}
	args = append(args, "systemd-run", "--scope", "--quiet", "--collect")
	if literalArguments() {
		args = append(args, "--expand-environment=no")
	}
	args = append(args, "--uid="+username,
		"--unit="+strings.TrimSuffix(unit, ".scope"),
		"-p", "MemoryMax="+strconv.Itoa(spec.CeilingMiB)+"M", "-p", "MemorySwapMax=0", "-p", "OOMPolicy=continue")
	if spec.Timeout > 0 {
		args = append(args, "-p", "RuntimeMaxSec="+strconv.FormatFloat(spec.Timeout.Seconds(), 'f', -1, 64)+"s")
	}
	args = append(args, "--", "/usr/bin/env")
	if command.Dir != "" {
		args = append(args, "-C", command.Dir)
	}
	env := map[string]string{"HOME": home, "USER": username, "LOGNAME": username, "PATH": os.Getenv("PATH")}
	for _, key := range []string{"LANG", "LC_ALL", "TERM"} {
		if value, ok := os.LookupEnv(key); ok {
			env[key] = value
		}
	}
	maps.Copy(env, command.Env)
	for _, key := range slices.Sorted(maps.Keys(env)) {
		args = append(args, key+"="+env[key])
	}
	args = append(args, command.Name)
	args = append(args, command.Args...)
	public := map[string]bool{}
	for key := range env {
		public[key] = true
	}
	return runner.Command{Name: "sudo", Args: args, Stdout: command.Stdout, Stderr: command.Stderr, PublicEnv: public}
}

// literalArguments reports whether systemd-run takes --expand-environment, added in
// systemd 254. From systemd 259 scopes expand ${...} in their arguments by default,
// which emptied the stats script's ${cg##*/} and failed every enforced build.
var literalArguments = sync.OnceValue(func() bool {
	help, err := exec.Command("systemd-run", "--help").Output() //nolint:forbidigo // debt(process): reads systemd-run --help once
	return err == nil && bytes.Contains(help, []byte("--expand-environment"))
})

func (r Runner) enforce() bool {
	if r.Enforce != nil {
		return r.Enforce()
	}
	return canEnforce()
}

const statsScript = `stats="$1"; scope="$2"; shift 2
exec 3<&0
exec 0</dev/null
cg=$(cut -d: -f3 /proc/self/cgroup 2>/dev/null | head -n 1)
if [ -n "$scope" ] && [ "${cg##*/}" != "$scope" ]; then
  echo 'forge build: scoped process identity does not match' >&2
  exit 125
fi
if [ -n "$scope" ]; then
  # Keep the reporter alive even if several workers are OOM-killed before
  # their memory is reclaimed. Reset the workload's score before exec.
  /bin/sh -c 'printf "%s\n" 0 > /proc/self/oom_score_adj || exit 125
exec "$@"' forge-build-work "$@"
else
  "$@"
fi
rc=$?
if [ -n "$scope" ]; then
  # A tool can exit before its workers. Retain the lease for the whole scope.
  while :; do
    busy=false
    while read -r pid; do
      [ "$pid" = "$$" ] || busy=true
    done < "/sys/fs/cgroup$cg/cgroup.procs"
    [ "$busy" = false ] && break
    sleep 0.1
  done
fi
{ echo "exit $rc"
  [ -n "$cg" ] && [ -r "/sys/fs/cgroup$cg/memory.peak" ] && echo "peak $(cat "/sys/fs/cgroup$cg/memory.peak")"
  [ -n "$cg" ] && [ -r "/sys/fs/cgroup$cg/memory.events" ] && grep -E '^oom_kill ' "/sys/fs/cgroup$cg/memory.events"
} > "$stats" 2>/dev/null
exit $rc`

// readStats parses the wrapper's stats file and removes it.
func readStats(record *Record) {
	if record.statsPath == "" {
		return
	}
	data, err := os.ReadFile(record.statsPath)
	_ = os.Remove(record.statsPath)
	if err != nil {
		return
	}
	record.statsRead = true
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		value, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "peak":
			record.PeakMiB = int(value / (1024 * 1024))
		case "oom_kill":
			record.OOMKills = int(value)
		case "exit":
			if record.ExitCode == 0 || record.ExitCode == -1 {
				record.ExitCode = int(value)
			}
		}
	}
}

func nonce() string {
	var buffer [4]byte
	_, _ = rand.Read(buffer[:])
	return hex.EncodeToString(buffer[:])
}

// logTail returns the last 64 KiB of the build log.
func logTail(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return ""
	}
	offset := max(info.Size()-64<<10, 0)
	buffer := make([]byte, info.Size()-offset)
	n, _ := file.ReadAt(buffer, offset)
	return string(buffer[:n])
}

// invocation is this process's command line with the executable's directory
// dropped, so records read "forge stack build mis".
func invocation() []string {
	if len(os.Args) == 0 {
		return nil
	}
	return append([]string{filepath.Base(os.Args[0])}, os.Args[1:]...)
}
