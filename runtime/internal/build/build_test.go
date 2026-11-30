package build

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// scriptRunner really executes commands through the exec runner, except ps,
// which answers with the given rows, so the record reflects real exits.
type scriptRunner struct {
	runner.ExecRunner
	ps string
}

func (r scriptRunner) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	if command.Name == "ps" {
		return runner.Result{Stdout: []byte(r.ps)}, nil
	}
	return r.ExecRunner.Run(ctx, command)
}

func testRunner(ps string) Runner {
	return Runner{Commands: scriptRunner{ps: ps}, Enforce: func() bool { return false }}
}

func spec(t *testing.T, name string, command runner.Command) Spec {
	t.Helper()
	return Spec{Name: name, Command: command, StateDir: t.TempDir(), HomeDir: t.TempDir(), Username: "dev", Timeout: 10 * time.Second}
}

// TestRunRecordsAndClassifiesEachOutcome: ok, compile, network, timeout and
// an OOM-looking exit each get their class, reason and hint, and a record
// plus a log land in the state directory.
func TestRunRecordsAndClassifiesEachOutcome(t *testing.T) {
	cases := []struct {
		name    string
		command runner.Command
		timeout time.Duration
		class   string
		code    string
	}{
		{"ok", runner.Command{Name: "sh", Args: []string{"-c", "echo built"}}, 0, ClassOK, ""},
		{"noninteractive-input", runner.Command{Name: "sh", Args: []string{"-c", `test -z "$(cat)" && echo built`}}, 0, ClassOK, ""},
		{"compile", runner.Command{Name: "sh", Args: []string{"-c", "echo 'error: cannot find symbol' >&2; exit 1"}}, 0, ClassCompile, "SW_BUILD_FAILED"},
		{"lock state", runner.Command{Name: "sh", Args: []string{"-c", "echo \"Could not resolve all files: Did not resolve javax.validation which is part of the dependency lock state\" >&2; exit 1"}}, 0, ClassCompile, "SW_BUILD_FAILED"},
		{"network", runner.Command{Name: "sh", Args: []string{"-c", "echo 'Could not GET https://plugins.gradle.org/x' >&2; exit 1"}}, 0, ClassNetwork, "SW_BUILD_NETWORK"},
		{"java-missing", runner.Command{Name: "sh", Args: []string{"-c", "echo \"ERROR: JAVA_HOME is not set and no 'java' command could be found in your PATH.\" >&2; exit 1"}}, 0, ClassEnv, "SOMEWHERE_BUILD_ENVIRONMENT"},
		{"tool-missing", runner.Command{Name: "sh", Args: []string{"-c", "echo 'bash: line 1: pnpm: command not found' >&2; exit 127"}}, 0, ClassEnv, "SOMEWHERE_BUILD_ENVIRONMENT"},
		{"oom", runner.Command{Name: "sh", Args: []string{"-c", "kill -9 $$"}}, 0, ClassOOM, "SW_BUILD_OOM"},
		{"timeout", runner.Command{Name: "sh", Args: []string{"-c", "sleep 5"}}, 300 * time.Millisecond, ClassTimeout, "SOMEWHERE_BUILD_TIMEOUT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			s := spec(t, tc.name, tc.command)
			s.Stdout, s.Stderr = &out, &out
			if tc.timeout > 0 {
				s.Timeout = tc.timeout
			}
			record, err := testRunner("").Run(context.Background(), s)
			if record.Class != tc.class {
				t.Fatalf("class=%s record=%+v err=%v", record.Class, record, err)
			}
			if (tc.class == ClassOK) != (err == nil) {
				t.Fatalf("err=%v for class %s", err, tc.class)
			}
			if err != nil && (!strings.Contains(err.Error(), tc.code) || record.Hint == "" || record.Reason == "") {
				t.Fatalf("err=%v record=%+v", err, record)
			}
			data, readErr := os.ReadFile(record.Log)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if tc.class == ClassOK && (!strings.Contains(string(data), "built") || !strings.Contains(out.String(), "built")) {
				t.Fatalf("log=%q out=%q", data, out.String())
			}
			latest, err := ReadLatest(s.StateDir)
			if err != nil || latest[tc.name].Class != tc.class {
				t.Fatalf("latest=%v err=%v", latest, err)
			}
			// The saved record names what ran and which Forge command started it.
			if saved := latest[tc.name]; len(saved.Command) < 2 || saved.Command[0] != "sh" || saved.Command[1] != "-c" || len(saved.Invocation) == 0 {
				t.Fatalf("command=%q invocation=%q", saved.Command, saved.Invocation)
			}
			records, _ := filepath.Glob(filepath.Join(s.StateDir, "builds", tc.name, "*.json"))
			if len(records) != 1 {
				t.Fatalf("records=%v", records)
			}
			if _, err := os.Stat(strings.TrimSuffix(record.Log, ".log") + ".stats"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("the stats file was left behind")
			}
		})
	}
}

// TestRunKeepsTenRecordsPerName: old records and logs are pruned.
func TestRunKeepsTenRecordsPerName(t *testing.T) {
	s := spec(t, "fe", runner.Command{Name: "true"})
	now := time.Date(2026, 10, 12, 10, 0, 0, 0, time.UTC)
	r := testRunner("")
	r.Now = func() time.Time { now = now.Add(time.Second); return now }
	for range 12 {
		if _, err := r.Run(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
	records, _ := filepath.Glob(filepath.Join(s.StateDir, "builds", "fe", "*.json"))
	logs, _ := filepath.Glob(filepath.Join(s.StateDir, "builds", "fe", "*.log"))
	if len(records) != 10 || len(logs) != 10 {
		t.Fatalf("records=%d logs=%d", len(records), len(logs))
	}
}

// TestBuildsOnOneMachineRunOneAtATime: the second build waits for the slot,
// says what it waited for, and records the wait.
func TestBuildsOnOneMachineRunOneAtATime(t *testing.T) {
	state := t.TempDir()
	marker := filepath.Join(state, "running")
	var wg sync.WaitGroup
	results := make([]Record, 2)
	var waits bytes.Buffer
	var mu sync.Mutex
	for index := range 2 {
		wg.Go(func() {
			s := Spec{Name: []string{"mis", "fe"}[index], StateDir: state, HomeDir: state, Username: "dev", Timeout: 10 * time.Second,
				Command: runner.Command{Name: "sh", Args: []string{"-c", `test ! -e "$1" || exit 42; touch "$1"; sleep 0.5; rm "$1"`, "overlap", marker}}}
			mu.Lock()
			s.Wait = &waits
			mu.Unlock()
			record, _ := testRunner("").Run(context.Background(), s)
			results[index] = record
		})
	}
	wg.Wait()
	for _, record := range results {
		if record.Class != ClassOK {
			t.Fatalf("a build saw the other running: %+v", record)
		}
	}
	if results[0].WaitedFor == "" && results[1].WaitedFor == "" {
		t.Fatal("neither build waited")
	}
	if !strings.Contains(waits.String(), "waiting for") {
		t.Fatalf("waits=%q", waits.String())
	}
	s := Spec{Name: "x", StateDir: state, Command: runner.Command{Name: "true"}, NoWait: true}
	lease, _, err := acquire(context.Background(), Spec{Name: "holder", StateDir: state, Command: runner.Command{Name: "true"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testRunner("").Run(context.Background(), s); err == nil || !strings.Contains(err.Error(), "SW_BUILD_BUSY") || !strings.Contains(err.Error(), "holder build") {
		t.Fatalf("no-wait err=%v", err)
	}
	lease.close()
}

// A test launcher can exclude every build through the published policy files.
// The locks, rather than stale holder text, decide whether a build may run.
func TestPublishedPolicySlotsExcludeBuilds(t *testing.T) {
	state := t.TempDir()
	policy := PolicyFor(state, SettingsFor(12288, 0))
	if err := os.MkdirAll(filepath.Join(state, "builds"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range policy.SlotFiles {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(state, "must-not-run")
	specification := Spec{Name: "mis", StateDir: state, NoWait: true, Slots: len(policy.SlotFiles),
		Command: runner.Command{Name: "touch", Args: []string{marker}}}
	if _, err := testRunner("").Run(context.Background(), specification); err == nil || !strings.Contains(err.Error(), "SW_BUILD_BUSY") {
		t.Fatalf("expected the external lease to exclude builds: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("the blocked build executed: %v", err)
	}
}

// TestUnmanagedBuildsAreNamedButNotTouched: a developer's own Gradle run is
// reported in the record and the build still runs.
func TestUnmanagedBuildsAreNamedButNotTouched(t *testing.T) {
	ps := "4242 1048576 /usr/lib/jvm/bin/java -cp gradle-wrapper.jar org.gradle.wrapper.GradleWrapperMain bootJar\n" +
		"77 2048 /usr/bin/node /x/.bin/vite --clearScreen false\n"
	var warnings bytes.Buffer
	s := spec(t, "fe", runner.Command{Name: "true"})
	s.Wait = &warnings
	record, err := testRunner(ps).Run(context.Background(), s)
	if err != nil || record.Unmanaged != "gradle (pid 4242, 1024 MiB)" {
		t.Fatalf("record=%+v err=%v", record, err)
	}
	if !strings.Contains(warnings.String(), "unmanaged build processes") {
		t.Fatalf("warnings=%q", warnings.String())
	}
}

// TestScopedCommandCarriesEnvironmentAndCeiling pins the sudo systemd-run
// wrapper: the ceiling, the user, the working directory and the command's
// environment all travel explicitly, since sudo resets the environment.
func TestScopedCommandCarriesEnvironmentAndCeiling(t *testing.T) {
	literal := literalArguments
	literalArguments = func() bool { return true }
	t.Cleanup(func() { literalArguments = literal })
	command := scopedCommand(Spec{Name: "mis", CeilingMiB: 3072, Username: "dev", HomeDir: "/home/dev", Timeout: 300 * time.Millisecond},
		runner.Command{Name: "./gradlew", Args: []string{"compileJava"}, Dir: "/home/dev/stack/services/api", Env: map[string]string{"JAVA_HOME": "/opt/java"}}, "forge-build-mis-abcd.scope", true)
	joined := strings.Join(command.Args, " ")
	for _, want := range []string{"-n choom --adjust -1000 -- systemd-run --scope", "--expand-environment=no", "--uid=dev", "--unit=forge-build-mis-abcd", "MemoryMax=3072M", "MemorySwapMax=0", "OOMPolicy=continue", "RuntimeMaxSec=0.3s", "/usr/bin/env -C /home/dev/stack/services/api", "HOME=/home/dev", "JAVA_HOME=/opt/java", "./gradlew compileJava"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %s", want, joined)
		}
	}
	if command.Name != "sudo" || !command.PublicEnv["JAVA_HOME"] {
		t.Fatalf("command=%+v", command)
	}
	service := Scoped(Spec{Name: "service", CeilingMiB: 3072}, runner.Command{Name: "true"}, "forge-service-test")
	if strings.Contains(strings.Join(service.Args, " "), "RuntimeMaxSec") || slices.Contains(service.Args, "choom") {
		t.Fatal("an unbounded service acquired a build deadline")
	}
}

func TestCeilingAndSlots(t *testing.T) {
	if Ceiling(4096, 0) != 3072 || Ceiling(12288, 0) != 10240 || Ceiling(0, 0) != 0 || Ceiling(1024, 0) != 512 || Ceiling(4096, 512) != 3584 {
		t.Fatalf("ceilings %d %d %d %d %d", Ceiling(4096, 0), Ceiling(12288, 0), Ceiling(0, 0), Ceiling(1024, 0), Ceiling(4096, 512))
	}
	// 11937 MiB is what a 12 GiB Incus VM reports as MemTotal.
	if SlotsFor(4096) != 1 || SlotsFor(11937) != 2 || SlotsFor(12288) != 2 || SlotsFor(8192) != 1 {
		t.Fatal("slots")
	}
}

// TestEnforcedBuildReportsPeakAndOOM runs under a real memory-limited scope
// where sudo and systemd are available (the guests), and is skipped elsewhere.
func TestEnforcedBuildReportsPeakAndOOM(t *testing.T) {
	if !canEnforce() {
		t.Skip("no passwordless sudo with systemd cgroup v2 here")
	}
	r := Runner{Commands: runner.ExecRunner{}}
	s := spec(t, "scoped", runner.Command{Name: "sh", Args: []string{"-c", `test "$(cat /proc/self/oom_score_adj)" = 0 && test "$(cat "/proc/$PPID/oom_score_adj")" = -1000 && head -c 50000000 /dev/zero | tail >/dev/null`}})
	s.Username = "" // Exercise the current-user fallback, not the fake unit-test account.
	s.CeilingMiB = 256
	record, err := r.Run(context.Background(), s)
	if err != nil || !record.Enforced || record.PeakMiB < 40 {
		t.Fatalf("record=%+v err=%v", record, err)
	}
	s = spec(t, "scoped-oom", runner.Command{Name: "sh", Args: []string{"-c", "head -c 400000000 /dev/zero | tail >/dev/null"}})
	s.Username = ""
	s.CeilingMiB = 128
	record, err = r.Run(context.Background(), s)
	if err == nil || record.Class != ClassOOM || record.OOMKills == 0 {
		t.Fatalf("record=%+v err=%v", record, err)
	}
	// Kill the real reporting parent after the workload starts. This leaves
	// no final stats, just as externally stopping an active scope can do.
	s = spec(t, "scoped-reporter-loss", runner.Command{Name: "sh", Args: []string{"-c", `printf 'workload-started\n'; kill -9 "$PPID"`}})
	s.Username = ""
	s.CeilingMiB = 128
	record, err = r.Run(context.Background(), s)
	log, readErr := os.ReadFile(record.Log)
	if readErr != nil || !strings.Contains(string(log), "workload-started") {
		t.Fatalf("workload never reached reporter loss: log=%q err=%v", log, readErr)
	}
	if err == nil || record.Class != ClassUnknown || !strings.Contains(record.Reason, "outcome are unknown") || strings.Contains(record.Reason, "did not start") || strings.Contains(record.Hint, "not attempted") {
		t.Fatalf("missing stats claimed the workload never started: record=%+v err=%v", record, err)
	}
}

// TestNetworkFailuresAreRetriedOnceAndOthersAreNot: a registry failure gets
// one more attempt; a compile failure does not.
func TestNetworkFailuresAreRetriedOnceAndOthersAreNot(t *testing.T) {
	state := t.TempDir()
	counter := filepath.Join(state, "attempts")
	s := Spec{Name: "net", StateDir: state, HomeDir: state, Username: "dev", Timeout: 10 * time.Second, RetryNetwork: true,
		Command: runner.Command{Name: "sh", Args: []string{"-c", `echo x >> "$1"; echo "Could not GET https://registry" >&2; exit 1`, "net", counter}}}
	var notes bytes.Buffer
	s.Wait = &notes
	record, err := testRunner("").Run(context.Background(), s)
	data, _ := os.ReadFile(counter)
	if err == nil || !record.Retried || strings.Count(string(data), "x") != 2 || !strings.Contains(notes.String(), "retrying once") {
		t.Fatalf("record=%+v attempts=%q notes=%q err=%v", record, data, notes.String(), err)
	}
	compile := s
	compile.Name = "compile"
	compile.Command = runner.Command{Name: "sh", Args: []string{"-c", `echo y >> "$1"; exit 2`, "compile", counter}}
	if _, err := testRunner("").Run(context.Background(), compile); err == nil {
		t.Fatal("compile failure succeeded")
	}
	data, _ = os.ReadFile(counter)
	if strings.Count(string(data), "y") != 1 {
		t.Fatalf("compile failure was retried: %q", data)
	}
}
