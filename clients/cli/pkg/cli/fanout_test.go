package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/fanout"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// fanoutBench is one fleet whose only machine is a folder here: the guest scripts run for
// real under the local sh.
type fanoutBench struct {
	*fanoutFleet
	daemon    *execFakeDaemon
	src, home string
	work      string
}

func newFanoutBench(t *testing.T) *fanoutBench {
	t.Helper()
	src, _ := initDevTestRepo(t)
	home := t.TempDir()
	writeSyncTree(t, src, map[string]syncTestFile{
		".gitignore": {data: "*.big\nout/\n"}, "a/in.txt": {data: "one\n"}, "old.txt": {data: "old\n"},
		"skip.big": {data: "ignored"}, "keep.big": {data: "asked for"},
	})
	daemon := runGuestShellFake(t, home, []string{"TMPDIR=" + t.TempDir()}, nil)
	b := &fanoutBench{daemon: daemon, src: src, home: home, work: filepath.Join(home, "fanout", "demo")}
	b.fanoutFleet = &fanoutFleet{
		access: newDaemonAccess(daemon.socket, t.TempDir(), io.Discard), localHost: "lab", instance: "boat", workdir: "fanout/demo",
		existing: map[string]bool{}, absent: map[string]bool{}, setupLimit: 30, jobLimit: 30,
		outDir: t.TempDir(), staging: t.TempDir(),
	}
	b.reread(t)
	return b
}

// reread is a new run over the folder as it is now.
func (b *fanoutBench) reread(t *testing.T) {
	t.Helper()
	b.tree = sync.OnceValues(func() (*fanoutTree, error) {
		entries, _, err := listFanoutFiles(t.Context(), runner.ExecRunner{}, b.src, []string{"keep.big"})
		if err != nil {
			return nil, err
		}
		return newFanoutTree(t.Context(), entries, t.TempDir())
	})
}

func (b *fanoutBench) calls(t *testing.T, do func()) int {
	t.Helper()
	before := len(b.daemon.sent)
	do()
	return len(b.daemon.sent) - before
}

func (b *fanoutBench) prepare(t *testing.T) (fanout.Prepared, int) {
	t.Helper()
	var p fanout.Prepared
	n := b.calls(t, func() {
		var err error
		if p, err = b.Prepare(t.Context(), "m1"); err != nil {
			t.Fatalf("prepare: %v", err)
		}
	})
	return p, n
}

func (b *fanoutBench) job(t *testing.T, name string) fanout.Result {
	t.Helper()
	result, err := b.Run(t.Context(), "m1", name)
	if err == nil && result.Fetch != nil {
		result, err = result.Fetch(t.Context())
	}
	if err != nil {
		t.Fatalf("job %s: %v", name, err)
	}
	return result
}

func requireFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Errorf("%s holds %q (%v), want %q", path, got, err, want)
	}
}

func TestFanoutSendsSetsUpAndRunsInTheFewestCalls(t *testing.T) {
	b := newFanoutBench(t)
	b.setup = "echo ran >> setup.log"
	b.command = []string{"sh", "-c", `mkdir -p out && echo "$1 $SW_JOB $(cat a/in.txt)" > "out/$1.txt" && echo said "$1"`, "job", "{n}"}
	b.collect = []string{"out/{n}.*"}

	prepared, calls := b.prepare(t)
	if calls != 2 || prepared.SentFiles != 5 || prepared.SyncSkipped || prepared.SetupSkipped {
		t.Errorf("a new machine took %d calls, want one for the folder and one for setup: %+v", calls, prepared)
	}
	requireFile(t, filepath.Join(b.work, "keep.big"), "asked for")
	if _, err := os.Stat(filepath.Join(b.work, "skip.big")); err == nil {
		t.Error("an ignored file was sent")
	}
	if info, err := os.Stat(filepath.Join(b.work, "a")); err != nil || info.Mode().Perm()&0o022 != 0 {
		t.Errorf("a sent folder is writable by others: %v %v", info.Mode(), err)
	}

	var result fanout.Result
	if calls := b.calls(t, func() { result = b.job(t, "7") }); calls != 1 {
		t.Errorf("a job took %d calls, want 1", calls)
	}
	if !result.OK() || result.Files != 1 || result.Output != "said 7\n" {
		t.Fatalf("job: %+v", result)
	}
	if err := b.Keep("7", result); err != nil {
		t.Fatal(err)
	}
	requireFile(t, filepath.Join(b.outDir, "7.txt"), "7 7 one\n")
	if left, _ := os.ReadDir(b.staging); len(left) != 0 {
		t.Errorf("left in staging: %v", left)
	}

	// The machine is kept. Nothing changed, so one call finds that out.
	b.existing["m1"] = true
	b.reread(t)
	prepared, calls = b.prepare(t)
	if calls != 1 || !prepared.SyncSkipped || !prepared.SetupSkipped {
		t.Errorf("an unchanged machine took %d calls: %+v", calls, prepared)
	}
	requireFile(t, filepath.Join(b.work, "setup.log"), "ran\n")

	// One file changes and one goes: one is sent, one is removed, and setup runs again.
	writeSyncTree(t, b.src, map[string]syncTestFile{"a/in.txt": {data: "two\n"}})
	if err := os.Remove(filepath.Join(b.src, "old.txt")); err != nil {
		t.Fatal(err)
	}
	b.reread(t)
	prepared, _ = b.prepare(t)
	if prepared.SentFiles != 1 || prepared.SetupSkipped {
		t.Errorf("after one change: %+v", prepared)
	}
	if _, err := os.Stat(filepath.Join(b.work, "old.txt")); err == nil {
		t.Error("a file removed here is still on the machine")
	}
	requireFile(t, filepath.Join(b.work, "setup.log"), "ran\nran\n")
	if result := b.job(t, "8"); result.Files != 1 {
		t.Fatalf("job 8: %+v", result)
	}
}

func TestFanoutTellsWhyAJobFailed(t *testing.T) {
	b := newFanoutBench(t)
	b.jobLimit = 1
	b.collect = []string{"out/{n}*", "old.txt"}
	b.prepare(t)
	writeSyncTree(t, b.work, map[string]syncTestFile{"out/1-stale": {data: "from an earlier run"}})
	for _, tc := range []struct{ name, script, reason string }{
		{"nothing collected", "rm old.txt", "left no file"},
		{"a limit", "sleep 20", "stopped at the 1s limit"},
	} {
		b.command = []string{"sh", "-c", tc.script}
		if result := b.job(t, "1"); result.OK() || !strings.Contains(result.Reason, tc.reason) || result.Files != 0 {
			t.Errorf("%s: %+v", tc.name, result)
		}
	}
	b.command = []string{"sh", "-c", "echo broke >&2; exit 3"}
	if result := b.job(t, "1"); result.Exit != 3 || result.Output != "broke\n" || result.Files != 0 {
		t.Errorf("exit 3: %+v", result)
	}

	b.setup = "echo no such package; exit 9"
	_, err := b.Prepare(t.Context(), "m1")
	if err == nil || !strings.Contains(err.Error(), "status 9: no such package") {
		t.Errorf("setup: %v", err)
	}
}

// Job 1's wildcard also matches job 10, which this machine ran before it.
func TestFanoutLeavesOutAnEarlierJobsFiles(t *testing.T) {
	b := newFanoutBench(t)
	b.command = []string{"sh", "-c", "mkdir -p 'my out/d' && echo $SW_JOB > 'my out/{n}.txt' && echo x > 'my out/d/{n}'"}
	b.collect = []string{"my out/{n}*", "my out/d/{n}*"}
	b.prepare(t)
	b.Discard(b.job(t, "10"))
	result := b.job(t, "1")
	if err := b.Keep("1", result); err != nil {
		t.Fatal(err)
	}
	var got []string
	for path := range snapshotSyncTree(t, b.outDir) {
		got = append(got, path)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"1", "1.txt"}) {
		t.Errorf("collected %v", got)
	}
}

func TestFanoutCopiesALargeResultApart(t *testing.T) {
	was := fanoutInlineBytes
	fanoutInlineBytes = 1024
	t.Cleanup(func() { fanoutInlineBytes = was })
	b := newFanoutBench(t)
	b.command = []string{"sh", "-c", "mkdir -p out/{n} && head -c 700000 /dev/urandom > out/{n}/big && cksum < out/{n}/big"}
	b.collect = []string{"out/{n}/*"}
	b.prepare(t)
	first, err := b.Run(t.Context(), "m1", "4")
	if err != nil || first.Fetch == nil || first.Files != 0 {
		t.Fatalf("run: %v %+v", err, first)
	}
	result, err := first.Fetch(t.Context())
	if err != nil || result.Files != 1 || result.Bytes != 700000 {
		t.Fatalf("fetch: %v %+v", err, result)
	}
	if err := b.Keep("4", result); err != nil {
		t.Fatal(err)
	}
	sum := exec.Command("sh", "-c", `cksum < "$1"`, "sh", filepath.Join(b.outDir, "4", "big"))
	if out, err := sum.Output(); err != nil || string(out) != result.Output {
		t.Errorf("checksum %s (%v), want %s", out, err, result.Output)
	}
}

// attempt runs the guest script as swd does, but with a number of the test's choice.
func (b *fanoutBench) attempt(t *testing.T, number int64, wanted, script string) *exec.Cmd {
	t.Helper()
	tree, err := b.tree()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", filepath.Join(b.work, fanoutControlDir, "run.sh"), "job", fmt.Sprint(number), "x", tree.hash,
		"30", fmt.Sprint(fanoutInlineBytes), wanted, "", "--", "sh", "-c", script)
	cmd.Env = append(os.Environ(), "HOME="+b.home)
	cmd.WaitDelay = 20 * time.Second
	return cmd
}

// hears makes a pipe that a job writes to, and returns what waits for that and gives the text.
func (b *fanoutBench) hears(t *testing.T, name string) func() string {
	t.Helper()
	pipe := filepath.Join(b.work, name)
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	return func() string {
		t.Helper()
		heard := make(chan string, 1)
		go func() {
			// This opens once the job has opened the other end.
			said, _ := os.ReadFile(pipe)
			heard <- strings.TrimSpace(string(said))
		}()
		select {
		case said := <-heard:
			return said
		case <-time.After(20 * time.Second):
			t.Fatalf("no job wrote to %s", name)
			return ""
		}
	}
}

// installed makes the folder just sent the current one.
func (b *fanoutBench) installed(t *testing.T) *fanoutBench {
	t.Helper()
	b.command = []string{"true"}
	b.prepare(t)
	b.job(t, "first")
	return b
}

func soon() int64 { return time.Now().Add(time.Hour).UnixMicro() }

// A copy that lost its race may still run, or come to the machine only after the next job began.
// The next job stops the first kind, and the second kind does nothing.
func TestFanoutOnlyTheNewestAttemptRuns(t *testing.T) {
	b := newFanoutBench(t).installed(t)
	n := soon()

	started, began := b.hears(t, "pid"), b.hears(t, "began")
	old := b.attempt(t, n, "", "echo old >was; sleep 60 & echo $! >pid; wait; echo old >was")
	if err := old.Start(); err != nil {
		t.Fatal(err)
	}
	pid := started()
	next := b.attempt(t, n+2, "", "echo new >was; echo >began; sleep 1; cat was")
	var said strings.Builder
	next.Stdout = &said
	if err := next.Start(); err != nil {
		t.Fatal(err)
	}
	began()
	// A process whose parent is gone may be a zombie for a moment.
	if state, err := os.ReadFile("/proc/" + pid + "/stat"); err == nil && !strings.Contains(string(state), ") Z ") {
		t.Errorf("the job before still runs: %s", state)
	}

	late, err := b.attempt(t, n+1, "", "echo late >was").Output()
	if err != nil || !strings.HasPrefix(string(late), "SWF error attempt") {
		t.Errorf("a late attempt: %v %s", err, late)
	}
	if err := next.Wait(); err != nil || !strings.HasPrefix(said.String(), "SWF ok status=0 ") {
		t.Errorf("the newest attempt: %v %s", err, said.String())
	}
	requireFile(t, filepath.Join(b.work, "was"), "new\n")
	_ = old.Wait()

	// Also once the newest has ended, and also under its own number.
	for _, number := range []int64{n + 1, n + 2} {
		if late, err := b.attempt(t, number, "", "echo late >was").Output(); err != nil || !strings.HasPrefix(string(late), "SWF error attempt") {
			t.Errorf("attempt %d after the end: %v %s", number-n, err, late)
		}
	}
	requireFile(t, filepath.Join(b.work, "was"), "new\n")
}

// A job stopped between the start of its process and that process's note of itself: the note is
// missed, so the process has to find out by itself that it is no longer wanted.
func TestFanoutAStoppedJobsCommandDoesNotStartAfterAll(t *testing.T) {
	setsid, err := exec.LookPath("setsid")
	if err != nil {
		t.Skip("no setsid here")
	}
	b := newFanoutBench(t).installed(t)
	bin := t.TempDir()
	wrapper := "#!/bin/sh\ncase \"$*\" in *' sw-fanout '*) exec " + setsid + " sh -c 'echo >between; sleep 1; exec \"$@\"' sh \"$@\" ;; esac\nexec " + setsid + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "setsid"), []byte(wrapper), 0o700); err != nil { // #nosec G306 -- a program the test runs
		t.Fatal(err)
	}
	n := soon()
	between := b.hears(t, "between")
	old := b.attempt(t, n, "", "echo old >was")
	old.Env = append(old.Env, "PATH="+bin+":"+os.Getenv("PATH"))
	if err := old.Start(); err != nil {
		t.Fatal(err)
	}
	between()
	if out, err := b.attempt(t, n+1, "", "echo new >was; sleep 2").Output(); err != nil || !strings.HasPrefix(string(out), "SWF ok status=0 ") {
		t.Errorf("the newest attempt: %v %s", err, out)
	}
	requireFile(t, filepath.Join(b.work, "was"), "new\n")
	_ = old.Wait()
}

// Attempts that come at the same moment, in any order: whichever is the newest runs alone.
func TestFanoutAttemptsAtOnce(t *testing.T) {
	b := newFanoutBench(t).installed(t)
	n := soon()
	const many = 8
	var wait sync.WaitGroup
	for i := range int64(many) {
		script := fmt.Sprintf("for i in 1 2 3 4 5 6 7 8 9 10; do echo %d >turn; sleep 0.02; [ \"$(cat turn)\" = %d ] || exit 9; done", i, i)
		cmd := b.attempt(t, n+i, "", script)
		wait.Go(func() {
			out, err := cmd.Output()
			if ok := strings.HasPrefix(string(out), "SWF ok status=0 "); i == many-1 && !ok {
				t.Errorf("the newest attempt: %v %s", err, out)
			}
			if strings.Contains(string(out), "status=9") {
				t.Errorf("attempt %d ran beside another", i)
			}
		})
	}
	wait.Wait()
	requireFile(t, filepath.Join(b.work, "turn"), fmt.Sprintf("%d\n", many-1))
}

// A process that has the number of a stopped job's, but is not it, is left alone.
func TestFanoutStopsOnlyItsOwnProcesses(t *testing.T) {
	b := newFanoutBench(t).installed(t)
	other := exec.Command("setsid", "sleep", "60")
	if err := other.Start(); err != nil {
		t.Skipf("no setsid here: %v", err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Skip("no boot ID here")
	}
	note := fmt.Sprintf("%d %s 1\n", other.Process.Pid, strings.TrimSpace(string(boot)))
	writeSyncTree(t, b.work, map[string]syncTestFile{
		fanoutControlDir + "/run/5/runner": {data: note}, fanoutControlDir + "/run/5/command": {data: note},
	})
	b.job(t, "1")
	if state, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", other.Process.Pid)); err != nil || strings.Contains(string(state), ") Z ") {
		t.Errorf("another's process was stopped: %s %v", state, err)
	}
}

// guestArchives lists the archives on the machine.
func (b *fanoutBench) guestArchives(t *testing.T) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(b.work, fanoutControlDir, "run", "*", "*.gz"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// An archive stays on the machine while its files are still to come over, and no longer.
func TestFanoutDeletesArchivesItHas(t *testing.T) {
	was := fanoutInlineBytes
	fanoutInlineBytes = 1024
	t.Cleanup(func() { fanoutInlineBytes = was })
	b := newFanoutBench(t)
	b.command = []string{"sh", "-c", "mkdir -p out && head -c 100000 /dev/urandom > out/{n}"}
	b.collect = []string{"out/{n}"}
	b.prepare(t)
	run := func(job string) fanout.Result {
		t.Helper()
		result, err := b.Run(t.Context(), "m1", job)
		if err != nil || result.Fetch == nil {
			t.Fatalf("job %s: %v %+v", job, err, result)
		}
		return result
	}
	one, two := run("1"), run("2")
	if got := b.guestArchives(t); len(got) != 2 {
		t.Fatalf("two jobs wait to be collected, and the machine holds %v", got)
	}
	if result, err := one.Fetch(t.Context()); err != nil || result.Files != 1 {
		t.Fatalf("fetch: %v %+v", err, result)
	}
	if got := b.guestArchives(t); len(got) != 1 {
		t.Errorf("after one was collected the machine holds %v", got)
	}
	// The other lost its race: nobody fetches it, and the next job clears it away.
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := two.Fetch(gone); err == nil {
		t.Error("a cancelled fetch succeeded")
	}
	run("3")
	if got := b.guestArchives(t); len(got) != 1 {
		t.Errorf("the machine still holds %v", got)
	}
}

// Job 1's pattern matches the folder job 10 left.
func TestFanoutLeavesOutAnEarlierJobsFolder(t *testing.T) {
	b := newFanoutBench(t)
	b.command = []string{"sh", "-c", "mkdir -p out/{n}/deep && echo $SW_JOB > out/{n}/deep/f && ln -s f out/{n}/deep/l"}
	b.collect = []string{"out/{n}*"}
	b.prepare(t)
	b.Discard(b.job(t, "10"))
	result := b.job(t, "1")
	if err := b.Keep("1", result); err != nil {
		t.Fatal(err)
	}
	var got []string
	for path := range snapshotSyncTree(t, b.outDir) {
		got = append(got, path)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"1", "1/deep", "1/deep/f", "1/deep/l"}) || result.Files != 2 {
		t.Errorf("collected %v", got)
	}
}

// Links are followed inside the folder only, and the job that made one leading out is told.
func TestFanoutDoesNotFollowLinksOut(t *testing.T) {
	b := newFanoutBench(t)
	secret := t.TempDir()
	writeSyncTree(t, secret, map[string]syncTestFile{"key": {data: "secret"}, "dir/key": {data: "secret"}})
	b.command = []string{"sh", "-c", `mkdir -p out/1/d shared/deep && echo in > shared/deep/f && ln -s "$1/key" shared/deep/out &&
		ln -s ../../a/in.txt out/1/in && ln -s ../../shared out/1/folder && ln -s "$1/key" out/1/file && ln -s "$1/dir" out/1/d/folder && ln -s nowhere out/1/broken`, "job", secret}
	b.collect = []string{"out/{n}"}
	b.prepare(t)
	result := b.job(t, "1")
	if err := b.Keep("1", result); err != nil {
		t.Fatal(err)
	}
	var got []string
	for path, f := range snapshotSyncTree(t, b.outDir) {
		if strings.Contains(fmt.Sprint(f), "secret") {
			t.Errorf("%s was collected from outside", path)
		}
		got = append(got, path)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"1", "1/folder", "1/folder/deep", "1/folder/deep/f", "1/in"}) || result.Skipped != 3 {
		t.Errorf("collected %v and skipped %d", got, result.Skipped)
	}

	// A link where the job's files would be: the next job removes the link, not what it names.
	b.command = []string{"sh", "-c", `rm -rf out && ln -s "$1" out`, "job", secret}
	if result := b.job(t, "key"); result.OK() || !strings.Contains(result.Reason, "lead out") {
		t.Errorf("only links out: %+v", result)
	}
	b.command = []string{"true"}
	b.job(t, "key")
	requireFile(t, filepath.Join(secret, "key"), "secret")
}

// Nested symlinks inside a symlinked directory must not escape $here, and loops must stop.
func TestFanoutDoesNotFollowNestedSymlinksOut(t *testing.T) {
	b := newFanoutBench(t)
	secret := t.TempDir()
	writeSyncTree(t, secret, map[string]syncTestFile{"nested/key": {data: "top-secret"}})
	b.command = []string{"sh", "-c", `mkdir -p out/1 shared/deep && echo inside > shared/deep/f &&
		ln -s ../../shared out/1/folder && ln -s "$1/nested" shared/deep/escape && ln -s .. shared/deep/loop`, "job", secret}
	b.collect = []string{"out/{n}"}
	b.prepare(t)
	result := b.job(t, "1")
	if err := b.Keep("1", result); err != nil {
		t.Fatal(err)
	}
	var got []string
	for path, f := range snapshotSyncTree(t, b.outDir) {
		if strings.Contains(fmt.Sprint(f), "top-secret") {
			t.Errorf("%s was collected from outside through a nested symlink", path)
		}
		got = append(got, path)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"1", "1/folder", "1/folder/deep", "1/folder/deep/f"}) || result.Skipped != 1 {
		t.Errorf("collected %v and skipped %d, want [1 1/folder 1/folder/deep 1/folder/deep/f] and skipped 1", got, result.Skipped)
	}
}

// Freshly booted VMs report uptime under 1s (e.g. 0.08); now() must strip leading zeros so
// POSIX arithmetic does not fail on invalid octal like 0080.
func TestFanoutGuestNowStripsLeadingZeros(t *testing.T) {
	start := strings.Index(fanoutGuestScript, "now() {")
	if start < 0 {
		t.Fatal("now() not found in fanout_guest.sh")
	}
	end := strings.Index(fanoutGuestScript[start:], "\n}")
	if end < 0 {
		t.Fatal("end of now() not found in fanout_guest.sh")
	}
	fn := fanoutGuestScript[start : start+end+2]
	uptime := filepath.Join(t.TempDir(), "uptime")
	fn = strings.ReplaceAll(fn, "/proc/uptime", shellQuote(uptime))
	for _, tc := range []struct{ raw, want string }{
		{"0.08 0.16\n", "80"},
		{"0.00 0.00\n", "0"},
		{"1.05 2.00\n", "1050"},
	} {
		if err := os.WriteFile(uptime, []byte(tc.raw), 0o600); err != nil {
			t.Fatal(err)
		}
		script := fn + "\nv=$(now)\necho \"$v $((v - 0))\"\n"
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		wantLine := tc.want + " " + tc.want + "\n"
		if err != nil || string(out) != wantLine {
			t.Errorf("uptime %q: got %q (%v), want %q", tc.raw, out, err, wantLine)
		}
	}
}

// A kept machine whose folder was cut off halfway holds nobody knows what, so it is sent whole.
func TestFanoutStartsOverAfterACutOffSync(t *testing.T) {
	b := newFanoutBench(t).installed(t)
	b.existing["m1"] = true
	writeSyncTree(t, b.src, map[string]syncTestFile{"a/in.txt": {data: "two\n"}})
	b.reread(t)
	tree, err := b.tree()
	if err != nil {
		t.Fatal(err)
	}
	if held, err := b.held(t.Context(), "m1", tree.hash); err != nil || held.tree == "" {
		t.Fatalf("the machine holds %+v (%v)", held, err)
	}
	// The run ends here, with part of a folder that no list names.
	writeSyncTree(t, b.work, map[string]syncTestFile{"a/half.txt": {data: "half"}})
	prepared, _ := b.prepare(t)
	if prepared.SentFiles != 5 {
		t.Errorf("sent %d files, want all 5", prepared.SentFiles)
	}
	b.job(t, "1")
	requireFile(t, filepath.Join(b.work, "a", "in.txt"), "two\n")
	if _, err := os.Stat(filepath.Join(b.work, "a", "half.txt")); err == nil {
		t.Error("the cut off folder's file is still there")
	}
	// And that is over once it has been sent.
	if prepared, _ := b.prepare(t); !prepared.SyncSkipped {
		t.Errorf("sent again: %+v", prepared)
	}
}

// One limit covers every chunk of a run, whichever machine it is for.
func TestFanoutChunksShareOneLimit(t *testing.T) {
	oldChunk := fsWriteChunkBytes
	fsWriteChunkBytes = 16 * 1024
	t.Cleanup(func() { fsWriteChunkBytes = oldChunk })
	home := t.TempDir()
	limit := make(chan struct{}, 1)
	chunks := new(atomic.Int32)
	daemon, _ := runGuestShellFakeWithHooks(t, home, []string{"TMPDIR=" + t.TempDir()}, &guestShellFakeHooks{
		beforeExec: func(_ int, argv []string) {
			// The call that puts the chunks together carries none.
			if !strings.Contains(argv[2], "stage_prefix=") {
				chunks.Add(1)
				if len(limit) != 1 {
					t.Error("a chunk is on its way without a place in the limit")
				}
			}
		},
	})
	access := newDaemonAccess(daemon.socket, t.TempDir(), io.Discard)
	access.transfers = limit
	payload := makeIncompressiblePayload(4*fsWriteChunkBytes + 100)
	source := filepath.Join(t.TempDir(), "archive")
	if err := os.WriteFile(source, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for i := range 3 {
		wait.Go(func() {
			req := verifiedUploadRequest{Machine: "boat/m", LocalHost: "lab", TargetPath: fmt.Sprintf("~/copy%d", i), DataPath: source, ForceStream: true, TimeoutSeconds: 30}
			if _, err := uploadVerifiedFileFromDiskViaDaemonExec(t.Context(), access, req); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	for i := range 3 {
		requireFile(t, filepath.Join(home, fmt.Sprintf("copy%d", i)), string(payload))
	}
	if n := chunks.Load(); n != 15 {
		t.Errorf("%d chunks, want 5 for each of 3 machines", n)
	}
	if len(limit) != 0 {
		t.Error("a chunk's place was not given back")
	}
}

func TestFanoutListsAFolderOutsideGit(t *testing.T) {
	root := t.TempDir()
	writeSyncTree(t, root, map[string]syncTestFile{
		".gitignore": {data: "node_modules/\n"}, "node_modules/x/index.js": {data: "x"}, "main.js": {data: "m"}, "ünï.txt": {data: "u"},
	})
	list := func(include ...string) []string {
		t.Helper()
		entries, _, err := listFanoutFiles(t.Context(), runner.ExecRunner{}, root, include)
		if err != nil {
			t.Fatal(err)
		}
		var rels []string
		for _, e := range entries {
			rels = append(rels, e.Rel)
		}
		return rels
	}
	if got := list(); !slices.Equal(got, []string{".gitignore", "main.js", "ünï.txt"}) {
		t.Errorf("listed %v", got)
	}
	if got := list("node_modules"); !slices.Contains(got, "node_modules/x/index.js") {
		t.Errorf("--include was not listed: %v", got)
	}
	for _, bad := range []string{"../x", "/etc", "absent"} {
		if _, _, err := listFanoutFiles(t.Context(), runner.ExecRunner{}, root, []string{bad}); cliErrorCode(err) != "SW_USAGE" {
			t.Errorf("--include %s: %v", bad, err)
		}
	}
}

func TestFanoutPatterns(t *testing.T) {
	for _, tc := range []struct{ pattern, fixed, quoted string }{
		{"out/{n}.*", "out/", `'out/3.'*`},
		{"out/{n}/*.png", "out/", `'out/3/'*'.png'`},
		{"{n}.txt", "", `'3.txt'`},
		{"a/b*/{n}", "a/", `'a/b'*'/3'`},
		{"it's $(x)/{n}?", "it's $(x)/", `'it'\''s $(x)/3'?`},
	} {
		if got := fanoutFixedDir(tc.pattern); got != tc.fixed {
			t.Errorf("fixed part of %q: %q, want %q", tc.pattern, got, tc.fixed)
		}
		if got := fanoutShellPattern(strings.ReplaceAll(tc.pattern, "{n}", "3")); got != tc.quoted {
			t.Errorf("%q quoted: %s, want %s", tc.pattern, got, tc.quoted)
		}
	}
}

func TestFanoutStartLimits(t *testing.T) {
	for _, tc := range []struct {
		said             string
		limited, passing bool
	}{
		{"You used all 20 sandbox starts included in the last minute.", true, true},
		{"per-minute quota exceeded", true, true},
		{"start rate limit reached (HTTP 429) while creating x", true, true},
		{"You used all 60 sandbox starts included in the last hour.", true, false},
		{"credit/allowance required (HTTP 402) while creating x", true, false},
		{"the image does not exist", false, false},
	} {
		limited, passing := fanoutStartLimit(clierror.New("SW_CHILD_FAILED", tc.said))
		if limited != tc.limited || passing != tc.passing {
			t.Errorf("%q: limited %v, passing %v", tc.said, limited, passing)
		}
	}
}

// serveFanoutProviders answers the providers View with a pool, a paid and a used-up instance.
func serveFanoutProviders(f *fakeForged) {
	row := func(instance string, economics map[string]any) map[string]any {
		return map[string]any{"key": instance, "current": map[string]any{
			"instance": instance, "kind": "boat", "health": "ok", "economics": economics,
		}}
	}
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/views/providers" {
			return false
		}
		f.write(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "providers", "cursor": f.authority + ":1:1", "coverage": []any{}, "omissions": map[string]any{"rows": 0},
			"rows": []any{
				row("boat", map[string]any{"billing_model": "included_pool"}),
				row("paid", map[string]any{"billing_model": "payg"}),
				row("spent", map[string]any{"billing_model": "included_pool", "allowance": map[string]any{"included_total_usd": 20, "included_remaining_usd": 0}}),
			},
		})
		return true
	}
}

func setupFanoutForged(t *testing.T) *fakeForged {
	t.Helper()
	t.Chdir(t.TempDir())
	f := setupDevExecFakeForged(t)
	props := f.document["properties"].(map[string]any)
	for _, name := range []string{"no_credentials", "no_agent_credentials", "stream"} {
		props[name] = map[string]any{"type": "boolean"}
	}
	f.schema = mustDigest(t, f.document)
	serveFanoutProviders(f)
	was := fanoutBusyWait
	fanoutBusyWait = time.Millisecond
	t.Cleanup(func() { fanoutBusyWait = was })
	return f
}

func TestFanoutRefusesBeforeAnythingStarts(t *testing.T) {
	f := setupFanoutForged(t)
	for _, tc := range []struct {
		code string
		args []string
	}{
		{"SW_FANOUT_PAYG", []string{"--provider", "paid", "--jobs", "0-3", "--", "echo", "{n}"}},
		{"SW_FANOUT_PAYG", []string{"--provider", "spent", "--jobs", "0-3", "--", "echo", "{n}"}},
		{"SW_FANOUT_PROVIDER", []string{"--provider", "absent", "--jobs", "0-3", "--", "echo", "{n}"}},
		{"SW_USAGE", []string{"--jobs", "0-3", "--", "echo", "same"}},
		{"SW_USAGE", []string{"--", "echo", "{n}"}},
		{"SW_USAGE", []string{"--jobs", "0-3", "--collect", "out/all.txt", "--out", "x", "--", "echo", "{n}"}},
		{"SW_USAGE", []string{"--jobs", "0-3", "--collect", "../{n}", "--out", "x", "--", "echo", "{n}"}},
		{"SW_USAGE", []string{"--jobs", "0-3", "--collect", "{n}", "--", "echo", "{n}"}},
		{"SW_USAGE", []string{"--jobs", "0-3", "--machines", "65", "--", "echo", "{n}"}},
		{"SW_USAGE", []string{"--jobs", "0-3", "--sync", "absent", "--", "echo", "{n}"}},
	} {
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, append([]string{"fanout"}, tc.args...)...); errorCode(err) != tc.code {
			t.Errorf("%v: %v, want %s", tc.args, err, tc.code)
		}
	}
	if len(f.sent) != 0 {
		t.Errorf("a refused run sent %d intents", len(f.sent))
	}
}

// fanoutMachines reads which machines a run made and destroyed.
func fanoutMachines(t *testing.T, f *fakeForged) (made, destroyed []string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, in := range f.sent {
		name, _ := in.Arguments["machine"].(string)
		switch in.Capability {
		case capability.MachineCreateV1:
			if in.Arguments["no_credentials"] != true || in.Arguments["no_agent_credentials"] != true {
				t.Errorf("%s was made with credentials: %v", name, in.Arguments)
			}
			made = append(made, name)
		case capability.MachineDeleteV1:
			destroyed = append(destroyed, name)
		}
	}
	slices.Sort(made)
	slices.Sort(destroyed)
	return made, slices.Compact(destroyed)
}

func TestFanoutDestroysItsMachinesWhenEverythingFails(t *testing.T) {
	f := setupFanoutForged(t)
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		if op.Capability == capability.MachineExecV1 {
			return map[string]any{"machine": opArgsMap(op)["machine"], "status": 1, "stderr": "no disk\n"}, true
		}
		return map[string]any{"state": "running"}, true
	}
	stdout, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "fanout", "--machines", "9", "--jobs", "0-1", "--name", "crew", "-o", "json", "--", "echo", "{n}")
	if errorCode(err) != "SW_FANOUT_FAILED" {
		t.Fatalf("run: %v", err)
	}
	made, destroyed := fanoutMachines(t, f)
	if !slices.Equal(made, destroyed) || len(made) < 2 || made[0] != "boat/crew-01" {
		t.Errorf("made %v and destroyed %v", made, destroyed)
	}
	var record fanoutRecord
	if err := json.Unmarshal([]byte(stdout), &record); err != nil || record.Done != 0 || record.Total != 2 || record.Jobs[0].Error == "" || len(record.LeftRunning) != 0 {
		t.Errorf("record: %v %s", err, stdout)
	}
}

func TestFanoutDestroysItsMachinesWhenCancelled(t *testing.T) {
	f := setupFanoutForged(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var once sync.Once
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		if op.Capability == capability.MachineCreateV1 {
			// Ctrl-C while the machines are being made.
			once.Do(cancel)
		}
		return map[string]any{"state": "running"}, true
	}
	root := NewRootCommand(Dependencies{Out: io.Discard, ErrOut: io.Discard, DaemonSocket: f.socket, IntentDir: f.intents, DevRunner: &devHybridRunner{}})
	root.SetArgs([]string{"fanout", "--machines", "3", "--jobs", "0-9", "--name", "crew", "--", "echo", "{n}"})
	err := root.ExecuteContext(ctx)
	if errorCode(err) != "SW_FANOUT_CANCELLED" {
		t.Fatalf("run: %v", err)
	}
	made, destroyed := fanoutMachines(t, f)
	if !slices.Equal(made, destroyed) || len(made) == 0 {
		t.Errorf("made %v and destroyed %v", made, destroyed)
	}
}

// swd asks for approval to delete a machine it no longer lists. That machine is gone, and is
// not reported as left running; one that is listed is.
func TestFanoutKnowsAMachineThatIsAlreadyGone(t *testing.T) {
	f := setupFanoutForged(t)
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		if op.Capability != capability.MachineDeleteV1 {
			return nil, false
		}
		f.settleAs = map[string]contract.OperationState{op.ID: contract.OperationStateFailed}
		op.State = contract.OperationStateFailed
		return map[string]any{"state": "failed", "error": map[string]any{"code": "failed", "reason": "SW_APPROVAL_REQUIRED", "message": "approval is needed"}}, true
	}
	row := f.rows[0]
	row.ProviderInstance, row.Observed = "boat", "running"
	row.Fleet.Name = "crew-01"
	f.rows = append(f.rows, row)
	fleet := &fanoutFleet{access: newDaemonAccess(f.socket, f.intents, io.Discard), instance: "boat", absent: map[string]bool{}, waitDestroyed: true}
	if pending, err := fleet.Destroy(t.Context(), "crew-02"); err != nil || pending != "" {
		t.Errorf("a machine that is gone: %q %v", pending, err)
	}
	if _, err := fleet.Destroy(t.Context(), "crew-01"); err == nil {
		t.Error("a machine that still runs was reported destroyed")
	}
}

func TestFanoutDestroyFailsFastOnPermanentRefusal(t *testing.T) {
	for _, reason := range []string{"SW_POLICY_DENIED", "SW_FORBIDDEN", "SW_AUTH_REQUIRED", "SW_INVALID_ARGUMENT"} {
		t.Run(reason, func(t *testing.T) {
			f := setupFanoutForged(t)
			var deletes atomic.Int32
			f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
				if op.Capability != capability.MachineDeleteV1 {
					return nil, false
				}
				deletes.Add(1)
				f.settleAs = map[string]contract.OperationState{op.ID: contract.OperationStateFailed}
				op.State = contract.OperationStateFailed
				return map[string]any{"state": "failed", "error": map[string]any{"code": "failed", "reason": reason, "message": "refused"}}, true
			}
			fleet := &fanoutFleet{access: newDaemonAccess(f.socket, f.intents, io.Discard), instance: "boat", absent: map[string]bool{}, waitDestroyed: true}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, err := fleet.Destroy(ctx, "crew-01"); cliErrorCode(err) != reason {
				t.Errorf("%s: got %v, want code %s", reason, err, reason)
			}
			if got := deletes.Load(); got != 1 {
				t.Errorf("%s: retried delete %d times, want 1", reason, got)
			}
		})
	}

	t.Run("retries transient rate limit", func(t *testing.T) {
		f := setupFanoutForged(t)
		var deletes atomic.Int32
		f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
			if op.Capability != capability.MachineDeleteV1 {
				return nil, false
			}
			if deletes.Add(1) == 1 {
				f.settleAs = map[string]contract.OperationState{op.ID: contract.OperationStateFailed}
				op.State = contract.OperationStateFailed
				return map[string]any{"state": "failed", "error": map[string]any{"code": "failed", "reason": "SW_PROVIDER_RATE_LIMITED", "message": "slow down"}}, true
			}
			return map[string]any{"state": "running"}, true
		}
		fleet := &fanoutFleet{access: newDaemonAccess(f.socket, f.intents, io.Discard), instance: "boat", absent: map[string]bool{}, waitDestroyed: true}
		if _, err := fleet.Destroy(t.Context(), "crew-01"); err != nil {
			t.Errorf("transient delete failed: %v", err)
		}
		if got := deletes.Load(); got != 2 {
			t.Errorf("deletes = %d, want 2", got)
		}
	})
}

func TestFanoutGoneCoalescesConcurrentReads(t *testing.T) {
	f := setupFanoutForged(t)
	var reads atomic.Int32
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	prev := f.extraHandler
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/views/machines" && r.URL.Query().Get("cursor") == "" {
			if reads.Add(1) == 1 {
				entered <- struct{}{}
				<-release
			}
		}
		return prev(w, r)
	}
	fleet := &fanoutFleet{access: newDaemonAccess(f.socket, f.intents, io.Discard), instance: "boat", absent: map[string]bool{}}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			if !fleet.gone(t.Context(), fmt.Sprintf("crew-%02d", i)) {
				t.Errorf("crew-%02d reported present", i)
			}
		})
	}
	<-entered
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		fleet.goneMu.Lock()
		inFlight := fleet.goneInFlight
		fleet.goneMu.Unlock()
		if inFlight != nil && inFlight.waiters.Load() == 7 {
			break
		}
		runtime.Gosched()
	}
	close(release)
	wg.Wait()
	if !fleet.gone(t.Context(), "crew-99") {
		t.Error("crew-99 reported present")
	}
	if got := reads.Load(); got != 1 {
		t.Errorf("machines view read %d times, want 1", got)
	}
}

// The command waits for its machines to go, and leaves a delete swd has begun to it only with --no-wait.
func TestFanoutLeavesABegunDeleteToTheDaemon(t *testing.T) {
	for _, wait := range []bool{false, true} {
		f := setupFanoutForged(t)
		f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
			if op.Capability == capability.MachineDeleteV1 && !wait {
				t.Error("the command followed a delete to its end")
			}
			return map[string]any{"state": "running"}, true
		}
		fleet := &fanoutFleet{access: newDaemonAccess(f.socket, f.intents, io.Discard), instance: "boat", absent: map[string]bool{}, waitDestroyed: wait}
		pending, err := fleet.Destroy(t.Context(), "crew-01")
		if err != nil || (pending != "") == wait {
			t.Errorf("wait=%v: %q %v", wait, pending, err)
		}
	}
}

// An older swd can give up on a slow machine, so only one of this build is left to it.
func TestFanoutWaitsForADaemonOfAnotherBuild(t *testing.T) {
	was := version.Commit
	version.Commit = "c0ffee"
	t.Cleanup(func() { version.Commit = was })
	for build, want := range map[string]bool{"swd v1.4.0 c0ffee": true, "swd v1.4.0 aaaa": false, "": false} {
		f := setupFanoutForged(t)
		providers := f.extraHandler
		f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/v1/daemon" {
				return providers(w, r)
			}
			f.write(w, http.StatusOK, map[string]any{
				"contract_version": 8, "view": "daemon", "cursor": f.authority + ":1:1", "arguments": map[string]string{"daemon": f.authority},
				"rows": []any{map[string]any{"key": "daemon", "current": map[string]any{"daemon": f.authority, "epoch": 1, "build": build}}},
			})
			return true
		}
		if got := daemonIsThisBuild(t.Context(), newDaemonAccess(f.socket, f.intents, io.Discard)); got != want {
			t.Errorf("%q: %v", build, got)
		}
		f.flatResult = func(*contract.Operation) (map[string]any, bool) { return map[string]any{"state": "running"}, true }
		stdout, _, _ := runCLIWithFake(t, f, &devHybridRunner{}, "fanout", "--no-wait", "--jobs", "0", "--name", "crew", "-o", "json", "--", "true")
		var record fanoutRecord
		if err := json.Unmarshal([]byte(stdout), &record); err != nil || (len(record.Destroying) > 0) != want || record.Machines[0].Destroyed == want {
			t.Errorf("%q: %v %s", build, err, stdout)
		}
	}
}

func TestFanoutMakesMachinesOfTheSizeAsked(t *testing.T) {
	f := setupFanoutForged(t)
	f.flatResult = func(*contract.Operation) (map[string]any, bool) { return map[string]any{"state": "running"}, true }
	_, _, _ = runCLIWithFake(t, f, &devHybridRunner{}, "fanout", "--memory-mib", "16384", "--jobs", "0", "--name", "crew", "--", "true")
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, in := range f.sent {
		if in.Capability == capability.MachineCreateV1 && fmt.Sprint(in.Arguments["memory_mib"]) != "16384" {
			t.Errorf("made with %v", in.Arguments)
		}
	}
}

// A run names new machines around those already there, and takes them over only with --reuse.
func TestFanoutChoosesMachines(t *testing.T) {
	var view machinesView
	view.order = []string{"boat", "other"}
	for _, m := range []struct{ instance, name, state string }{
		{"boat", "crew-01", "stopped"}, {"boat", "crew-03", "running"}, {"boat", "crew-x", "running"}, {"other", "crew-02", "running"},
	} {
		row := viewMachine{Source: m.instance, ProviderInstance: m.instance, Observed: m.state}
		row.Fleet.Name = m.name
		view.rows = append(view.rows, row)
	}
	fresh := fanoutFlags{machines: 3, prefix: "crew"}
	fresh.chooseMachines(view, "boat", 10)
	if !slices.Equal(fresh.names, []string{"crew-02", "crew-04", "crew-05"}) || len(fresh.reused) != 0 {
		t.Errorf("a new run took %v (%v)", fresh.names, fresh.reused)
	}
	again := fanoutFlags{machines: 3, prefix: "crew", reuse: "crew"}
	again.chooseMachines(view, "boat", 10)
	if !slices.Equal(again.names, []string{"crew-03", "crew-01", "crew-02"}) || !again.reused["crew-03"] || again.reused["crew-01"] {
		t.Errorf("--reuse took %v (%v)", again.names, again.reused)
	}
	one := fanoutFlags{machines: 3, prefix: "crew", reuse: "crew"}
	one.chooseMachines(view, "boat", 1)
	if !slices.Equal(one.names, []string{"crew-03"}) {
		t.Errorf("one job took %v", one.names)
	}
}

func mustDigest(t *testing.T, document map[string]any) string {
	t.Helper()
	digest, err := kernel.DigestOf(document)
	if err != nil {
		t.Fatal(err)
	}
	return string(digest)
}

func TestFanoutStartGatePaces429WithoutThunderingHerd(t *testing.T) {
	oldWait, oldSpacing, oldBusy := fanoutStartWait, fanoutStartSpacing, fanoutBusyWait
	fanoutStartWait = 40 * time.Millisecond
	fanoutStartSpacing = 20 * time.Millisecond
	fanoutBusyWait = 20 * time.Millisecond
	t.Cleanup(func() {
		fanoutStartWait, fanoutStartSpacing, fanoutBusyWait = oldWait, oldSpacing, oldBusy
	})

	var gate fanoutStartGate
	deadline := time.Now().Add(2 * time.Second)
	err429 := clierror.New("SW_PROVIDER_RATE_LIMITED", "too many requests (HTTP 429)")
	t0 := time.Now()

	// Wave 1: all three callers receive epoch 0 and hit 429 together.
	for range 3 {
		epoch, err := gate.ready(t.Context(), deadline)
		if err != nil || epoch != 0 {
			t.Fatalf("wave 1 ready: epoch=%d err=%v", epoch, err)
		}
	}
	for range 3 {
		if refused := gate.limited(0, err429, t0); refused != nil {
			t.Fatalf("unexpected refusal on passing 429: %v", refused)
		}
	}
	if gate.epoch != 1 || gate.backoff != 40*time.Millisecond {
		t.Fatalf("gate after wave 1: epoch=%d backoff=%v, want 1 and 40ms", gate.epoch, gate.backoff)
	}

	// Next wave wakes staggered, not all at once.
	times := make([]time.Time, 3)
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Go(func() {
			epoch, err := gate.ready(t.Context(), deadline)
			if err != nil || epoch != 1 {
				t.Errorf("caller %d ready: epoch=%d err=%v", i, epoch, err)
			}
			times[i] = time.Now()
		})
	}
	wg.Wait()
	slices.SortFunc(times, func(a, b time.Time) int { return a.Compare(b) })
	if gap := times[0].Sub(t0); gap < 30*time.Millisecond {
		t.Errorf("first retry fired after %v, want >= 30ms", gap)
	}
	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap < 10*time.Millisecond {
			t.Errorf("retry %d followed retry %d after only %v, want staggered spacing", i, i-1, gap)
		}
	}

	// A success after openAt clears pacing.
	gate.succeeded(1)
	if !gate.openAt.IsZero() || gate.backoff != 0 {
		t.Errorf("gate did not reset after success: openAt=%v backoff=%v", gate.openAt, gate.backoff)
	}

	// A permanent refusal wakes sleeping peers immediately.
	if refused := gate.limited(1, err429, time.Now()); refused != nil {
		t.Fatalf("limited: %v", refused)
	}
	errQuota := clierror.New("SW_PROVIDER_RATE_LIMITED", "You used all 60 sandbox starts included in the last hour.")
	done := make(chan error, 1)
	go func() {
		_, err := gate.ready(t.Context(), time.Now().Add(time.Minute))
		done <- err
	}()
	waitDeadline := time.Now().Add(time.Second)
	for time.Now().Before(waitDeadline) {
		gate.mu.Lock()
		waiting := gate.wake != nil
		gate.mu.Unlock()
		if waiting {
			break
		}
		runtime.Gosched()
	}
	gate.refuse(errQuota)
	select {
	case err := <-done:
		if !errors.Is(err, errQuota) {
			t.Errorf("refused peer got %v, want %v", err, errQuota)
		}
	case <-time.After(time.Second):
		t.Fatal("refused peer did not wake immediately")
	}
}

func TestFanoutTreePacksDisjointDeltasInParallel(t *testing.T) {
	root := t.TempDir()
	writeSyncTree(t, root, map[string]syncTestFile{"a.txt": {data: "alpha\n"}, "b.txt": {data: "beta\n"}})
	entries, _, err := listFanoutFiles(t.Context(), runner.ExecRunner{}, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := newFanoutTree(t.Context(), entries, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	bothEntered := make(chan struct{})
	var entered atomic.Int32
	tree.packHook = func(have string) {
		calls.Add(1)
		if have == "base-a" || have == "base-b" {
			if entered.Add(1) == 2 {
				close(bothEntered)
			}
			select {
			case <-bothEntered:
			case <-time.After(5 * time.Second):
				t.Errorf("disjoint delta %q blocked behind another pack", have)
			}
		}
	}

	var a, b *fanoutArchive
	var wg sync.WaitGroup
	wg.Go(func() { a = tree.archiveFor("base-a") })
	wg.Go(func() { b = tree.archiveFor("base-b") })
	wg.Wait()
	if a.err != nil || b.err != nil || a == b {
		t.Fatalf("disjoint archives: a=%+v b=%+v", a, b)
	}
	if calls.Load() != 2 {
		t.Errorf("pack called %d times for 2 disjoint keys, want 2", calls.Load())
	}

	// Identical keys coalesce to the same cached archive without repacking.
	a2 := tree.archiveFor("base-a")
	if a2 != a || calls.Load() != 2 {
		t.Errorf("identical key repacked or returned different archive: same=%v calls=%d", a2 == a, calls.Load())
	}

	// Archive decompresses cleanly.
	raw, err := os.Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	zr, err := gzip.NewReader(raw)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer func() { _ = zr.Close() }()
	tr := tar.NewReader(zr)
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		if hdr.Name == "a.txt" {
			found = true
		}
	}
	if !found {
		t.Errorf("packed archive missing a.txt")
	}
}

func TestFanoutUnpackExactOutputAndSelfLink(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	writeFile := func(name, body string) {
		t.Helper()
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(".sw-fanout/run/123/output", "real output\n")
	writeFile(".sw-fanout/user.txt", "user data\n")
	writeFile("out/a.txt", "hello world")
	if err := tw.WriteHeader(&tar.Header{Name: "out/a.txt", Typeflag: tar.TypeLink, Linkname: "out/a.txt"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	fleet := &fanoutFleet{staging: t.TempDir(), collect: []string{"out/*"}}
	res, err := fleet.unpack("1", 123, bytes.NewReader(buf.Bytes()), fanout.Result{})
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}
	defer fleet.Discard(res)
	if res.Output != "real output\n" {
		t.Errorf("output = %q, want %q", res.Output, "real output\n")
	}
	requireFile(t, filepath.Join(res.Dir, "a.txt"), "hello world")
	requireFile(t, filepath.Join(res.Dir, ".sw-fanout", "user.txt"), "user data\n")
}

func TestFanoutReportNoWaitDestroyingWording(t *testing.T) {
	var noWait strings.Builder
	renderFanoutMachines(&noWait, fanoutRecord{
		JobsMS:     10000,
		ElapsedMS:  10200,
		Destroying: []string{"boat/m2", "boat/m3"},
		Machines: []fanoutMachineRecord{
			{Machine: "boat/m1", Destroyed: true},
			{Machine: "boat/m2", DestroyOperation: "op_2"},
			{Machine: "boat/m3", DestroyOperation: "op_3"},
		},
	})
	got := noWait.String()
	if !strings.Contains(got, "1 machine destroyed\n") {
		t.Errorf("no-wait report missing standalone mid-run destroyed line: %q", got)
	}
	if !strings.Contains(got, "swd is destroying 2 machines (handed over 0.2s after the last job)") {
		t.Errorf("no-wait report missing hand-over timing: %q", got)
	}

	var waited strings.Builder
	renderFanoutMachines(&waited, fanoutRecord{
		JobsMS:    10000,
		ElapsedMS: 15000,
		Machines: []fanoutMachineRecord{
			{Machine: "boat/m1", Destroyed: true},
			{Machine: "boat/m2", Destroyed: true},
		},
	})
	if !strings.Contains(waited.String(), "2 machines destroyed, 5.0s after the last job") {
		t.Errorf("waited report = %q", waited.String())
	}
}
