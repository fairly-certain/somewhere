package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/fanout"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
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

// The next call stops what a cancelled one left running, so a machine that lost a race is
// free for its next job.
func TestFanoutStopsWhatAnEarlierCallLeftRunning(t *testing.T) {
	b := newFanoutBench(t)
	b.command = []string{"true"}
	b.prepare(t)
	stray := exec.Command("setsid", "sh", "-c", "sleep 60")
	if err := stray.Start(); err != nil {
		t.Skipf("no setsid here: %v", err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		_ = stray.Process.Kill()
		t.Skip("no boot ID here")
	}
	note := fmt.Sprintf("999999999 %d %s", stray.Process.Pid, boot)
	if err := os.WriteFile(filepath.Join(b.work, fanoutControlDir, "pid"), []byte(note), 0o600); err != nil {
		t.Fatal(err)
	}
	b.job(t, "1")
	ended := make(chan struct{})
	go func() { _ = stray.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		_ = stray.Process.Kill()
		t.Error("the stray command still runs")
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
			if !strings.Contains(argv[2], "mv -f") {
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
	fleet := &fanoutFleet{access: newDaemonAccess(f.socket, f.intents, io.Discard), instance: "boat", absent: map[string]bool{}}
	if err := fleet.Destroy(t.Context(), "crew-02"); err != nil {
		t.Errorf("a machine that is gone: %v", err)
	}
	if err := fleet.Destroy(t.Context(), "crew-01"); err == nil {
		t.Error("a machine that still runs was reported destroyed")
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
