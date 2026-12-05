package landqueue

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

// TestMain points git at an empty global configuration, so that no hook or signing setting of
// the host reaches the temporary repositories, and gives commits a fixed identity.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "landqueue-git")
	if err != nil {
		panic(err)
	}
	global := filepath.Join(dir, "gitconfig")
	if err := os.WriteFile(global, nil, 0o600); err != nil {
		panic(err)
	}
	for k, v := range map[string]string{
		"GIT_CONFIG_GLOBAL": global, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
		"GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
	} {
		_ = os.Setenv(k, v)
	}
	// Every test starts from the default harness profile, gates, whatever the caller exports:
	// make pre-push runs these tests with FORGE_HARNESS_PROFILE=dist. A test that means
	// a profile sets it with t.Setenv.
	_ = os.Unsetenv(HarnessProfileEnv)
	// And from lanes that build at once, whatever a host with little memory exports.
	_ = os.Unsetenv(HarnessSerialEnv)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// fixture is a repository with a primary checkout on main and a worktree for each branch.
type fixture struct {
	t       *testing.T
	root    string
	primary string
	out     *syncBuffer
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	// The resolved path: git prints the real one, which on macOS is under /private/var, and
	// the queue judges and records the paths git prints.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, root: root, primary: filepath.Join(root, "primary"), out: &syncBuffer{}}
	f.git(root, "init", "-q", "-b", "main", f.primary)
	f.commit(f.primary, "first", map[string]string{"a.txt": "one\n", "b.txt": "one\n"})
	return f
}

func (f *fixture) git(dir string, args ...string) string {
	f.t.Helper()
	out, err := git(dir, args...)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *fixture) write(dir string, files map[string]string) {
	f.t.Helper()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
}

// commit writes the files in dir and commits them, answering the new commit.
func (f *fixture) commit(dir, subject string, files map[string]string) string {
	f.t.Helper()
	f.write(dir, files)
	f.git(dir, "add", "-A")
	f.git(dir, "commit", "-q", "-m", subject)
	return f.git(dir, "rev-parse", "HEAD")
}

// branch makes a worktree for a new branch from main with one commit of files, and answers
// the worktree's path.
func (f *fixture) branch(name string, files map[string]string) string {
	f.t.Helper()
	dir := filepath.Join(f.root, name)
	f.git(f.primary, "worktree", "add", "-q", "-b", name, dir, "main")
	f.commit(dir, "feat: "+name, files)
	return dir
}

func (f *fixture) rev(ref string) string {
	f.t.Helper()
	return f.git(f.primary, "rev-parse", ref)
}

func (f *fixture) queue(check CheckFunc) *Queue {
	return &Queue{Dir: f.primary, Checks: check, Generate: noGenerate, Out: f.out, now: time.Now}
}

func (f *fixture) state() string {
	return filepath.Join(f.primary, ".git", "somewhere")
}

func (f *fixture) records() []Record {
	f.t.Helper()
	recs, err := ReadRecords(filepath.Join(f.state(), landsFile), f.out)
	if err != nil {
		f.t.Fatal(err)
	}
	return recs
}

func noGenerate(context.Context, string, io.Writer) error { return nil }

func passing(context.Context, string, Tier, io.Writer) error { return nil }

func failing(context.Context, string, Tier, io.Writer) error { return errors.New("a test failed") }

// counting is a passing check that counts its runs.
func counting(n *atomic.Int32) CheckFunc {
	return func(context.Context, string, Tier, io.Writer) error {
		n.Add(1)
		return nil
	}
}

func TestALandFastForwardsMainAndRecordsIt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dir := f.branch("lane/core/k1", map[string]string{"k1.txt": "k1\n"})
	orig := f.git(dir, "rev-parse", "HEAD")
	gitDir := f.git(dir, "rev-parse", "--absolute-git-dir")
	if err := os.WriteFile(filepath.Join(gitDir, "sw-lane"), []byte("core\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := f.commit(f.primary, "docs: on main", map[string]string{"main.txt": "m\n"})

	rec, err := f.queue(passing).Land(t.Context(), "lane/core/k1", Smoke)
	if err != nil {
		t.Fatalf("land: %v\n%s", err, f.out)
	}
	head := f.git(dir, "rev-parse", "HEAD")
	if f.rev("main") != head || f.git(dir, "rev-parse", "HEAD~1") != base {
		t.Fatalf("main %s, branch %s: want main fast-forwarded to the branch rebased on %s", f.rev("main"), head, base)
	}
	if _, err := os.Stat(filepath.Join(f.primary, "k1.txt")); err != nil {
		t.Fatalf("the primary checkout lacks the landed file: %v", err)
	}
	recs := f.records()
	if len(recs) != 1 {
		t.Fatalf("records %+v, want one", recs)
	}
	r := recs[0]
	if r.Result != Landed || r.Branch != "lane/core/k1" || r.Lane != "core" || r.Worktree != dir || r.Orig != orig ||
		r.Base != base || r.Head != head || len(r.Commits) != 1 || r.Commits[0] != head ||
		r.TierAsked != Smoke || r.TierRun != Smoke || r.Checks != ChecksRan || r.LockWaitMS != 0 {
		t.Fatalf("record %+v", r)
	}
	if rec.Result != Landed {
		t.Fatalf("returned record %+v", rec)
	}
	if _, err := os.Stat(filepath.Join(f.state(), inProgressFile)); !os.IsNotExist(err) {
		t.Fatalf("land-in-progress.json left behind: %v", err)
	}
}

func TestLandPreservesAMergeThatAlreadyContainsMain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.branch("upstream", map[string]string{"upstream.txt": "upstream"})
	const branch = "lane/orchestrator/integration"
	dir := f.branch(branch, map[string]string{"local.txt": "local"})
	f.git(dir, "merge", "--no-ff", "-m", "merge upstream", "upstream")
	merged := f.git(dir, "rev-parse", "HEAD")

	if _, err := f.queue(passing).Land(t.Context(), branch, Smoke); err != nil {
		t.Fatal(err)
	}
	if tip := f.rev("main"); tip != merged {
		t.Fatalf("main = %s, want the verified merge commit %s", tip, merged)
	}
}

func TestTwoLandsSerialiseAndTheSecondWaits(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	first := f.branch("first", map[string]string{"first.txt": "1\n"})
	f.branch("second", map[string]string{"second.txt": "2\n"})
	started, release := make(chan struct{}), make(chan struct{})
	start := sync.OnceFunc(func() { close(started) })
	// The first land's check holds the queue's lock until the second land is waiting for it.
	slow := func(_ context.Context, dir string, _ Tier, _ io.Writer) error {
		if dir == first {
			start()
			<-release
		}
		return nil
	}
	q := f.queue(slow)
	// The queue's clock runs ahead by what the test adds, so the second land's wait is
	// at least what the test moves it on while the second land waits.
	var ahead atomic.Int64
	q.now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	waiting := make(chan struct{})
	q.onWait = sync.OnceFunc(func() { close(waiting) })
	var wg sync.WaitGroup
	errs := make([]error, 2)
	firstDone := make(chan struct{})
	wg.Go(func() {
		defer close(firstDone)
		_, errs[0] = q.Land(t.Context(), "first", Smoke)
	})
	// A first land that ends before its check, or a check that never knows it, fails here and
	// does not hang the package to its timeout, as it did on macOS when the check's path was
	// the resolved one.
	select {
	case <-started:
	case <-firstDone:
		t.Fatalf("the first land ended before its check held the lock: %v\n%s", errs[0], f.out)
	}
	secondDone := make(chan struct{})
	wg.Go(func() {
		defer close(secondDone)
		_, errs[1] = q.Land(t.Context(), "second", Smoke)
	})
	select {
	case <-waiting:
		ahead.Add(int64(2 * time.Second))
	case <-secondDone:
		t.Errorf("the second land ended while the first held the lock\n%s", f.out)
	case <-time.After(10 * time.Second):
		t.Errorf("the second land did not wait for the lock\n%s", f.out)
	}
	close(release)
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	recs := f.records()
	if len(recs) != 2 || recs[0].Branch != "first" || recs[1].Branch != "second" {
		t.Fatalf("records %+v", recs)
	}
	if recs[0].LockWaitMS != 0 || recs[1].LockWaitMS < 2000 {
		t.Fatalf("lock waits %d and %d ms: want none, then at least 2000", recs[0].LockWaitMS, recs[1].LockWaitMS)
	}
	if recs[1].Base != recs[0].Head || f.rev("main") != recs[1].Head {
		t.Fatalf("the second land should rebase on the first: %+v", recs)
	}
	if !strings.Contains(f.out.String(), "waiting for the lock, held by the land of first") {
		t.Fatalf("output:\n%s", f.out)
	}
}

// Each failure leaves the branch at its original tip and main where it was.
func TestAFailedLandLeavesTheBranchAndMain(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		conflict bool
		check    func(t *testing.T, cancel context.CancelFunc) CheckFunc
		want     Result
	}{
		{name: "conflict", conflict: true, check: func(*testing.T, context.CancelFunc) CheckFunc { return passing }, want: Conflict},
		{name: "failed check", check: func(*testing.T, context.CancelFunc) CheckFunc { return failing }, want: CheckFailed},
		{name: "interrupt", check: interruptedCheck, want: Interrupted},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			dir := f.branch("k", map[string]string{"a.txt": "branch\n"})
			orig := f.git(dir, "rev-parse", "HEAD")
			if c.conflict {
				f.commit(f.primary, "fix: on main", map[string]string{"a.txt": "main\n"})
			} else {
				f.commit(f.primary, "docs: on main", map[string]string{"main.txt": "m\n"})
			}
			main := f.rev("main")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			_, err := f.queue(c.check(t, cancel)).Land(ctx, "k", Smoke)
			if err == nil {
				t.Fatal("the land succeeded")
			}
			if tip := f.git(dir, "rev-parse", "HEAD"); tip != orig {
				t.Fatalf("branch at %s, want its original tip %s\n%s", tip, orig, f.out)
			}
			if f.rev("main") != main {
				t.Fatal("main moved")
			}
			if rebasing(dir) || f.git(dir, "status", "--porcelain") != "" {
				t.Fatal("the worktree is not clean")
			}
			recs := f.records()
			if len(recs) != 1 || recs[0].Result != c.want {
				t.Fatalf("records %+v, want one %s", recs, c.want)
			}
			if !c.conflict && !strings.Contains(f.out.String(), "the rebased tip was") {
				t.Fatalf("the rebased tip is not printed:\n%s", f.out)
			}
		})
	}
}

// interruptedCheck runs a real process group, a shell that starts a sleep, and cancels the
// land once the shell runs, as SIGINT would; the test then checks that the group is gone.
func interruptedCheck(t *testing.T, cancel context.CancelFunc) CheckFunc {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), "pid")
	check := CommandCheck(func(Tier) []string {
		return []string{"sh", "-c", "echo $$ >" + pidFile + "; sleep 60 & wait"}
	})
	return func(ctx context.Context, dir string, tier Tier, out io.Writer) error {
		go func() {
			if !wait.For(10*time.Second, func() bool {
				data, err := os.ReadFile(pidFile)
				return err == nil && bytes.HasSuffix(data, []byte("\n"))
			}) {
				t.Error("the check did not write its PID file")
			}
			cancel()
		}()
		err := check(ctx, dir, tier, out)
		data, rerr := os.ReadFile(pidFile)
		if rerr != nil {
			t.Error(rerr)
			return err
		}
		pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
		// The SIGKILLed sleep is gone once its new parent reaps it, which takes a moment.
		var kerr error
		if !wait.For(5*time.Second, func() bool {
			kerr = syscall.Kill(-pid, 0)
			return errors.Is(kerr, syscall.ESRCH)
		}) {
			t.Errorf("the check's process group %d still runs: %v", pid, kerr)
		}
		return err
	}
}

func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return cmd.Process.Pid
}

// A land killed while it held the lock leaves land-in-progress.json; the next land restores
// the branch it names when the branch is as the killed land left it, and leaves it otherwise.
func TestTheNextLandRecoversAKilledLand(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		prepare func(f *fixture, dir, orig string) (head string)
		restore bool
		detail  string
	}{
		{
			name: "rebased", restore: true, detail: "restored k to its original tip",
			prepare: func(f *fixture, dir, _ string) string {
				f.git(dir, "rebase", "-q", "main")
				return f.git(dir, "rev-parse", "HEAD")
			},
		},
		{
			name: "killed during a rebase", restore: true, detail: "aborted its rebase",
			prepare: func(f *fixture, dir, orig string) string {
				f.commit(f.primary, "fix: clash", map[string]string{"b.txt": "main\n"})
				if _, err := git(dir, "rebase", "main"); err == nil || !rebasing(dir) {
					f.t.Fatal("want a rebase stopped at a conflict")
				}
				return orig
			},
		},
		{
			name: "moved since", detail: "moved since",
			prepare: func(f *fixture, dir, _ string) string {
				f.git(dir, "rebase", "-q", "main")
				head := f.git(dir, "rev-parse", "HEAD")
				f.commit(dir, "feat: more", map[string]string{"more.txt": "more\n"})
				return head
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			dir := f.branch("k", map[string]string{"b.txt": "branch\n"})
			orig := f.git(dir, "rev-parse", "HEAD")
			f.branch("other", map[string]string{"other.txt": "o\n"})
			f.commit(f.primary, "docs: on main", map[string]string{"main.txt": "m\n"})
			head := c.prepare(f, dir, orig)
			before := f.git(dir, "rev-parse", "HEAD")
			s := state{f.state()}
			if err := os.MkdirAll(s.dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := s.writeInProgress(inProgress{Branch: "k", Worktree: dir, Orig: orig, Head: head, PID: deadPID(t)}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.queue(passing).Land(t.Context(), "other", Smoke); err != nil {
				t.Fatalf("%v\n%s", err, f.out)
			}
			recs := f.records()
			if len(recs) != 2 || recs[0].Result != Recovered || recs[0].Branch != "k" || recs[1].Result != Landed {
				t.Fatalf("records %+v", recs)
			}
			if !strings.Contains(recs[0].Detail, c.detail) {
				t.Fatalf("detail %q, want %q", recs[0].Detail, c.detail)
			}
			want := before
			if c.restore {
				want = orig
			}
			if tip := f.git(dir, "rev-parse", "HEAD"); tip != want || rebasing(dir) {
				t.Fatalf("branch at %s, want %s", tip, want)
			}
			if _, err := os.Stat(s.path(inProgressFile)); !os.IsNotExist(err) {
				t.Fatal("land-in-progress.json left behind")
			}
		})
	}
}

// A pass at the same head at the tier or above it stands for the checks; a smoke pass does not
// stand for targeted.
func TestAPassAtTheSameHeadIsCached(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.branch("k", map[string]string{"k.txt": "k\n"})
	var runs atomic.Int32
	q := f.queue(counting(&runs))
	if _, err := q.Check(t.Context(), "k", Targeted); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	rec, err := q.Land(t.Context(), "k", Smoke)
	if err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if runs.Load() != 1 || rec.Checks != ChecksCached || rec.TierRun != Targeted || rec.CheckMS != 0 {
		t.Fatalf("runs %d, record %+v: want the targeted pass to stand for smoke", runs.Load(), rec)
	}

	f.branch("s", map[string]string{"s.txt": "s\n"})
	if _, err := q.Check(t.Context(), "s", Smoke); err != nil {
		t.Fatal(err)
	}
	if rec, err = q.Land(t.Context(), "s", Targeted); err != nil {
		t.Fatal(err)
	}
	if runs.Load() != 3 || rec.Checks != ChecksRan || rec.TierRun != Targeted {
		t.Fatalf("runs %d, record %+v: a smoke pass must not stand for targeted", runs.Load(), rec)
	}
}

// A change in the primary checkout that the fast-forward does not touch stays; one that it
// would overwrite stops the land, which names the file and restores the branch.
func TestADirtyPrimaryCheckout(t *testing.T) {
	t.Parallel()
	t.Run("apart", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		f.branch("k", map[string]string{"k.txt": "k\n"})
		f.write(f.primary, map[string]string{"b.txt": "local\n"})
		if _, err := f.queue(passing).Land(t.Context(), "k", Smoke); err != nil {
			t.Fatalf("%v\n%s", err, f.out)
		}
		if data, _ := os.ReadFile(filepath.Join(f.primary, "b.txt")); string(data) != "local\n" {
			t.Fatalf("the primary's own change is lost: %q", data)
		}
	})
	t.Run("overlapping", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		dir := f.branch("k", map[string]string{"b.txt": "branch\n"})
		orig := f.git(dir, "rev-parse", "HEAD")
		main := f.rev("main")
		f.write(f.primary, map[string]string{"b.txt": "local\n"})
		rec, err := f.queue(passing).Land(t.Context(), "k", Smoke)
		if err == nil || rec.Result != PrimaryDirty || !strings.Contains(rec.Detail, "b.txt") {
			t.Fatalf("record %+v, error %v", rec, err)
		}
		if f.rev("main") != main || f.git(dir, "rev-parse", "HEAD") != orig {
			t.Fatal("main moved or the branch was not restored")
		}
		if data, _ := os.ReadFile(filepath.Join(f.primary, "b.txt")); string(data) != "local\n" {
			t.Fatalf("the primary's own change is lost: %q", data)
		}
	})
}

// main moved after the rebase: the land rebases again, checks the new head and lands it.
func TestMainMovedDuringTheLand(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dir := f.branch("k", map[string]string{"k.txt": "k\n"})
	var runs atomic.Int32
	var moved string
	check := func(context.Context, string, Tier, io.Writer) error {
		if runs.Add(1) == 1 {
			moved = f.commit(f.primary, "docs: straight on main", map[string]string{"main.txt": "m\n"})
		}
		return nil
	}
	rec, err := f.queue(check).Land(t.Context(), "k", Smoke)
	if err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if runs.Load() != 2 || rec.Base != moved || f.rev("main") != rec.Head || f.git(dir, "rev-parse", "HEAD~1") != moved {
		t.Fatalf("runs %d, record %+v: want a second rebase on %s", runs.Load(), rec, moved)
	}
}

// With main checked out nowhere, the land moves the ref.
func TestMainCheckedOutNowhere(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.branch("k", map[string]string{"k.txt": "k\n"})
	f.git(f.primary, "switch", "-q", "--detach")
	rec, err := f.queue(passing).Land(t.Context(), "k", Smoke)
	if err != nil || f.rev("main") != rec.Head {
		t.Fatalf("record %+v, error %v", rec, err)
	}
}

func TestTheQueueRefuses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dir := f.branch("dirty", map[string]string{"d.txt": "d\n"})
	f.write(dir, map[string]string{"d.txt": "changed\n"})
	f.git(f.primary, "branch", "loose")
	main := f.rev("main")
	for branch, want := range map[string]string{
		"main":  "not one it lands",
		"dirty": "has changes",
		"loose": "checked out in no worktree",
	} {
		rec, err := f.queue(passing).Land(t.Context(), branch, Smoke)
		if err == nil || rec.Result != Refused || !strings.Contains(rec.Detail, want) {
			t.Errorf("%s: record %+v, want refused: %s", branch, rec, want)
		}
	}
	if f.rev("main") != main || len(f.records()) != 3 {
		t.Fatalf("main moved, or records %+v", f.records())
	}
}

// A generated register commit at the tip, left by an earlier check, is dropped and made
// again on the new main, so main holds one.
func TestTheGeneratedCommitIsDroppedAndMadeAgain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dir := f.branch("k", map[string]string{"k.txt": "k\n"})
	q := f.queue(passing)
	q.Generate = listingIndex
	if _, err := q.Check(t.Context(), "k", Smoke); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if trailer := f.git(dir, "log", "-1", "--format=%(trailers:key=Sw-Generated,valueonly)"); trailer != "registers" {
		t.Fatalf("the check left no generated commit at the tip: %q", trailer)
	}
	f.commit(f.primary, "docs: on main", map[string]string{"main.txt": "m\n"})
	rec, err := q.Land(t.Context(), "k", Smoke)
	if err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	generated := f.git(f.primary, "log", "--format=%H", "--grep=^Sw-Generated: registers$", "main")
	if len(strings.Fields(generated)) != 1 || len(rec.Commits) != 2 {
		t.Fatalf("generated commits on main %q, record commits %v: want one", generated, rec.Commits)
	}
	index, err := os.ReadFile(filepath.Join(f.primary, generatedFiles[0]))
	if err != nil || !strings.Contains(string(index), "main.txt") {
		t.Fatalf("index %q, %v: want it made on the new main", index, err)
	}
	if !strings.Contains(f.out.String(), "dropped the generated register commit") {
		t.Fatalf("output:\n%s", f.out)
	}
}

// listingIndex is a generator whose first register index lists every other tracked file, so
// that it changes whenever main gains one.
func listingIndex(_ context.Context, dir string, _ io.Writer) error {
	files, err := git(dir, "ls-files")
	if err != nil {
		return err
	}
	var kept []string
	for _, name := range strings.Fields(files) {
		if !slices.Contains(generatedFiles, name) {
			kept = append(kept, name)
		}
	}
	path := filepath.Join(dir, generatedFiles[0])
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(strings.Join(kept, "\n")+"\n"), 0o600)
}

func TestParallelWork(t *testing.T) {
	t.Parallel()
	end := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return end.Add(-time.Duration(h) * time.Hour) }
	one := []string{"c1"}
	records := []Record{
		{At: at(1), Worktree: "a", Result: Landed, Commits: one},
		{At: at(2), Worktree: "a", Result: Landed, Commits: one},
		{At: at(3), Worktree: "b", Result: Landed, Commits: one, LockWaitMS: 60000},
		{At: at(4), Worktree: "c", Result: Landed, Commits: one, LockWaitMS: 60001},
		{At: at(5), Worktree: "d", Result: Landed, Commits: []string{}},
		{At: at(6), Worktree: "e", Result: Recovered},
		{At: at(7), Worktree: "e", Result: Recovered, Unrestored: true},
		{At: at(8), Worktree: "f", Result: ChangedDuringCheck},
		{At: at(9), Worktree: "f", Result: CheckFailed, LockWaitMS: 70000},
		{At: at(25), Worktree: "g", Result: Landed, Commits: one, LockWaitMS: 90000},
		{At: end.Add(time.Minute), Worktree: "h", Result: Landed, Commits: one},
	}
	if got, want := ParallelWork(records, end), (Parallel{Agents: 3, Faults: 4, Lands: 4}); got != want {
		t.Fatalf("got %+v, want %+v: a, b and c landed; c's wait, e's unrestored recovery, f's change and f's wait are faults", got, want)
	}
	if got := ParallelWork(nil, end); got != (Parallel{Agents: 1}) {
		t.Fatalf("no records: %+v, want one agent", got)
	}
}

// A land prunes once after it moves main; a check and a refused land do not; a failed prune
// is said in one line and leaves the land landed.
func TestALandPrunesAfterItLands(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var calls []string
	summary, failure := "freed 3.0 GiB", error(nil)
	q := f.queue(passing)
	q.Prune = func(_ context.Context, dir string) (string, error) {
		calls = append(calls, dir)
		return summary, failure
	}

	f.branch("checked", map[string]string{"checked.txt": "c\n"})
	if _, err := q.Check(t.Context(), "checked", Smoke); err != nil || len(calls) != 0 {
		t.Fatalf("check: %v, pruned %q\n%s", err, calls, f.out)
	}
	f.branch("refused", map[string]string{"refused.txt": "r\n"})
	q.Checks = failing
	if rec, err := q.Land(t.Context(), "refused", Smoke); err == nil || rec.Result == Landed || len(calls) != 0 {
		t.Fatalf("failed land: %+v, %v, pruned %q", rec, err, calls)
	}
	if _, err := q.Land(t.Context(), "main", Smoke); err == nil || len(calls) != 0 {
		t.Fatalf("refused land: %v, pruned %q", err, calls)
	}

	q.Checks = passing
	if _, err := q.Land(t.Context(), "checked", Smoke); err != nil || len(calls) != 1 || calls[0] != f.primary {
		t.Fatalf("land: %v, pruned %q\n%s", err, calls, f.out)
	}
	if !strings.Contains(f.out.String(), "land: prune: freed 3.0 GiB\n") {
		t.Fatalf("no summary:\n%s", f.out)
	}

	f.branch("pruning-fails", map[string]string{"p.txt": "p\n"})
	summary, failure = "", errors.New("the disk is gone")
	rec, err := q.Land(t.Context(), "pruning-fails", Smoke)
	if err != nil || rec.Result != Landed || len(calls) != 2 || f.rev("main") != rec.Head {
		t.Fatalf("land with a failing prune: %+v, %v\n%s", rec, err, f.out)
	}
	if !strings.Contains(f.out.String(), "land: prune: the disk is gone\n") || strings.Count(f.out.String(), "land: prune:") != 2 {
		t.Fatalf("the failure was not said once:\n%s", f.out)
	}
}
