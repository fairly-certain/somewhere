package landqueue

import (
	"context"
	"errors"
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/tools/internal/lane"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// generatedTrailer marks the commit of regenerated register indexes that a land adds. A later
// land drops it before it rebases, and generates the indexes again on the new main.
const (
	generatedTrailer = "Sw-Generated"
	generatedValue   = "registers"
	generatedSubject = "docs(registers): generate the indexes"
)

// generatedFiles are the register indexes forge-register generate writes: the only files a
// generated commit may change, and the only files the queue commits.
var generatedFiles = []string{
	"docs/proposals/forge/core-platform/findings.md",
	"docs/proposals/forge/core-platform/implementation-log.md",
}

// Queue lands branches on the local main of the repository that holds Dir.
type Queue struct {
	// Dir is any directory inside the repository.
	Dir string
	// Checks runs the checks in a branch's worktree; MakeCheck by default.
	Checks CheckFunc
	// Generate regenerates the register indexes; GenerateRegisters by default.
	Generate GenerateFunc
	// Harness builds the new main's prebuilt harness after a land, off the queue's lock;
	// PopulateHarness by default, and nil builds nothing.
	Harness HarnessFunc
	// allowMerges switches the linear-history check off, for the test that proves the blob
	// check refuses a merge on its own.
	allowMerges bool
	// LaneCheck checks a lane's branch's paths after the rebase; ForgeLaneCheck by default,
	// and nil checks nothing.
	LaneCheck LaneCheckFunc
	// Ratchet checks that the rebased branch does not strictly regress any lower-is-better
	// static-debt, exemption, bound, poll or known-failure count above
	// cli/testdata/scorecard/thresholds.json; DefaultRatchet() by default, and nil checks
	// nothing.
	Ratchet RatchetFunc
	// Prune bounds the host's build caches after a land, off the queue's lock; nil prunes
	// nothing. forge-land sets it to make worktree-prune's defaults.
	Prune PruneFunc
	// Out takes the queue's progress and the checks' output.
	Out io.Writer

	now func() time.Time
	// onWait, when not nil, runs when a land finds the queue's lock held, once its wait
	// has begun on the queue's clock: a test's sign that the land is waiting.
	onWait func()
}

// New is a queue for the repository that holds dir, with the real checks.
func New(dir string, out io.Writer) *Queue {
	return &Queue{Dir: dir, Checks: MakeCheck(), Generate: GenerateRegisters, Harness: PopulateHarness, LaneCheck: ForgeLaneCheck, Ratchet: DefaultRatchet(), Out: out, now: time.Now}
}

func (q *Queue) say(format string, args ...any) {
	_, _ = fmt.Fprintf(q.Out, "land: "+format+"\n", args...)
}

// state finds and makes the queue's folder, forge/ in the common git directory.
func (q *Queue) state() (state, error) {
	common, err := git(q.Dir, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return state{}, err
	}
	dir := filepath.Join(common, "somewhere")
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- shared by every worktree of the repository.
		return state{}, err
	}
	return state{dir}, nil
}

// attempt is one land or check of one branch in its worktree.
type attempt struct {
	q     *Queue
	s     state
	dir   string
	rec   *Record
	track bool // keep land-in-progress.json up to date: a land does, a check does not
	group int  // the process group of the running check or generator
	start time.Time
}

func ms(d time.Duration) int64 { return d.Milliseconds() }

// validBranch refuses a missing branch name and main.
func validBranch(branch string) error {
	switch branch {
	case "":
		return errors.New("name the branch to land")
	case "main", "refs/heads/main":
		return errors.New("main is the branch the queue lands on, not one it lands")
	}
	return nil
}

// lockBranch takes the branch's lock, which a land and a check hold for the whole of their
// work on it.
func (q *Queue) lockBranch(ctx context.Context, s state, branch string) (*lock, error) {
	l, _, err := takeLock(ctx, s.branchLock(branch), func() {
		q.say("waiting for the check or land of %s that is running to end", branch)
	})
	return l, err
}

func (q *Queue) release(l *lock) {
	if err := l.release(); err != nil {
		q.say("release a lock: %v", err)
	}
}

// Land lands branch: see the package comment. It appends one record to lands.jsonl, and a
// second, earlier one when it restores a branch that a killed land left. The error is not nil
// when the record's result is not landed.
func (q *Queue) Land(ctx context.Context, branch string, tier Tier) (Record, error) {
	start := q.now()
	rec := Record{At: start.UTC(), Branch: branch, TierAsked: tier, Commits: []string{}}
	s, err := q.state()
	if err != nil {
		return rec, err
	}
	finish := func(result Result, err error) (Record, error) {
		rec.Result = result
		if err != nil {
			rec.Detail = err.Error()
		}
		rec.DurationMS = ms(q.now().Sub(start))
		if aerr := s.appendJSON(landsFile, rec); aerr != nil {
			err = errors.Join(err, aerr)
		}
		q.say("%s: %s", rec.Result, branch)
		return rec, err
	}
	if err := validBranch(branch); err != nil {
		return finish(Refused, err)
	}

	bl, err := q.lockBranch(ctx, s, branch)
	if err != nil {
		if ctx.Err() != nil {
			return finish(Interrupted, errors.New("interrupted while waiting for the branch's lock"))
		}
		return finish(Failed, fmt.Errorf("take the branch's lock: %w", err))
	}
	releaseBranch := sync.OnceFunc(func() { q.release(bl) })
	defer releaseBranch()
	// The wait is timed by the queue's clock, from when the lock is found held.
	var began time.Time
	l, _, err := takeLock(ctx, s.queueLock(), func() {
		holder := "another land"
		if p, ok, _ := s.readInProgress(); ok {
			holder = fmt.Sprintf("the land of %s, pid %d", p.Branch, p.PID)
		}
		q.say("waiting for the lock, held by %s", holder)
		began = q.now()
		if q.onWait != nil {
			q.onWait()
		}
	})
	var waited time.Duration
	if !began.IsZero() {
		waited = q.now().Sub(began)
	}
	rec.LockWaitMS = ms(waited)
	if err != nil {
		if ctx.Err() != nil {
			return finish(Interrupted, errors.New("interrupted while waiting for the lock"))
		}
		return finish(Failed, fmt.Errorf("take the lock: %w", err))
	}
	releaseQueue := sync.OnceFunc(func() { q.release(l) })
	defer releaseQueue()
	if rec.LockWaitMS > 0 {
		q.say("took the lock after %s", waited.Round(time.Millisecond))
	}
	if err := q.recoverStale(s, branch); err != nil {
		return finish(Failed, fmt.Errorf("restore the branch of a killed land: %w", err))
	}

	a, err := q.begin(s, &rec, start)
	if err != nil {
		return finish(Refused, err)
	}
	a.track = true
	if err := a.progress(); err != nil {
		return finish(Failed, err)
	}
	result, err := a.land(withGroupHook(ctx, a.started), tier)
	if result != Landed {
		restored, rerr := a.restore()
		if restored != "" {
			result = restored
		}
		err = errors.Join(err, rerr)
	}
	if cerr := s.clearInProgress(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	landed, err := finish(result, err)
	if result == Landed && err == nil {
		// main has moved and its record is written: the next land need not wait for the build,
		// and a kill during the build loses no record of the land. The prune goes first, to
		// free space for the build.
		releaseQueue()
		releaseBranch()
		q.pruneAfterLand(ctx)
		q.harnessAfterLand(ctx, s, landed)
	}
	return landed, err
}

// PruneFunc bounds the build caches of the host and of the repository that holds dir, and
// answers one line on what it freed, or "" when it freed nothing.
type PruneFunc func(ctx context.Context, dir string) (string, error)

// pruneAfterLand runs Prune and says what it freed. A failed prune leaves the land landed: it
// says why in one line and goes on.
func (q *Queue) pruneAfterLand(ctx context.Context) {
	if q.Prune == nil {
		return
	}
	summary, err := q.Prune(ctx, q.Dir)
	if summary != "" {
		q.say("prune: %s", summary)
	}
	if err != nil {
		q.say("prune: %v", err)
	}
}

// land runs steps 3 to 6 and answers the result; when it is not Landed, the caller restores
// the branch.
func (a *attempt) land(ctx context.Context, tier Tier) (Result, error) {
	for try := 1; ; try++ {
		// The lane, the linear history and the grants are judged before anything of the
		// branch's runs: the registers are generated after, by the primary checkout's tool.
		result, err := a.prepare()
		if err == nil {
			result, err = a.laneCheck(ctx)
		}
		if err == nil {
			result, err = a.regenerate(ctx)
		}
		if err == nil {
			result, err = a.ratchetCheck(ctx)
		}
		if err == nil {
			result, err = a.check(ctx, tier)
		}
		if err == nil {
			result, err = a.unchanged("before it moved main")
		}
		if err != nil {
			return result, err
		}
		moved, result, err := a.move()
		switch {
		case err != nil:
			return result, err
		case moved:
			a.q.say("main is now %.12s, with %d commits of %s", a.rec.Head, len(a.rec.Commits), a.rec.Branch)
			return Landed, nil
		case try == 1:
			a.q.say("main moved during the land: rebasing again")
		default:
			return Conflict, errors.New("main moved during the land, twice")
		}
	}
}

// Check runs steps 2 to 5 for branch, holding the branch's lock but not the queue's, and does
// not move main. When the checks pass it leaves the branch rebased and records the pass;
// otherwise it restores it.
func (q *Queue) Check(ctx context.Context, branch string, tier Tier) (Record, error) {
	start := q.now()
	rec := Record{At: start.UTC(), Branch: branch, TierAsked: tier, Commits: []string{}}
	s, err := q.state()
	if err != nil {
		return rec, err
	}
	if err := validBranch(branch); err != nil {
		rec.Result = Refused
		return rec, err
	}
	bl, err := q.lockBranch(ctx, s, branch)
	if err != nil {
		rec.Result = Interrupted
		return rec, err
	}
	defer q.release(bl)
	a, err := q.begin(s, &rec, start)
	if err != nil {
		rec.Result = Refused
		return rec, err
	}
	result, err := a.prepare()
	if err == nil {
		result, err = a.regenerate(ctx)
	}
	if err == nil {
		result, err = a.ratchetCheck(ctx)
	}
	if err == nil {
		result, err = a.check(ctx, tier)
	}
	rec.DurationMS = ms(q.now().Sub(start))
	if err != nil {
		restored, rerr := a.restore()
		if restored != "" {
			result = restored
		}
		rec.Result = result
		return rec, errors.Join(err, rerr)
	}
	q.say("passed: %s is left rebased on main %.12s, at %.12s", branch, rec.Base, rec.Head)
	return rec, nil
}

// begin finds branch's worktree and refuses a branch with no worktree and a worktree that is
// not clean.
func (q *Queue) begin(s state, rec *Record, start time.Time) (*attempt, error) {
	branch := rec.Branch
	w, ok, err := holding(q.Dir, strings.TrimPrefix(branch, "refs/heads/"))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%s is checked out in no worktree; the queue rebases a branch in its own worktree", branch)
	}
	rec.Worktree, rec.Orig, rec.Head = w.Path, w.Head, w.Head
	if rec.Lane, rec.NotLaneChecked, err = laneOf(branch, w.Path); err != nil {
		return nil, err
	}
	if rec.NotLaneChecked != "" {
		q.say("not lane-checked: %s", rec.NotLaneChecked)
	}
	// A configuration key that would let a builder run code inside the queue, or change what
	// git reports, stops the queue before it runs anything.
	common, err := git(w.Path, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return nil, err
	}
	bad, err := lane.UnsafeConfig(context.Background(), w.Path, lane.PrimaryHooks(common), runner.ExecRunner{})
	if err != nil {
		return nil, err
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("the repository's configuration holds keys that could run a program inside the queue or change what git reports; remove them and land again:\n  %s", strings.Join(bad, "\n  "))
	}
	if rebasing(w.Path) {
		return nil, fmt.Errorf("a rebase is in progress in %s", w.Path)
	}
	status, err := git(w.Path, "status", "--porcelain")
	if err != nil {
		return nil, err
	}
	if status != "" {
		return nil, fmt.Errorf("the worktree %s has changes; commit them or set them aside:\n%s", w.Path, status)
	}
	return &attempt{q: q, s: s, dir: w.Path, rec: rec, start: start}, nil
}

// progress writes land-in-progress.json for a land: the branch's original tip, the tip the
// queue last gave it and the process group it runs.
func (a *attempt) progress() error {
	if !a.track {
		return nil
	}
	return a.s.writeInProgress(inProgress{
		Branch: a.rec.Branch, Worktree: a.dir, Orig: a.rec.Orig, Head: a.rec.Head,
		PID: os.Getpid(), Group: a.group, Started: a.start.UTC(),
	})
}

// started records the process group of a check or generator the land starts.
func (a *attempt) started(pgid int) {
	a.group = pgid
	if err := a.progress(); err != nil {
		a.q.say("record the check's process group: %v", err)
	}
}

// mark records the branch's new tip as the one the queue gave it.
func (a *attempt) mark() error {
	head, err := git(a.dir, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	a.rec.Head = head
	return a.progress()
}

// changed says what changed in the worktree since the queue last moved the branch: another
// tip, or uncommitted changes. It is empty when nothing did.
func (a *attempt) changed() (string, error) {
	tip, err := git(a.dir, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	status, err := git(a.dir, "status", "--porcelain")
	if err != nil {
		return "", err
	}
	var what []string
	if tip != a.rec.Head {
		what = append(what, fmt.Sprintf("the tip is %s, not %s as the queue left it", tip, a.rec.Head))
	}
	if status != "" {
		what = append(what, "the worktree has changes: "+strings.Join(strings.Split(status, "\n"), ", "))
	}
	return strings.Join(what, "; "), nil
}

// unchanged fails with ChangedDuringCheck when the branch or its worktree changed under the
// queue.
func (a *attempt) unchanged(when string) (Result, error) {
	what, err := a.changed()
	if err != nil {
		return Failed, err
	}
	if what != "" {
		return ChangedDuringCheck, fmt.Errorf("%s changed under the queue, %s: %s", a.rec.Branch, when, what)
	}
	return "", nil
}

// tipIsGenerated says whether the tip commit is a generated register commit to drop: it
// carries the trailer and changes only the register indexes. A tip with the trailer that
// changes anything else is an error, for the queue must not drop someone's work.
func (a *attempt) tipIsGenerated() (bool, error) {
	trailer, err := git(a.dir, "log", "-1", "--format=%(trailers:key="+generatedTrailer+",valueonly)")
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(trailer) != generatedValue {
		return false, nil
	}
	files, err := gitPaths(a.dir, "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", "-z", "HEAD")
	if err != nil {
		return false, err
	}
	var others []string
	for _, f := range files {
		if !slices.Contains(generatedFiles, f) {
			others = append(others, f)
		}
	}
	if len(others) > 0 {
		return false, fmt.Errorf("the tip commit carries the trailer %s: %s but also changes %s, so it is not a generated commit the queue may drop; take the trailer out of its message and land again",
			generatedTrailer, generatedValue, strings.Join(others, ", "))
	}
	return true, nil
}

// prepare drops a generated register commit at the tip, rebases the branch on main and
// commits the regenerated register indexes.
func (a *attempt) prepare() (Result, error) {
	drop, err := a.tipIsGenerated()
	if err != nil {
		return Refused, err
	}
	if drop {
		// The worktree is clean, so the reset loses nothing but the generated commit.
		if _, err := git(a.dir, "reset", "-q", "--hard", "HEAD~1"); err != nil {
			return Failed, err
		}
		a.q.say("dropped the generated register commit at the tip")
		if err := a.mark(); err != nil {
			return Failed, err
		}
	}
	base, err := git(a.dir, "rev-parse", "refs/heads/main")
	if err != nil {
		return Failed, err
	}
	a.rec.Base = base
	// Integration branches may carry a second upstream parent. When main can already
	// fast-forward, keep that history. Scoped lanes still replay commits for grant checks.
	if a.rec.NotLaneChecked != "" {
		missing, err := git(a.dir, "rev-list", "--max-count=1", "HEAD.."+base)
		if err != nil {
			return Failed, err
		}
		if missing == "" {
			return a.listCommits()
		}
	}
	a.q.say("rebasing %s on main %.12s in %s", a.rec.Branch, base, a.dir)
	if _, err := git(a.dir, "rebase", "-q", base); err != nil {
		if rebasing(a.dir) {
			if _, aerr := git(a.dir, "rebase", "--abort"); aerr != nil {
				err = errors.Join(err, aerr)
			}
		}
		return Conflict, fmt.Errorf("rebase on main %.12s: %w", base, err)
	}
	if err := a.mark(); err != nil {
		return Failed, err
	}
	return a.listCommits()
}

// regenerate commits the regenerated register indexes, then lists the commits that land.
func (a *attempt) regenerate(ctx context.Context) (Result, error) {
	if ctx.Err() != nil {
		return Interrupted, ctx.Err()
	}
	if err := a.q.Generate(ctx, a.dir, a.q.Out); err != nil {
		result, err := CheckFailed, fmt.Errorf("generate the registers: %w", err)
		if ctx.Err() != nil {
			result, err = Interrupted, ctx.Err()
		}
		return result, errors.Join(err, a.discardGenerated())
	}
	if err := a.commitGenerated(); err != nil {
		return CheckFailed, errors.Join(err, a.discardGenerated())
	}
	return a.listCommits()
}

// listCommits records the commits main..HEAD that the land would add.
func (a *attempt) listCommits() (Result, error) {
	commits, err := git(a.dir, "rev-list", "--reverse", a.rec.Base+"..HEAD")
	if err != nil {
		return Failed, err
	}
	a.rec.Commits = strings.Fields(commits)
	if a.rec.Commits == nil {
		a.rec.Commits = []string{}
	}
	return "", nil
}

// generatedChanges are the register indexes that differ from the tip.
func (a *attempt) generatedChanges() ([]string, error) {
	var changed []string
	for _, f := range generatedFiles {
		status, err := git(a.dir, "status", "--porcelain", "--", f)
		if err != nil {
			return nil, err
		}
		if status != "" {
			changed = append(changed, f)
		}
	}
	return changed, nil
}

// commitGenerated commits the register indexes the generator changed, and nothing else.
func (a *attempt) commitGenerated() error {
	changed, err := a.generatedChanges()
	if err != nil || len(changed) == 0 {
		return err
	}
	if _, err := git(a.dir, append([]string{"add", "--"}, changed...)...); err != nil {
		return err
	}
	args := append([]string{"commit", "-q", "-m", generatedSubject, "--trailer", generatedTrailer + ": " + generatedValue, "--"}, changed...)
	if _, err := git(a.dir, args...); err != nil {
		return fmt.Errorf("commit the generated registers: %w", err)
	}
	a.q.say("committed the regenerated register indexes")
	return a.mark()
}

// discardGenerated puts the register indexes back as the tip has them, after a generator or
// its commit failed. The worktree was clean before the generator ran, so these changes are
// the queue's own.
func (a *attempt) discardGenerated() error {
	changed, err := a.generatedChanges()
	if err != nil {
		return err
	}
	for _, f := range changed {
		if _, err := git(a.dir, "cat-file", "-e", "HEAD:"+f); err == nil {
			_, err = git(a.dir, "restore", "--source=HEAD", "--staged", "--worktree", "--", f)
			if err != nil {
				return err
			}
			continue
		}
		if _, err := git(a.dir, "rm", "-q", "--cached", "--ignore-unmatch", "--", f); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(a.dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// check runs the checks at the branch's head, or finds a pass for that head at the tier or
// above it, and records a pass when the branch is still as the queue left it.
func (a *attempt) check(ctx context.Context, tier Tier) (Result, error) {
	passes, err := readJSONLines[pass](a.s.path(passesFile), a.q.Out)
	if err != nil {
		return Failed, err
	}
	for _, p := range passes {
		if p.Head == a.rec.Head && p.Tier.covers(tier) {
			a.rec.Checks, a.rec.TierRun = ChecksCached, p.Tier
			a.q.say("%s passed at %.12s on %s: not running it again", p.Tier, p.Head, p.At.Format(time.RFC3339))
			return "", nil
		}
	}
	a.rec.Checks, a.rec.TierRun = ChecksRan, tier
	a.q.say("running %s at %.12s", tier, a.rec.Head)
	began := a.q.now()
	err = a.q.Checks(ctx, a.dir, tier, a.q.Out)
	a.rec.CheckMS = ms(a.q.now().Sub(began))
	switch {
	case ctx.Err() != nil:
		return Interrupted, fmt.Errorf("interrupted during %s: %w", tier, ctx.Err())
	case err != nil:
		return CheckFailed, fmt.Errorf("%s failed: %w", tier, err)
	}
	if result, err := a.unchanged("during " + string(tier)); err != nil {
		return result, err
	}
	if err := a.s.appendJSON(passesFile, pass{At: a.q.now().UTC(), Branch: a.rec.Branch, Worktree: a.dir, Head: a.rec.Head, Tier: tier}); err != nil {
		return Failed, err
	}
	return "", nil
}

// move fast-forwards main to the branch's head: by a merge in the worktree that has main
// checked out, or by updating the ref when none has. moved is false, with no error, when main
// is no longer the base the branch was rebased on.
func (a *attempt) move() (moved bool, result Result, err error) {
	head, base := a.rec.Head, a.rec.Base
	movedOn := func() bool {
		cur, err := git(a.q.Dir, "rev-parse", "refs/heads/main")
		return err == nil && cur != base
	}
	holder, ok, err := holding(a.q.Dir, "main")
	if err != nil {
		return false, Failed, err
	}
	if !ok {
		if _, err := git(a.q.Dir, "update-ref", "-m", "sw-land: "+a.rec.Branch, "refs/heads/main", head, base); err != nil {
			if movedOn() {
				return false, "", nil
			}
			return false, Failed, err
		}
		return true, "", nil
	}
	if movedOn() {
		return false, "", nil
	}
	if _, err := git(holder.Path, "merge", "-q", "--ff-only", head); err != nil {
		if movedOn() {
			return false, "", nil
		}
		var ge *gitError
		if errors.As(err, &ge) {
			if files := overwritten(ge.stderr); len(files) > 0 {
				return false, PrimaryDirty, fmt.Errorf("the checkout of main in %s has changes to %s, which the fast-forward would overwrite", holder.Path, strings.Join(files, ", "))
			}
		}
		return false, Failed, err
	}
	return true, "", nil
}

// restore puts the branch back at its original tip, when it is still as the queue left it:
// its tip the one the queue gave it and its worktree clean, so the hard reset loses nothing.
// The rebased tip is printed so the work stays findable. When the branch changed under the
// queue, restore leaves it as it is, prints both tips and answers ChangedDuringCheck.
func (a *attempt) restore() (Result, error) {
	if rebasing(a.dir) {
		if _, err := git(a.dir, "rebase", "--abort"); err != nil {
			return Failed, err
		}
	}
	what, err := a.changed()
	if err != nil {
		return Failed, err
	}
	tip, err := git(a.dir, "rev-parse", "HEAD")
	if err != nil {
		return Failed, err
	}
	if what != "" {
		a.q.say("left %s as it is, at %s; its original tip was %s", a.rec.Branch, tip, a.rec.Orig)
		return ChangedDuringCheck, fmt.Errorf("%s changed under the queue, so the queue left it as it is: %s", a.rec.Branch, what)
	}
	if tip == a.rec.Orig {
		return "", nil
	}
	if _, err := git(a.dir, "reset", "-q", "--hard", a.rec.Orig); err != nil {
		return Failed, err
	}
	a.q.say("restored %s to its original tip %.12s; the rebased tip was %s", a.rec.Branch, a.rec.Orig, tip)
	return "", nil
}

// alive says whether a process with the pid exists.
func alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// recoverStale restores the branch of a land that was killed while it held the lock, as the
// land-in-progress.json it left names, and records the recovery. It first ends the process
// group of the check the killed land ran. The caller holds the lock, so the land that wrote
// the file has ended even if its pid is in use again; own is the branch the caller lands,
// whose lock it already holds.
func (q *Queue) recoverStale(s state, own string) error {
	p, ok, err := s.readInProgress()
	if err != nil || !ok {
		return err
	}
	q.say("a land of %s, pid %d, ended without finishing: restoring its branch", p.Branch, p.PID)
	rec := Record{
		At: q.now().UTC(), Branch: p.Branch, Worktree: p.Worktree, Orig: p.Orig, Head: p.Head,
		Commits: []string{}, Result: Recovered, Lane: recoveredLane(p.Branch),
	}
	var notes []string
	if killGroup(p.Group) {
		notes = append(notes, fmt.Sprintf("ended process group %d, which its check left running", p.Group))
	}
	if alive(p.PID) {
		notes = append(notes, fmt.Sprintf("pid %d is in use again, by another process", p.PID))
	}
	var detail string
	var unrestored bool
	bl, free := (*lock)(nil), true
	if p.Branch != own {
		if bl, free, err = tryLock(s.branchLock(p.Branch)); err != nil {
			return err
		}
	}
	if free {
		detail, unrestored, err = q.recoverBranch(p)
		if bl != nil {
			q.release(bl)
		}
		if err != nil {
			return err
		}
	} else {
		detail, unrestored = fmt.Sprintf("a check of %s holds the branch: left as it is", p.Branch), true
	}
	rec.Detail, rec.Unrestored = strings.Join(append([]string{detail}, notes...), "; "), unrestored
	q.say("%s", rec.Detail)
	if err := s.appendJSON(landsFile, rec); err != nil {
		return err
	}
	return s.clearInProgress()
}

// recoverBranch restores a killed land's branch when it is still as the land left it, and
// leaves it alone otherwise, answering unrestored: a branch someone has moved since, or a
// worktree with changes.
func (q *Queue) recoverBranch(p inProgress) (detail string, unrestored bool, err error) {
	if _, err := os.Stat(p.Worktree); errors.Is(err, fs.ErrNotExist) {
		return fmt.Sprintf("the worktree %s is gone: nothing to restore", p.Worktree), false, nil
	} else if err != nil {
		return "", false, err
	}
	aborted := ""
	if rebasing(p.Worktree) {
		if _, err := git(p.Worktree, "rebase", "--abort"); err != nil {
			return "", false, err
		}
		aborted = "aborted its rebase; "
	}
	cur, err := git(p.Worktree, "rev-parse", "HEAD")
	if err != nil {
		return "", false, err
	}
	checkedOut, _ := git(p.Worktree, "symbolic-ref", "--short", "-q", "HEAD")
	status, err := git(p.Worktree, "status", "--porcelain")
	if err != nil {
		return "", false, err
	}
	_, ancestorErr := git(p.Worktree, "merge-base", "--is-ancestor", cur, "refs/heads/main")
	switch {
	case checkedOut != p.Branch:
		return fmt.Sprintf("%s%s has %q checked out, not %s: left as it is", aborted, p.Worktree, checkedOut, p.Branch), true, nil
	case cur == p.Orig:
		return aborted + p.Branch + " was at its original tip", false, nil
	case ancestorErr == nil:
		return fmt.Sprintf("%s%s had landed: main holds its tip %.12s", aborted, p.Branch, cur), false, nil
	case cur != p.Head:
		return fmt.Sprintf("%s%s moved since, to %.12s: left as it is", aborted, p.Branch, cur), true, nil
	case status != "":
		return fmt.Sprintf("%s%s has changes: left at %.12s", aborted, p.Worktree, cur), true, nil
	}
	if _, err := git(p.Worktree, "reset", "-q", "--hard", p.Orig); err != nil {
		return "", false, err
	}
	return fmt.Sprintf("%srestored %s to its original tip %.12s; the rebased tip was %s", aborted, p.Branch, p.Orig, cur), false, nil
}

// recoveredLane is the lane a recovered record names: its branch's, or none.
func recoveredLane(branch string) string {
	name, _, err := laneOf(branch, "")
	if err != nil {
		return ""
	}
	return name
}
