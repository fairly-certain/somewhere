package landqueue

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/tools/internal/lane"
)

// The lane check at the land (development-loop-plan.md, "Phase 4", item 5). The pre-commit
// hook checks a lane's paths, but a merge or a cherry-pick does not run it, so the land, which
// nothing bypasses, judges every path the branch changes with forge-lane check --range, built
// from the primary checkout, which has main checked out, as forge-land is.

// The results of the lane check. LaneRefused is a branch that changes a path outside its lane,
// or adds what only a grant admits, that no grant of the orchestrator's covers; LaneError is a
// check that could not judge, which fails the land rather than pass it. The queue leaves the
// branch as it was in both.
const (
	LaneRefused Result = "lane-refused"
	LaneError   Result = "lane-error"
)

// LaneVerdict is what forge-lane check --json answered, with its exit code.
type LaneVerdict struct {
	Code   int    `json:"-"`
	Passed bool   `json:"passed"`
	Lane   string `json:"lane"`
	// Refused are the paths outside the lane, which a grant may cover; Unowned the paths no
	// pattern may own as written, which nothing covers.
	Refused []string `json:"refused"`
	Unowned []string `json:"unowned"`
	Ratchet []string `json:"ratchet"`
	// Map are the changes no grant lets through; Needs what only a grant naming it exactly
	// admits.
	Map   []string    `json:"map"`
	Needs []lane.Need `json:"needs"`
	// Error is why it could not judge, with exit 3.
	Error string `json:"error"`
}

// LaneCheckFunc judges the commits of rng in the worktree as lane, with the forge-lane of the
// primary checkout. An error is a check that could not run; a run that exits is a verdict.
type LaneCheckFunc func(ctx context.Context, primary, worktree, lane, rng string, out io.Writer) (LaneVerdict, error)

// ForgeLaneCheck builds forge-lane from the primary checkout's committed tree (CheckTool) and
// runs it: check -C WORKTREE --range RNG --lane LANE --json. Its report goes to out; its verdict
// is the JSON on standard output, which says why when it could not judge (exit 3).
func ForgeLaneCheck(ctx context.Context, primary, worktree, laneName, rng string, out io.Writer) (LaneVerdict, error) {
	common, err := git(primary, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return LaneVerdict{}, err
	}
	tool, err := CheckTool(ctx, common, "sw-lane", out)
	if err != nil {
		return LaneVerdict{}, err
	}
	workDir := filepath.Join(primary, "cli")
	if info, serr := os.Stat(filepath.Join(primary, "tools")); serr == nil && info.IsDir() {
		workDir = filepath.Join(primary, "tools")
	}
	var stdout bytes.Buffer
	err = runGroupIO(ctx, workDir, &stdout, out, tool, "check", "-C", worktree, "--range", rng, "--lane", laneName, "--json")
	v := LaneVerdict{}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		v.Code = exit.ExitCode()
	default:
		return v, err
	}
	if jerr := json.Unmarshal(stdout.Bytes(), &v); jerr != nil && (v.Code == 0 || v.Code == 1) {
		return v, fmt.Errorf("forge-lane check exited %d with no verdict on standard output: %w", v.Code, jerr)
	}
	return v, nil
}

// laneExceptions are the recorded lane records for branch.
func (s state) laneExceptions(branch string, warn io.Writer) ([]lane.Record, error) {
	all, err := readJSONLines[lane.Record](s.path(lane.ExceptionLog), warn)
	if err != nil {
		return nil, err
	}
	var out []lane.Record
	for _, e := range all {
		if strings.TrimPrefix(e.Branch, "refs/heads/") == strings.TrimPrefix(branch, "refs/heads/") {
			out = append(out, e)
		}
	}
	return out, nil
}

// cover is what the orchestrator's grants for a branch let land. A grant applies while its
// commit is the branch's original tip or an ancestor of it. It covers a path it names only when
// what lands is what the orchestrator read: the path's blob at the rebased tip is the blob the
// grant recorded at its tip, and main's blob of the path is the one at the grant's merge base,
// so the change main..tip for that path is exactly the change base..granted-tip. A merge
// commit, whose resolution the rebase drops, or a commit after the grant that changed the path
// therefore lands nothing the grant did not see; a change to the path on main since needs a new
// grant, since the orchestrator approved a change against another base.
type cover struct {
	grants []lane.Grant
	// tip is the rebased branch and base main, where the land compares blobs.
	tip, base string
	dir       string
	blob      func(rev, p string) string
	used      map[int][]string
}

// grantsFor reads the branch's grants and keeps those that apply to its original tip orig.
func grantsFor(file, dir, branch, orig, base, tip string) (*cover, error) {
	all, err := lane.ReadGrants(file, strings.TrimPrefix(branch, "refs/heads/"))
	if err != nil {
		return nil, err
	}
	c := &cover{tip: tip, base: base, dir: dir, used: map[int][]string{}}
	c.blob = func(rev, p string) string {
		b, err := lane.EntryAt(context.Background(), lane.CheckRequest{Dir: dir, Runner: runner.ExecRunner{}}, rev, p)
		if err != nil {
			return "error"
		}
		return b
	}
	for _, g := range all {
		if _, err := git(dir, "merge-base", "--is-ancestor", g.Head, orig); err != nil {
			continue
		}
		c.grants = append(c.grants, g)
	}
	return c, nil
}

// lands answers whether the grant's recorded entry of p, its mode and blob, is what lands, on
// the base it saw: a mode change, a symbolic link with the granted blob, or a deletion where a
// file was granted is not what was granted.
func (c *cover) lands(g lane.Grant, p string) bool {
	want, ok := g.Entries[p]
	return ok && g.Base != "" && c.blob(c.tip, p) == want && c.blob(c.base, p) == c.blob(g.Base, p)
}

// path answers whether a grant covers p, a path outside the lane.
func (c *cover) path(p string) bool {
	for i, g := range c.grants {
		if g.Names(p) && c.lands(g, p) {
			c.used[i] = append(c.used[i], p)
			return true
		}
	}
	return false
}

// need answers whether a grant names n exactly and lands what it saw: the map, for a
// pattern, or the file.
func (c *cover) need(n lane.Need) bool {
	for i, g := range c.grants {
		file := n.Path
		if strings.HasSuffix(n.Path, "/") || n.Owner != "" || g.Entries[n.Path] == "" {
			file = lane.MapFile
		}
		if g.NamesExactly(n) && c.lands(g, file) {
			c.used[i] = append(c.used[i], n.Token())
			return true
		}
	}
	return false
}

// uses are the grants the cover used, for the land record.
func (c *cover) uses() []GrantUse {
	var out []GrantUse
	for i, g := range c.grants {
		if covered, ok := c.used[i]; ok {
			out = append(out, GrantUse{Time: g.Time, Head: g.Head, Covered: covered})
		}
	}
	return out
}

// linear refuses a range that holds a merge commit, whose resolution the rebase would drop, or
// a root commit, whose history is not main's; and a repository whose grafts file could make
// git see another history.
func linear(dir, orig string) error {
	if gitDir, err := git(dir, "rev-parse", "--path-format=absolute", "--git-common-dir"); err == nil {
		if _, err := os.Stat(filepath.Join(gitDir, "info", "grafts")); err == nil {
			return fmt.Errorf("%s has a grafts file, which changes the history git reports; the queue lands no lane branch while it is there", gitDir)
		}
	}
	merges, err := git(dir, "rev-list", "--min-parents=2", "refs/heads/main.."+orig)
	if err != nil {
		return err
	}
	if merges != "" {
		return fmt.Errorf("a lane branch is linear, and %s holds the merge commit %s; rebase it on main instead, since the queue's rebase would drop the merge's resolution", orig, strings.Fields(merges)[0])
	}
	roots, err := git(dir, "rev-list", "--max-parents=0", "refs/heads/main.."+orig)
	if err != nil {
		return err
	}
	if roots != "" {
		return fmt.Errorf("%s holds the root commit %s, whose history is not main's", orig, strings.Fields(roots)[0])
	}
	return nil
}

// laneCheck judges the branch's commits as its lane. A branch with no lane, or the
// orchestrator's, is not checked. Exit 1 refuses what the verdict lists less what the
// orchestrator's grants cover; a ratchet, a map refusal or a path no pattern may own is never
// covered. The builders' requests in the exception log are recorded with the land, and grant
// nothing. Any other failure is LaneError.
func (a *attempt) laneCheck(ctx context.Context) (Result, error) {
	laneName := a.rec.Lane
	if laneName == "" || laneName == lane.Orchestrator || a.q.LaneCheck == nil {
		return "", nil
	}
	list, err := worktrees(a.q.Dir)
	if err != nil || len(list) == 0 {
		return LaneError, errors.Join(err, errors.New("the lane check found no primary checkout"))
	}
	if !a.q.allowMerges {
		if err := linear(a.dir, a.rec.Orig); err != nil {
			return LaneRefused, err
		}
	}
	rng := a.rec.Base + ".." + a.rec.Head
	v, err := a.q.LaneCheck(ctx, list[0].Path, a.dir, laneName, rng, a.q.Out)
	if ctx.Err() != nil {
		return Interrupted, ctx.Err()
	}
	if err != nil {
		return LaneError, fmt.Errorf("the lane check could not run: %w", err)
	}
	requests, err := a.s.laneExceptions(a.rec.Branch, a.q.Out)
	if err != nil {
		return LaneError, err
	}
	a.rec.LaneExceptions = requests
	switch {
	case v.Code == 0 && v.Passed:
		return "", nil
	case v.Code != 1 || v.Passed:
		why := v.Error
		if why == "" {
			why = "it gave no reason"
		}
		return LaneError, fmt.Errorf("forge-lane check exited %d and could not judge %s: %s", v.Code, rng, why)
	case len(v.Ratchet) > 0:
		return LaneRefused, fmt.Errorf("lane %s loosens or removes scorecard thresholds, which only the orchestrator may: %s", laneName, strings.Join(v.Ratchet, "; "))
	case len(v.Map) > 0:
		return LaneRefused, fmt.Errorf("lane %s changes what no grant lets through: %+q", laneName, v.Map)
	case len(v.Unowned) > 0:
		shown := make([]string, 0, len(v.Unowned))
		for _, p := range v.Unowned {
			shown = append(shown, lane.Display(p))
		}
		return LaneRefused, fmt.Errorf("lane %s changes %s, which no pattern of %s may own as written, such as a name with a space, a hidden character, a shell character or an =", laneName, strings.Join(shown, ", "), lane.MapFile)
	}
	c, err := grantsFor(a.s.path(lane.GrantLog), a.dir, a.rec.Branch, a.rec.Orig, a.rec.Base, a.rec.Head)
	if err != nil {
		return LaneError, err
	}
	var paths []string
	var needs []lane.Need
	for _, p := range v.Refused {
		if !c.path(p) {
			paths = append(paths, p)
		}
	}
	for _, n := range v.Needs {
		if !c.need(n) {
			needs = append(needs, n)
		}
	}
	a.rec.Grants = c.uses()
	if len(paths) == 0 && len(needs) == 0 {
		a.q.say("lane %s: the orchestrator's grants cover %d paths outside the lane and %d named additions, as granted", laneName, len(v.Refused), len(v.Needs))
		return "", nil
	}
	// The suggestion names a list the queue wrote, never a path: a name a builder chose must
	// not reach the orchestrator's shell.
	branch := strings.TrimPrefix(a.rec.Branch, "refs/heads/")
	needList, err := a.needList(branch, laneName, paths, needs)
	if err != nil {
		return LaneError, err
	}
	id, err := lane.WriteNeedList(filepath.Dir(a.s.dir), needList)
	if err != nil {
		return LaneError, err
	}
	var shown []string
	for _, p := range paths {
		shown = append(shown, fmt.Sprintf("%+q", p))
	}
	for _, n := range needs {
		if n.Why != "" {
			shown = append(shown, fmt.Sprintf("%+q (%s)", n.Token(), n.Why))
			continue
		}
		shown = append(shown, fmt.Sprintf("%+q", n.Token()))
	}
	return LaneRefused, fmt.Errorf("lane %s needs the orchestrator's grant, for what lands now, of %s; the requests the builder recorded are in %s; after reviewing the branch, from the primary checkout: make lane-grant NEED=%s",
		laneName, strings.Join(shown, ", "), a.s.path(lane.ExceptionLog), id)
}

// needList is what the refusal records for the orchestrator's grant: the tip the queue judged,
// the branch's original tip before the rebase, main's merge base with it, and each needed
// path's entry and kind of change there; a pattern's entry is the map's.
func (a *attempt) needList(branch, laneName string, paths []string, needs []lane.Need) (lane.NeedList, error) {
	r := lane.CheckRequest{Dir: a.dir, Runner: runner.ExecRunner{}}
	ctx := context.Background()
	base, err := git(a.dir, "merge-base", "refs/heads/main", a.rec.Orig)
	if err != nil {
		return lane.NeedList{}, err
	}
	kinds, err := lane.ChangeKinds(ctx, r, base, a.rec.Orig)
	if err != nil {
		return lane.NeedList{}, err
	}
	l := lane.NeedList{Branch: branch, Lane: laneName, Time: time.Now().UTC(), Tip: a.rec.Orig, Base: base,
		Paths: paths, Needs: needs, Entries: map[string]string{}, Kinds: map[string]string{}}
	files := slices.Clone(paths)
	for _, n := range needs {
		if n.Owner == "" && !strings.HasSuffix(n.Path, "/") {
			files = append(files, n.Path)
		} else {
			files = append(files, lane.MapFile)
		}
	}
	for _, p := range files {
		if l.Entries[p], err = lane.EntryAt(ctx, r, a.rec.Orig, p); err != nil {
			return lane.NeedList{}, err
		}
		l.Kinds[p] = kinds[p]
	}
	return l, nil
}
