package lane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// LaneFile is the file in a worktree's own git directory that names its lane; sw-worktree
// add writes it.
const LaneFile = "sw-lane"

// ExceptionLog is the file, under forge/ of the common git directory, that holds one JSON line
// for each exception used, each lane claimed against the lane file and each skipped check.
const ExceptionLog = "lane-exceptions.jsonl"

// The kinds of record in the exception log.
const (
	KindException = "exception"
	KindClaim     = "claim"
	KindSkip      = "skip"
)

// Thresholds is the scorecard's ratchet file: shared, so any lane adds its own lines, but no
// lane but the orchestrator loosens a limit or removes a line.
const Thresholds = "tools/testdata/scorecard/thresholds.json"

// Record is one line of the exception log.
type Record struct {
	Kind string    `json:"kind"`
	Time time.Time `json:"time"`
	// Lane is the lane the commit was judged as; LaneFile is the worktree's forge-lane file.
	Lane     string   `json:"lane"`
	LaneFile string   `json:"lane_file,omitempty"`
	Globs    []string `json:"globs,omitempty"`
	Paths    []string `json:"paths"`
	Branch   string   `json:"branch"`
	Worktree string   `json:"worktree"`
}

// Refusal is a path the lane may not change, and the owner of that path.
type Refusal struct {
	Path, Owner string
}

// Result is the judgement of one commit or range.
type Result struct {
	// Lane is the lane judged, and Source where it was read: SOMEWHERE_AGENT_LANE, the lane file or
	// --lane. An empty Lane means no lane is recorded, which passes. FileLane is the lane file's
	// value, and Claimed is true when SOMEWHERE_AGENT_LANE named another lane than the file.
	Lane, Source, FileLane string
	Claimed                bool
	Paths                  []string
	Refused                []Refusal
	// Ratchet names each threshold the change removes or loosens.
	Ratchet []string
	// Excepted are the paths an exception let through, and Logged the file that records the
	// exception's use or the claim.
	Excepted []string
	Logged   string
	// BranchOwned are the paths the primary map gives no owner, judged by the branch's own
	// map because the branch changes it (branchMap).
	BranchOwned []string
	// MapRefused are the changes no exception or grant lets through: a removed or changed rule
	// of the map, an added pattern that is not a literal new path, one the checks read
	// (newpath.go), and a gitlink. Needs are what only a grant naming it exactly admits, which
	// the commit's declaration did not name: a pattern the branch's map adds, and a new file
	// with a name the checks read.
	MapRefused []string
	Needs      []Need
}

// Need is a thing only a grant naming it exactly admits: a pattern the branch's map adds, with
// its owner when that is not the lane, or a new file with a name the checks read.
type Need struct {
	Path  string `json:"path"`
	Owner string `json:"owner,omitempty"`
	// Why says, for a shared file a lane may change only in part, what else the change does.
	Why string `json:"why,omitempty"`
}

// Token is the need as SOMEWHERE_LANE_EXCEPTION and forge-lane grant name it: the path, or
// PATTERN=OWNER for a pattern given to another owner than the lane.
func (n Need) Token() string {
	if n.Owner == "" {
		return n.Path
	}
	return n.Path + "=" + n.Owner
}

// Passed is true when nothing was refused.
func (r Result) Passed() bool {
	return len(r.Refused) == 0 && len(r.Ratchet) == 0 && len(r.MapRefused) == 0 && len(r.Needs) == 0
}

// CheckRequest is what Check reads from the host.
type CheckRequest struct {
	// Dir is the checkout the commit is made in.
	Dir string
	// EnvLane is SOMEWHERE_AGENT_LANE and Exception is SOMEWHERE_LANE_EXCEPTION.
	EnvLane, Exception string
	// Range, when set, is BASE..HEAD: Check judges every path any commit in it changes, as the
	// lane Lane, and records nothing. A merge queue calls it at land time.
	Range, Lane string
	Map         Map
	Runner      runner.Runner
	Now         time.Time
}

// ErrUsage marks a request Check cannot judge because it is malformed.
var ErrUsage = errors.New("usage")

// Check judges the staged paths of the checkout at req.Dir, or the commits of req.Range,
// against the lane.
func Check(ctx context.Context, req CheckRequest) (Result, error) {
	var result Result
	gitDir, err := git(ctx, req, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return result, err
	}
	result.FileLane, err = readLaneFile(gitDir)
	if err != nil {
		return result, err
	}
	var paths []string
	var changes []change
	claimed := false
	var oldRev, newRev string
	if req.Range != "" {
		base, head, ok := strings.Cut(req.Range, "..")
		if !ok || base == "" || head == "" || strings.HasPrefix(head, ".") || req.Lane == "" {
			return result, fmt.Errorf("%w: --range BASE..HEAD and --lane LANE go together", ErrUsage)
		}
		result.Lane, result.Source = req.Lane, "--lane"
		oldRev, newRev = base, head
		// Every path any commit in the range changes, so a path changed and changed back counts.
		log, err := git(ctx, req, "log", "--format=", "--name-only", "--no-renames", "-z", base+".."+head)
		if err != nil {
			return result, err
		}
		paths = splitZ(log)
		raw, err := git(ctx, req, "diff-tree", "-r", "--no-renames", "--no-ext-diff", "--ignore-submodules=none", "-z", base, head)
		if err != nil {
			return result, err
		}
		changes = parseRaw(raw)
	} else {
		// The lane is SOMEWHERE_AGENT_LANE, recorded as a claim when it differs; else the branch's
		// name, lane/<lane>/..., which the builder cannot change without the queue seeing it;
		// else, on a branch not under lane/ or a detached HEAD, the lane file.
		branch, _ := git(ctx, req, "symbolic-ref", "--quiet", "--short", "HEAD")
		fromBranch, underLane := BranchLane(branch)
		natural, source := result.FileLane, filepath.Join(gitDir, LaneFile)
		if underLane {
			natural, source = fromBranch, "the branch "+branch
		}
		result.Lane, result.Source = strings.TrimSpace(req.EnvLane), "SOMEWHERE_AGENT_LANE"
		if result.Lane == "" {
			result.Lane, result.Source = natural, source
		}
		claimed = result.Source == "SOMEWHERE_AGENT_LANE" && natural != "" && result.Lane != natural
		oldRev, newRev = "HEAD", ""
		// Renames are judged by both names: with no rename detection a rename is a deletion and
		// an addition.
		staged, err := git(ctx, req, "diff", "--cached", "--name-only", "--no-renames", "--ignore-submodules=none", "-z")
		if err != nil {
			return result, err
		}
		paths = splitZ(staged)
		raw, err := git(ctx, req, "diff-index", "--cached", "-r", "--no-renames", "--ignore-submodules=none", "-z", "HEAD")
		if err != nil {
			return result, err
		}
		changes = parseRaw(raw)
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	result.Paths = paths
	if result.Lane != "" && result.Lane != Orchestrator && !slices.Contains(Lanes, result.Lane) {
		return result, fmt.Errorf("lane %q from %s is not one of %s, %s", result.Lane, result.Source, strings.Join(Lanes, ", "), Orchestrator)
	}
	if claimed {
		result.Claimed = true
		if result.Logged, err = record(ctx, req, Record{Kind: KindClaim, Lane: result.Lane, LaneFile: result.FileLane, Paths: paths}); err != nil {
			return result, err
		}
	}
	if result.Lane == "" || result.Lane == Orchestrator {
		return result, nil
	}
	// A lane branch is linear: the queue's rebase replays a merge's parents and drops its
	// resolution, so what landed would not be what was reviewed.
	if req.Range == "" {
		if _, err := git(ctx, req, "rev-parse", "--quiet", "--verify", "MERGE_HEAD"); err == nil {
			result.MapRefused = append(result.MapRefused, "a merge commit: a lane branch is linear; rebase it on main instead")
		}
	}
	// The declaration: globs for paths outside the lane, and the exact tokens of needs.
	tokens := strings.Fields(req.Exception)
	var globs []string
	for _, t := range tokens {
		_, owner, hasOwner := strings.Cut(t, "=")
		switch {
		case !hasOwner:
			globs = append(globs, t)
		case !KnownOwner(owner):
			return result, fmt.Errorf("SOMEWHERE_LANE_EXCEPTION: %q names the owner %q, which is not a lane, shared or orchestrator", t, owner)
		}
	}
	exceptions, err := ExceptionRules(globs)
	if err != nil {
		return result, err
	}
	declared := slices.Clone(tokens)
	if req.Range == "" {
		recorded, err := recordedGrants(ctx, req, result.Lane)
		if err != nil {
			return result, err
		}
		declared = append(declared, recorded...)
	}
	used := false
	need := func(n Need) {
		switch {
		case slices.Contains(tokens, n.Token()):
			used = true
		case !slices.Contains(declared, n.Token()):
			result.Needs = append(result.Needs, n)
		}
	}
	tracked, err := trackedOnMain(ctx, req, oldRev)
	if err != nil {
		return result, err
	}
	names := configNames{ruleDirs: sgconfigRuleDirs(ctx, req, oldRev)}
	branch, err := branchMap(ctx, req, paths, newRev)
	if err != nil {
		return result, err
	}
	changed := branch != nil
	if !changed {
		branch = &req.Map
	} else {
		review := reviewMap(req.Map, *branch, tracked, result.Lane, names, func(p string) bool { return ignored(ctx, req, p) })
		result.MapRefused = review.refused
		for _, r := range review.added {
			owner := ""
			if r.Owner != result.Lane {
				owner = r.Owner
			}
			need(Need{Path: r.Pattern, Owner: owner})
		}
		// Only the added patterns judge a path: a refused one judges none.
		*branch = Map{Rules: append(slices.Clone(req.Map.Rules), review.added...)}
	}
	for _, c := range changes {
		if c.newMode == gitlinkMode {
			result.MapRefused = append(result.MapRefused, Display(c.path)+": a gitlink (submodule): only the orchestrator lane adds one")
		}
	}
	added := map[string]bool{}
	for _, c := range changes {
		if c.status == "A" {
			added[c.path] = true
		}
	}
	for _, p := range paths {
		if why := badName(p); why != "" {
			// Judged as itself: no pattern owns a name that a trim or a terminal would take for
			// another, and no exception lets it through.
			result.Refused = append(result.Refused, Refusal{Path: p})
			continue
		}
		owner, _, err := req.Map.Owner(p)
		if errors.Is(err, ErrNoOwner) {
			owner, _, err = branch.Owner(p)
			if errors.Is(err, ErrNoOwner) && changed {
				// No admitted pattern of the branch's map owns it either: refused, and no
				// exception lets it through.
				result.Refused = append(result.Refused, Refusal{Path: p})
				continue
			}
			if err == nil {
				result.BranchOwned = append(result.BranchOwned, p)
			}
		}
		if err != nil {
			return result, err
		}
		// A new file the checks read, in any folder: only a grant naming it admits it, but for
		// the checks lane's own and the orchestrator's files.
		if _, ok := names.of(p); ok && added[p] && (result.Lane != "checks" || (owner != "checks" && owner != Orchestrator)) {
			need(Need{Path: p})
		}
		// A shared go.mod: a lane may add or bump a requirement; any other directive needs the
		// orchestrator's grant naming the file (gomod.go).
		if owner == Shared && path.Base(p) == "go.mod" {
			if why := sharedGoMod(ctx, req, p, oldRev, newRev); why != "" {
				need(Need{Path: p, Why: why})
			}
		}
		if owner == result.Lane || owner == Shared {
			continue
		}
		if slices.ContainsFunc(exceptions, func(r Rule) bool { return r.Matches(p) }) {
			result.Excepted = append(result.Excepted, p)
			continue
		}
		result.Refused = append(result.Refused, Refusal{Path: p, Owner: owner})
	}
	if slices.Contains(paths, Thresholds) {
		if result.Ratchet, err = ratchet(ctx, req, oldRev, newRev); err != nil {
			return result, err
		}
	}
	if !result.Passed() || (len(result.Excepted) == 0 && !used) || req.Range != "" {
		return result, nil
	}
	result.Logged, err = record(ctx, req, Record{Kind: KindException, Lane: result.Lane, LaneFile: result.FileLane, Globs: tokens, Paths: result.Excepted})
	return result, err
}

// branchMap is the map that judges a path the primary checkout's map gives no owner, such as
// one under a new top-level folder: the branch's own lanes.toml, at the range's head or in the
// index, when the branch changes it; otherwise nil, and the primary's map refuses the path as
// before. The primary's map still judges every path it owns, so a branch that edits its
// copy to take another lane's path gains nothing; and its change to lanes.toml is a path the
// orchestrator owns, refused unless the orchestrator granted an exception for it, so a new
// path lands only with that exception (development-loop-plan.md, "Waiting for the owner",
// item 28). The branch changes the map when a commit of the range does, or, for a commit, when
// the index does or a commit since the local main did.
func branchMap(ctx context.Context, req CheckRequest, paths []string, newRev string) (*Map, error) {
	changes := slices.Contains(paths, MapFile)
	if !changes && req.Range == "" {
		// An error means no local main, as in a repository without one: no change is known.
		since, _ := git(ctx, req, "log", "--format=%H", "-1", "main..HEAD", "--", MapFile)
		changes = since != ""
	}
	if !changes {
		return nil, nil
	}
	text, err := git(ctx, req, "show", newRev+":"+MapFile)
	if err != nil {
		return nil, fmt.Errorf("the branch changes %s, which judges the paths the primary map gives no owner, but it cannot be read: %w", MapFile, err)
	}
	m, err := Parse([]byte(text))
	if err != nil {
		return nil, fmt.Errorf("the branch's %s: %w", MapFile, err)
	}
	return &m, nil
}

// trackedOnMain are the paths main tracks: at the range's base, or, for a commit, at the local
// main; none when there is no local main.
func trackedOnMain(ctx context.Context, req CheckRequest, oldRev string) ([]string, error) {
	rev := oldRev
	if req.Range == "" {
		if _, err := git(ctx, req, "rev-parse", "--verify", "--quiet", "main^{commit}"); err != nil {
			return nil, nil //nolint:nilerr // no local main is a state: nothing is known tracked.
		}
		rev = "main"
	}
	out, err := git(ctx, req, "ls-tree", "-r", "--name-only", "-z", rev)
	if err != nil {
		return nil, err
	}
	return splitZ(out), nil
}

// recordedGrants are the globs of the exceptions recorded for this branch and lane in the
// exception log, which grant a commit the patterns an earlier commit's exception named, as the
// merge queue reads them.
func recordedGrants(ctx context.Context, req CheckRequest, laneName string) ([]string, error) {
	common, err := git(ctx, req, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return nil, err
	}
	branch, _ := git(ctx, req, "symbolic-ref", "--quiet", "--short", "HEAD")
	records, err := readLines[Record](filepath.Join(common, "somewhere", ExceptionLog))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range records {
		if r.Kind == KindException && r.Lane == laneName && r.Branch == branch {
			out = append(out, r.Globs...)
		}
	}
	return out, nil
}

// ExceptionRules parses the globs of SOMEWHERE_LANE_EXCEPTION. Each must begin with a literal
// path element, so no glob such as */ can let every path through.
func ExceptionRules(globs []string) ([]Rule, error) {
	var rules []Rule
	for _, glob := range globs {
		r, err := NewRule(glob, KindException)
		if err != nil {
			return nil, fmt.Errorf("SOMEWHERE_LANE_EXCEPTION: %w", err)
		}
		if strings.ContainsAny(r.elements[0], "*?") {
			return nil, fmt.Errorf("SOMEWHERE_LANE_EXCEPTION: %q must begin with a literal folder or file name before any * or ?, such as core/kernel/src/*.rs", glob)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// Skip records that the lane check was skipped with SOMEWHERE_HOOK_SKIP in a checkout that has a
// lane. It answers the lane, empty when there is none, and the log it wrote to.
func Skip(ctx context.Context, req CheckRequest) (string, string, error) {
	gitDir, err := git(ctx, req, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", "", err
	}
	file, err := readLaneFile(gitDir)
	if err != nil {
		return "", "", err
	}
	lane := strings.TrimSpace(req.EnvLane)
	if lane == "" {
		lane = file
	}
	if lane == "" {
		return "", "", nil
	}
	staged, err := git(ctx, req, "diff", "--cached", "--name-only", "--no-renames", "-z")
	if err != nil {
		return lane, "", err
	}
	logged, err := record(ctx, req, Record{Kind: KindSkip, Lane: lane, LaneFile: file, Paths: splitZ(staged)})
	return lane, logged, err
}

func readLaneFile(gitDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(gitDir, LaneFile)) // #nosec G304 -- the checkout's own git directory.
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// splitZ splits git's -z output into its paths, exactly: a path is never trimmed, so one that
// begins or ends with a space is judged as itself.
func splitZ(text string) []string {
	var out []string
	for p := range strings.SplitSeq(text, "\x00") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// gitlinkMode is a submodule's mode in git's tree.
const gitlinkMode = "160000"

// change is one entry of git diff --raw: its status, its modes and blobs, and its path.
type change struct {
	status, oldMode, newMode, oldBlob, newBlob, path string
}

// parseRaw reads git diff --raw --no-renames -z: a header ":old new oldsha newsha status" and a
// path, each ended by a NUL.
func parseRaw(text string) []change {
	var out []change
	fields := strings.Split(text, "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		header := strings.Fields(strings.TrimPrefix(fields[i], ":"))
		if len(header) < 5 {
			break
		}
		out = append(out, change{status: header[4][:1], oldMode: header[0], newMode: header[1], oldBlob: header[2], newBlob: header[3], path: fields[i+1]})
	}
	return out
}

// ignored answers whether the ignore rules of the checkout ignore p, as main's do unless the
// branch changed them, which only a grant admits.
func ignored(ctx context.Context, req CheckRequest, p string) bool {
	res, _ := req.Runner.Run(ctx, safeCommand(req.Dir, []string{"check-ignore", "--no-index", "-v", "-n", "--", p}))
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		if source, _, ok := strings.Cut(line, "\t"); ok && source != "::" {
			return true
		}
	}
	return false
}

// sgconfigRuleDirs are the rule folders sgconfig.yml names at main's tree, or at the range's
// base; none when it cannot be read.
func sgconfigRuleDirs(ctx context.Context, req CheckRequest, oldRev string) []string {
	rev := oldRev
	if req.Range == "" {
		rev = "main"
	}
	text, err := git(ctx, req, "show", rev+":sgconfig.yml")
	if err != nil {
		return nil
	}
	return ruleDirsOf(text)
}

// threshold is the part of a scorecard line the ratchet compares.
type threshold struct {
	Limit  *float64 `json:"limit"`
	Better string   `json:"better"`
	Noise  float64  `json:"noise"`
}

// ratchet compares the thresholds file at oldRev with the one at newRev, or in the index when
// newRev is empty, and names each line removed or loosened: a limit moved the worse way, a
// direction changed or a noise band widened. A new line, or a tightened one, passes.
func ratchet(ctx context.Context, req CheckRequest, oldRev, newRev string) ([]string, error) {
	read := func(rev string) (map[string]threshold, bool, error) {
		text, err := git(ctx, req, "show", rev+":"+Thresholds)
		if err != nil {
			// The file is absent at that revision: it is new, or it was deleted.
			return nil, false, nil //nolint:nilerr // an absent file is a state, not a failure.
		}
		var lines map[string]threshold
		if err := json.Unmarshal([]byte(text), &lines); err != nil {
			return nil, true, fmt.Errorf("%s at %s: %w", Thresholds, rev, err)
		}
		return lines, true, nil
	}
	old, hadOld, err := read(oldRev)
	if err != nil || !hadOld {
		return nil, err
	}
	updated, _, err := read(newRev)
	if err != nil {
		return nil, err
	}
	var out []string
	keys := make([]string, 0, len(old))
	for key := range old {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		before := old[key]
		after, kept := updated[key]
		switch {
		case !kept:
			out = append(out, key+": removed")
		case before.Better != after.Better:
			out = append(out, fmt.Sprintf("%s: better changed from %q to %q", key, before.Better, after.Better))
		case before.Limit != nil && after.Limit == nil:
			out = append(out, key+": limit removed")
		case before.Limit != nil && before.Better == "lower" && *after.Limit > *before.Limit,
			before.Limit != nil && before.Better == "higher" && *after.Limit < *before.Limit:
			out = append(out, fmt.Sprintf("%s: limit loosened from %v to %v (better is %s)", key, *before.Limit, *after.Limit, before.Better))
		case after.Noise > before.Noise:
			out = append(out, fmt.Sprintf("%s: noise widened from %v to %v", key, before.Noise, after.Noise))
		}
	}
	return out, nil
}

// record appends one line to the exception log in a single write, so lines from two worktrees
// never interleave. It answers the log's path.
func record(ctx context.Context, req CheckRequest, r Record) (string, error) {
	common, err := git(ctx, req, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", err
	}
	branch, _ := git(ctx, req, "symbolic-ref", "--quiet", "--short", "HEAD")
	top, _ := git(ctx, req, "rev-parse", "--show-toplevel")
	r.Time, r.Branch, r.Worktree = req.Now.UTC(), strings.TrimSpace(branch), strings.TrimSpace(top)
	if r.Paths == nil {
		r.Paths = []string{}
	}
	line, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	file := filepath.Join(strings.TrimSpace(common), "somewhere", ExceptionLog)
	return file, appendLine(file, line)
}

// appendLine appends one complete line under an exclusive lock on the file, so writers in
// parallel never interleave: when the file's last line was cut short by an earlier writer, a
// newline ends it first, so the new line is never joined onto it (a reader then refuses the
// broken line, naming it). The line goes in one write, then to disk.
func appendLine(file string, line []byte) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil { // #nosec G301 -- the queue's folder, shared by every worktree.
		return err
	}
	f, err := os.OpenFile(file, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o644) // #nosec G302 G304 -- the common git directory's own log, read by the orchestrator.
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor fits an int.
		return err
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }() // #nosec G115 -- as above.
	info, err := f.Stat()
	if err != nil {
		return err
	}
	out := append(slices.Clone(line), '\n')
	if info.Size() > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, info.Size()-1); err != nil {
			return err
		}
		if last[0] != '\n' {
			out = append([]byte{'\n'}, out...)
		}
	}
	if _, err := f.Write(out); err != nil {
		return err
	}
	return f.Sync()
}

// readLines reads a JSON-lines file strictly: each non-empty line must decode as a T, else
// the whole read fails naming the file and the line, so a cut-short record is never taken for
// absent. An absent file holds none.
func readLines[T any](file string) ([]T, error) {
	f, err := os.Open(file) // #nosec G304 -- the common git directory's own logs.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	// Pair with appendLine's exclusive lock so the read sees complete appends.
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil { // #nosec G115 -- a file descriptor fits an int.
		return nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var out []T
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			return nil, fmt.Errorf("%s:%d is not a whole record (%w); a person removes or repairs the line before the next grant or land", file, i+1, err)
		}
		out = append(out, v)
	}
	return out, nil
}

// Report writes the judgement: one line on a pass, and on a refusal each path, its owner and
// the two ways forward.
func (r Result) Report(w io.Writer) {
	if r.Claimed {
		_, _ = fmt.Fprintf(w, "lane: SOMEWHERE_AGENT_LANE=%s overrides the worktree's lane file, %s; the claim is recorded in %s\n", r.Lane, r.FileLane, r.Logged)
	}
	// Only a lane's check reads the branch's map.
	if len(r.BranchOwned) > 0 {
		shown := make([]string, 0, len(r.BranchOwned))
		for _, p := range r.BranchOwned {
			shown = append(shown, Display(p))
		}
		_, _ = fmt.Fprintf(w, "lane: the primary map gives no owner to %s, so the branch's %s judges them; its change needs the orchestrator's exception\n", strings.Join(shown, ", "), MapFile)
	}
	switch {
	case r.Lane == "":
		_, _ = fmt.Fprintln(w, "lane: no lane recorded, as in the primary checkout; not checked")
	case r.Lane == Orchestrator:
		_, _ = fmt.Fprintln(w, "lane: orchestrator; not checked")
	case r.Passed() && len(r.Excepted) == 0 && r.Logged == "":
		_, _ = fmt.Fprintf(w, "lane: %s (from %s): %d paths, all in the lane or shared\n", r.Lane, r.Source, len(r.Paths))
	case r.Passed():
		_, _ = fmt.Fprintf(w, "lane: %s (from %s): %d paths, %d of them outside the lane by the declared exception", r.Lane, r.Source, len(r.Paths), len(r.Excepted))
		if r.Logged != "" {
			_, _ = fmt.Fprintf(w, "; recorded as a request in %s; the orchestrator grants it at landing", r.Logged)
		}
		_, _ = fmt.Fprintln(w)
	default:
		if len(r.Refused) > 0 {
			_, _ = fmt.Fprintf(w, "lane: the %s lane (from %s) may not change these paths:\n", r.Lane, r.Source)
			for _, refusal := range r.Refused {
				_, _ = fmt.Fprintf(w, "  %s  (owned by %s)\n", Display(refusal.Path), describe(refusal.Owner))
			}
		}
		if len(r.MapRefused) > 0 {
			_, _ = fmt.Fprintf(w, "lane: the branch's %s may only add literal new paths that the checks do not read; no exception lets these through:\n", MapFile)
			for _, line := range r.MapRefused {
				_, _ = fmt.Fprintf(w, "  %s\n", line)
			}
		}
		if len(r.Needs) > 0 {
			_, _ = fmt.Fprintln(w, "lane: these need the orchestrator's grant by name (a pattern the map adds, PATTERN=OWNER for another owner, or a new file the checks read); declare each in SOMEWHERE_LANE_EXCEPTION:")
			for _, n := range r.Needs {
				if n.Why != "" {
					_, _ = fmt.Fprintf(w, "  %s  (%s)\n", Display(n.Token()), n.Why)
					continue
				}
				_, _ = fmt.Fprintf(w, "  %s\n", Display(n.Token()))
			}
		}
		if len(r.Ratchet) > 0 {
			_, _ = fmt.Fprintf(w, "lane: %s is a ratchet: a lane adds lines and tightens limits, and only the orchestrator loosens or removes one:\n", Thresholds)
			for _, line := range r.Ratchet {
				_, _ = fmt.Fprintf(w, "  %s\n", line)
			}
		}
		if r.Source == "--lane" {
			// The merge queue's judgement: only the orchestrator's grant lets these land.
			_, _ = fmt.Fprintln(w, "lane: ask the orchestrator for a grant; the queue lands only what a grant covers, and the builder's requests are in forge/lane-exceptions.jsonl (docs/contributing/README.md, \"Requests and grants\")")
			break
		}
		_, _ = fmt.Fprintln(w, "lane: ask the orchestrator, who makes the change in the owning lane or allows it in your brief;")
		_, _ = fmt.Fprintln(w, `lane: then commit with SOMEWHERE_LANE_EXCEPTION="<glob> ..." naming its paths, which records a request the orchestrator grants at landing (docs/contributing/README.md, "Requests and grants")`)
	}
}

func describe(owner string) string {
	if owner == "" {
		return "no pattern of lanes.toml that may judge it, as written"
	}
	if owner == Orchestrator {
		return "the orchestrator"
	}
	return "the " + owner + " lane"
}

func git(ctx context.Context, req CheckRequest, args ...string) (string, error) {
	var stderr bytes.Buffer
	// No configuration, replace ref or graft may change what the check sees (gitsafe.go).
	cmd := safeCommand(req.Dir, args)
	cmd.Stderr = &stderr
	res, err := req.Runner.Run(ctx, cmd)
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimRight(string(res.Stdout), "\n"), nil
}
