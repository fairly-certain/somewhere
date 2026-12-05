package landqueue

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// RatchetRefused is the land result when a branch strictly regresses a lower-is-better
// static-debt, exemption, bound, poll or known-failure metric above cli/testdata/scorecard/thresholds.json.
const RatchetRefused Result = "ratchet-refused"

// SkipRatchetEnv disables the static-debt ratchet check in DefaultRatchet when set to "1".
const SkipRatchetEnv = "SOMEWHERE_LAND_SKIP_RATCHET"

func skipRatchet() bool {
	return os.Getenv(SkipRatchetEnv) == "1"
}

const (
	thresholdsRelPath         = "cli/testdata/scorecard/thresholds.json"
	toolsThresholdsRelPath    = "tools/testdata/scorecard/thresholds.json"
	knownFailuresRelPath      = "cli/testdata/scorecard/known-failures.json"
	toolsKnownFailuresRelPath = "tools/testdata/scorecard/known-failures.json"
)

func resolveThresholdsRelPath(dir string) string {
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(toolsThresholdsRelPath))); err == nil {
		return toolsThresholdsRelPath
	}
	return thresholdsRelPath
}

func isThresholdsPath(p string) bool {
	return p == toolsThresholdsRelPath || p == thresholdsRelPath
}

func isKnownFailuresPath(p string) bool {
	return p == toolsKnownFailuresRelPath || p == knownFailuresRelPath
}

// RatchetFunc checks that the rebased branch at head in dir does not strictly regress any
// lower-is-better static-debt, exemption, bound, poll or known-failure count above
// tools/testdata/scorecard/thresholds.json relative to base.
type RatchetFunc func(ctx context.Context, dir, base, head string, out io.Writer) error

// DefaultRatchet returns CheckStaticDebtRatchet, or nil when SOMEWHERE_LAND_SKIP_RATCHET=1.
func DefaultRatchet() RatchetFunc {
	if skipRatchet() {
		return nil
	}
	return CheckStaticDebtRatchet
}

// RatchetViolation records one metric that a branch strictly regressed above both its main
// count and its threshold limit.
type RatchetViolation struct {
	Metric string
	Main   int
	Branch int
	Limit  float64
}

// RatchetError reports one or more static-debt ratchet regressions on a branch.
type RatchetError struct {
	Violations     []RatchetViolation
	ThresholdsPath string
}

func (e *RatchetError) Error() string {
	thRel := e.ThresholdsPath
	if thRel == "" {
		thRel = thresholdsRelPath
	}
	var b strings.Builder
	fmt.Fprintf(&b, "static debt ratchet refused: branch regressed %d metric(s) above %s:", len(e.Violations), thRel)
	for _, v := range e.Violations {
		fmt.Fprintf(&b, "\n  %s: branch %d > limit %g (main %d, +%d)", v.Metric, v.Branch, v.Limit, v.Main, v.Branch-v.Main)
	}
	b.WriteString("\nremove the added debt/exempt/bound/poll/known-failure sites (or ask the orchestrator to adjust ")
	b.WriteString(thRel)
	b.WriteString(" with a reason)")
	return b.String()
}

// ratchetCheck runs q.Ratchet on the rebased branch worktree.
func (a *attempt) ratchetCheck(ctx context.Context) (Result, error) {
	if a.q.Ratchet == nil {
		return "", nil
	}
	if ctx.Err() != nil {
		return Interrupted, ctx.Err()
	}
	if err := a.q.Ratchet(ctx, a.dir, a.rec.Base, a.rec.Head, a.q.Out); err != nil {
		if ctx.Err() != nil {
			return Interrupted, ctx.Err()
		}
		var rerr *RatchetError
		if errors.As(err, &rerr) {
			return RatchetRefused, err
		}
		return CheckFailed, fmt.Errorf("static debt ratchet check: %w", err)
	}
	return "", nil
}

// diffEntry is one file from git diff --raw --no-renames --no-abbrev -z.
type diffEntry struct {
	path       string
	oldSHA     string
	oldRegular bool
	newRegular bool
}

func isRegularMode(mode string) bool {
	return mode == "100644" || mode == "100755"
}

func parseGitDiffRaw(out string) ([]diffEntry, error) {
	if out == "" {
		return nil, nil
	}
	parts := strings.Split(out, "\x00")
	var entries []diffEntry
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] == "" {
			break
		}
		fields := strings.Fields(strings.TrimPrefix(parts[i], ":"))
		if len(fields) < 5 {
			return nil, fmt.Errorf("unexpected git diff --raw record %q", parts[i])
		}
		entries = append(entries, diffEntry{
			path:       parts[i+1],
			oldSHA:     fields[2],
			oldRegular: isRegularMode(fields[0]),
			newRegular: isRegularMode(fields[1]),
		})
	}
	return entries, nil
}

func gitDiffRaw(dir, base, head string) ([]diffEntry, error) {
	if head != "" && base == head {
		return nil, nil
	}
	args := []string{"diff", "--raw", "--no-renames", "--no-abbrev", "-z", base}
	if head != "" {
		args = append(args, head)
	}
	out, err := gitExact(dir, nil, args...)
	if err != nil {
		return nil, err
	}
	return parseGitDiffRaw(out)
}

func gitDiffWorkingTree(root *os.Root, dir, base string) ([]diffEntry, error) {
	var entries []diffEntry
	var untracked []string
	var diffErr, lsErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		entries, diffErr = gitDiffRaw(dir, base, "")
	}()
	go func() {
		defer wg.Done()
		untracked, lsErr = gitPaths(dir, "ls-files", "--others", "--exclude-standard", "-z", "--full-name")
	}()
	wg.Wait()
	if diffErr != nil {
		return nil, diffErr
	}
	if lsErr != nil {
		return nil, lsErr
	}
	seen := make(map[string]struct{}, len(entries))
	for i := range entries {
		seen[entries[i].path] = struct{}{}
		if entries[i].newRegular {
			info, err := root.Lstat(filepath.FromSlash(entries[i].path))
			if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
				entries[i].newRegular = false
			} else if err != nil {
				return nil, fmt.Errorf("stat %s: %w", entries[i].path, err)
			}
		}
	}
	for _, p := range untracked {
		if _, ok := seen[p]; ok {
			continue
		}
		info, err := root.Lstat(filepath.FromSlash(p))
		if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", p, err)
		}
		seen[p] = struct{}{}
		entries = append(entries, diffEntry{
			path:       p,
			oldRegular: false,
			newRegular: true,
		})
	}
	return entries, nil
}

func lowerDevLoopThreshold(th scorecard.Thresholds, metric string) (scorecard.Threshold, bool) {
	t, ok := th[metric+"@"+scorecard.RunDevLoop]
	if !ok || t.Better != scorecard.Lower {
		return scorecard.Threshold{}, false
	}
	return t, true
}

func isRatchetRelevant(p string) bool {
	return scorecard.IsMarkFile(p) ||
		isKnownFailuresPath(p) ||
		isThresholdsPath(p) ||
		strings.HasPrefix(p, scorecard.FindingsDir+"/")
}

// CheckStaticDebtRatchet verifies that the rebased branch in dir (from base to head) does not
// strictly increase any lower-is-better static-debt, exemption, bound, poll or known-failure
// count past its limit in cli/testdata/scorecard/thresholds.json.
//
// Delta-safety rule: a metric fails if and only if branchValue > limit AND branchValue > mainValue.
// If a metric already drifted on main, a branch that does not increase it passes.
//
// Fast path: when no Go, Rust, Swift or scorecard files changed, the check skips cleanly.
// Otherwise it computes exact deltas across only the changed files first, and scans the full
// worktree only for metric families that the branch strictly increased.
func CheckStaticDebtRatchet(ctx context.Context, dir, base, head string, out io.Writer) error {
	return checkRatchet(ctx, dir, base, head, false, out)
}

// CheckWorkingTreeRatchet verifies that the working tree in dir (including committed, staged,
// unstaged and untracked non-ignored files) does not strictly increase any lower-is-better
// static-debt, exemption, bound, poll or known-failure count past its limit in
// cli/testdata/scorecard/thresholds.json relative to base.
//
// When FORGE_LAND_SKIP_RATCHET=1 is set, it skips cleanly.
func CheckWorkingTreeRatchet(ctx context.Context, dir, base string, out io.Writer) error {
	if skipRatchet() {
		return nil
	}
	return checkRatchet(ctx, dir, base, "", true, out)
}

func checkRatchet(ctx context.Context, dir, base, head string, workingTree bool, out io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	var entries []diffEntry
	if workingTree {
		entries, err = gitDiffWorkingTree(root, dir, base)
	} else {
		entries, err = gitDiffRaw(dir, base, head)
	}
	if err != nil {
		return err
	}
	var markEntries []diffEntry
	knownRelevant := false
	relevantCount := 0
	for _, e := range entries {
		if !isRatchetRelevant(e.path) {
			continue
		}
		relevantCount++
		if scorecard.IsMarkFile(e.path) {
			markEntries = append(markEntries, e)
		}
		if isKnownFailuresPath(e.path) || strings.HasPrefix(e.path, scorecard.FindingsDir+"/") {
			knownRelevant = true
		}
	}
	if relevantCount == 0 {
		return nil
	}

	thRel := resolveThresholdsRelPath(dir)
	thPath := filepath.Join(dir, filepath.FromSlash(thRel))
	th, err := scorecard.LoadThresholds(thPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load %s: %w", thRel, err)
	}

	deltas := map[string]int{}
	for _, e := range markEntries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := accumulateFileDelta(root, dir, e, deltas); err != nil {
			return err
		}
	}

	var violations []RatchetViolation
	if knownRelevant {
		v, err := checkKnownFailuresRatchet(dir, base, thPath, th)
		if err != nil {
			return err
		}
		if v != nil {
			violations = append(violations, *v)
		}
	}

	needMarks := false
	needPolls := false
	var increasedMetrics []string
	for metric, delta := range deltas {
		if delta <= 0 {
			continue
		}
		if _, ok := lowerDevLoopThreshold(th, metric); !ok {
			continue
		}
		increasedMetrics = append(increasedMetrics, metric)
		if metric == scorecard.MetricPollsGo {
			needPolls = true
		} else {
			needMarks = true
		}
	}

	if needMarks || needPolls {
		branchCounts := map[string]int{}
		if needMarks {
			if err := countAllMarks(ctx, root, dir, workingTree, branchCounts); err != nil {
				return err
			}
		}
		if needPolls {
			polls, err := countAllPolls(ctx, root, dir, workingTree)
			if err != nil {
				return err
			}
			branchCounts[scorecard.MetricPollsGo] = polls
		}
		for _, metric := range increasedMetrics {
			t, ok := lowerDevLoopThreshold(th, metric)
			if !ok {
				continue
			}
			branchVal := branchCounts[metric]
			mainVal := branchVal - deltas[metric]
			if float64(branchVal) > t.Limit && branchVal > mainVal {
				violations = append(violations, RatchetViolation{
					Metric: metric,
					Main:   mainVal,
					Branch: branchVal,
					Limit:  t.Limit,
				})
			}
		}
	}

	if len(violations) > 0 {
		slices.SortFunc(violations, func(a, b RatchetViolation) int {
			return cmp.Compare(a.Metric, b.Metric)
		})
		return &RatchetError{Violations: violations, ThresholdsPath: thRel}
	}
	if out != nil {
		if workingTree {
			_, _ = fmt.Fprintf(out, "ratchet: ok (%d relevant file(s) checked)\n", relevantCount)
		} else {
			_, _ = fmt.Fprintf(out, "land: ratchet: ok (%d relevant file(s) checked)\n", relevantCount)
		}
	}
	return nil
}

func accumulateFileDelta(root *os.Root, dir string, e diffEntry, deltas map[string]int) error {
	headCounts := map[string]int{}
	if e.newRegular {
		text, err := root.ReadFile(filepath.FromSlash(e.path))
		if err != nil {
			return fmt.Errorf("read %s: %w", e.path, err)
		}
		if err := countFileMetrics(e.path, text, headCounts); err != nil {
			return err
		}
	}
	baseCounts := map[string]int{}
	if e.oldRegular {
		baseText, err := gitExact(dir, nil, "cat-file", "blob", e.oldSHA)
		if err != nil {
			return fmt.Errorf("read base blob %s (%s): %w", e.path, e.oldSHA, err)
		}
		if err := countFileMetrics(e.path, []byte(baseText), baseCounts); err != nil {
			return err
		}
	}
	for metric, n := range headCounts {
		deltas[metric] += n
	}
	for metric, n := range baseCounts {
		deltas[metric] -= n
	}
	return nil
}

func countFileMetrics(name string, text []byte, counts map[string]int) error {
	if err := scorecard.MarkCounts(name, text, counts); err != nil {
		return err
	}
	if scorecard.PollTestCode(name) {
		polls, err := scorecard.GoPolls(name, text)
		if err != nil {
			return err
		}
		if len(polls) > 0 {
			counts[scorecard.MetricPollsGo] += len(polls)
		}
	}
	return nil
}

func checkKnownFailuresRatchet(dir, base, thPath string, th scorecard.Thresholds) (*RatchetViolation, error) {
	knownPath := scorecard.KnownFailuresBeside(thPath)
	headKnown, err := scorecard.LoadKnownFailures(knownPath, scorecard.FindingsFor(knownPath))
	if err != nil {
		return nil, err
	}
	if err := headKnown.Validate(th); err != nil {
		return nil, err
	}
	baseCount := 0
	for _, rel := range []string{toolsKnownFailuresRelPath, knownFailuresRelPath} {
		if baseRaw, err := gitExact(dir, nil, "cat-file", "blob", base+":"+rel); err == nil {
			baseCount, err = scorecard.CountKnownFailures([]byte(baseRaw))
			if err != nil {
				return nil, fmt.Errorf("parse base %s: %w", rel, err)
			}
			break
		}
	}
	t, ok := lowerDevLoopThreshold(th, scorecard.MetricKnownFailures)
	if !ok {
		return nil, nil
	}
	branchCount := len(headKnown)
	if float64(branchCount) > t.Limit && branchCount > baseCount {
		return &RatchetViolation{
			Metric: scorecard.MetricKnownFailures,
			Main:   baseCount,
			Branch: branchCount,
			Limit:  t.Limit,
		}, nil
	}
	return nil, nil
}

func lsFiles(dir string, includeUntracked bool, pathspecs ...string) ([]string, error) {
	args := []string{"ls-files", "-z", "--full-name"}
	if includeUntracked {
		args = append(args, "--cached", "--others", "--exclude-standard")
	}
	args = append(args, "--")
	args = append(args, pathspecs...)
	names, err := gitPaths(dir, args...)
	if err != nil {
		return nil, err
	}
	if !includeUntracked {
		return names, nil
	}
	out := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, n := range names {
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out, nil
}

func countAllMarks(ctx context.Context, root *os.Root, dir string, includeUntracked bool, counts map[string]int) error {
	names, err := lsFiles(dir, includeUntracked, ":(top)*.rs", ":(top)*.go", ":(top)*.swift")
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel := filepath.FromSlash(name)
		info, err := root.Lstat(rel)
		if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
			continue
		}
		if err != nil {
			return err
		}
		text, err := root.ReadFile(rel)
		if err != nil {
			return err
		}
		if err := scorecard.MarkCounts(name, text, counts); err != nil {
			return err
		}
	}
	return nil
}

func countAllPolls(ctx context.Context, root *os.Root, dir string, includeUntracked bool) (int, error) {
	names, err := lsFiles(dir, includeUntracked, ":(top)cli/*.go", ":(top)clients/*.go", ":(top)runtime/*.go", ":(top)tools/*.go")
	if err != nil {
		return 0, err
	}
	total := 0
	for _, name := range names {
		if !scorecard.PollTestCode(name) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		rel := filepath.FromSlash(name)
		info, err := root.Lstat(rel)
		if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
			continue
		}
		if err != nil {
			return 0, err
		}
		text, err := root.ReadFile(rel)
		if err != nil {
			return 0, err
		}
		polls, err := scorecard.GoPolls(name, text)
		if err != nil {
			return 0, err
		}
		total += len(polls)
	}
	return total, nil
}
