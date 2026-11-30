package landqueue

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// writeNested writes files (creating parent directories) inside dir.
func (f *fixture) writeNested(dir string, files map[string]string) {
	f.t.Helper()
	for name, text := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
}

// commitNested writes nested files in dir and commits them.
func (f *fixture) commitNested(dir, subject string, files map[string]string) string {
	f.t.Helper()
	f.writeNested(dir, files)
	f.git(dir, "add", "-A")
	f.git(dir, "commit", "-q", "-m", subject)
	return f.git(dir, "rev-parse", "HEAD")
}

// branchNested creates a branch worktree from main and commits nested files there.
func (f *fixture) branchNested(name string, files map[string]string) string {
	f.t.Helper()
	dir := filepath.Join(f.root, name)
	f.git(f.primary, "worktree", "add", "-q", "-b", name, dir, "main")
	f.commitNested(dir, "feat: "+name, files)
	return dir
}

func (f *fixture) queueWithRatchet(check CheckFunc) *Queue {
	f.t.Helper()
	q := f.queue(check)
	q.Ratchet = CheckStaticDebtRatchet
	return q
}

const sampleThresholds = `{
  "devloop.bound.rust_test.timeout@dev-loop": {"limit":1,"unit":"count","better":"lower","noise":0},
  "devloop.exempt.rust.time@dev-loop": {"limit":1,"unit":"count","better":"lower","noise":0},
  "devloop.marked.go.files@dev-loop": {"limit":2,"unit":"count","better":"lower","noise":0},
  "devloop.marked.rust.time@dev-loop": {"limit":1,"unit":"count","better":"lower","noise":0},
  "devloop.polls.go@dev-loop": {"limit":1,"unit":"count","better":"lower","noise":0},
  "quality.known_failures@dev-loop": {"limit":0,"unit":"count","better":"lower","noise":0}
}
`

// goDebtFiles returns Go source with n debt(files) marks.
func goDebtFiles(n int) string {
	var b strings.Builder
	b.WriteString("package sample\n\nfunc run() {\n")
	for range n {
		b.WriteString("\t_ = 1 //nolint:forbidigo // debt\x28files): sample\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// rustExemptTime returns Rust source with n ok(time) marks.
func rustExemptTime(n int) string {
	var b strings.Builder
	for range n {
		b.WriteString("#[expect(clippy::disallowed_methods, reason = \"ok\x28time): sample\")]\nfn clock() {}\n")
	}
	return b.String()
}

// rustDebtTime returns Rust source with n debt(time) marks.
func rustDebtTime(n int) string {
	var b strings.Builder
	for range n {
		b.WriteString("#[expect(clippy::disallowed_methods, reason = \"debt\x28time): sample\")]\nfn wait_real() {}\n")
	}
	return b.String()
}

// rustBoundTimeout returns Rust test source with n bound(timeout) marks.
func rustBoundTimeout(n int) string {
	var b strings.Builder
	for range n {
		b.WriteString("// ast-grep-ignore: no-real-timeout-in-test-files -- bound\x28timeout): sample\nfn bounded() {}\n")
	}
	return b.String()
}

// goTestPolls returns Go test source with n wall-clock ticker polls.
func goTestPolls(n int) string {
	var b strings.Builder
	b.WriteString("package sample\n\nimport \"time\"\n\nfunc poll() {\n")
	for range n {
		b.WriteString("\t_ = time.NewTicker(time.Second)\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func TestRatchetPassesWhenWithinThreshold(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.commitNested(f.primary, "chore: add scorecard thresholds and baseline", map[string]string{
		thresholdsRelPath:    sampleThresholds,
		knownFailuresRelPath: "[]\n",
		"cli/pkg/a.go":       goDebtFiles(1),
	})

	// Adding 1 mark brings branch from 1 -> 2, which is still <= limit (2): must pass.
	f.branchNested("within-limit", map[string]string{
		"cli/pkg/a.go": goDebtFiles(2),
	})
	rec, err := f.queueWithRatchet(passing).Land(t.Context(), "within-limit", Smoke)
	if err != nil || rec.Result != Landed {
		t.Fatalf("within-limit land: rec=%+v err=%v\n%s", rec, err, f.out)
	}

	// Docs-only branch skips cleanly without error.
	f.branchNested("docs-only", map[string]string{
		"docs/note.md": "# Note\n",
	})
	rec, err = f.queueWithRatchet(passing).Land(t.Context(), "docs-only", Smoke)
	if err != nil || rec.Result != Landed {
		t.Fatalf("docs-only land: rec=%+v err=%v\n%s", rec, err, f.out)
	}
}

func TestRatchetRefusesStrictRegressionAboveLimitAndMain(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		mainFiles    map[string]string
		branchFiles  map[string]string
		wantMetric   string
		wantFragment string
	}{
		{
			name: "go debt files",
			mainFiles: map[string]string{
				"cli/pkg/a.go": goDebtFiles(2),
			},
			branchFiles: map[string]string{
				"cli/pkg/a.go": goDebtFiles(3),
			},
			wantMetric:   "devloop.marked.go.files",
			wantFragment: "devloop.marked.go.files: branch 3 > limit 2 (main 2, +1)",
		},
		{
			name: "rust exempt time",
			mainFiles: map[string]string{
				"core/lib.rs": rustExemptTime(1),
			},
			branchFiles: map[string]string{
				"core/lib.rs": rustExemptTime(2),
			},
			wantMetric:   "devloop.exempt.rust.time",
			wantFragment: "devloop.exempt.rust.time: branch 2 > limit 1 (main 1, +1)",
		},
		{
			name: "go test polls",
			mainFiles: map[string]string{
				"cli/pkg/a_test.go": goTestPolls(1),
			},
			branchFiles: map[string]string{
				"cli/pkg/a_test.go": goTestPolls(2),
			},
			wantMetric:   "devloop.polls.go",
			wantFragment: "devloop.polls.go: branch 2 > limit 1 (main 1, +1)",
		},
		{
			name: "known failures",
			mainFiles: map[string]string{
				"docs/proposals/forge/core-platform/findings/F999.md": "# F999\n",
			},
			branchFiles: map[string]string{
				knownFailuresRelPath: `[{"id":"devloop.polls.go@dev-loop","kind":"metric","finding":"F999","reason":"test","at_most":5}]` + "\n",
			},
			wantMetric:   "quality.known_failures",
			wantFragment: "quality.known_failures: branch 1 > limit 0 (main 0, +1)",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			baseFiles := map[string]string{
				thresholdsRelPath:    sampleThresholds,
				knownFailuresRelPath: "[]\n",
			}
			for k, v := range c.mainFiles {
				baseFiles[k] = v
			}
			f.commitNested(f.primary, "chore: baseline", baseFiles)
			mainBefore := f.rev("main")

			dir := f.branchNested("regress", c.branchFiles)
			orig := f.git(dir, "rev-parse", "HEAD")

			// Verify Check refuses and restores the branch without invoking Checks.
			var checkRuns atomic.Int32
			q := f.queueWithRatchet(counting(&checkRuns))
			rec, err := q.Check(t.Context(), "regress", Smoke)
			if err == nil || rec.Result != RatchetRefused {
				t.Fatalf("Check: rec=%+v err=%v, want RatchetRefused", rec, err)
			}
			if checkRuns.Load() != 0 {
				t.Fatalf("Check ran %d times; want ratchet to fail fast before Checks", checkRuns.Load())
			}
			if !strings.Contains(err.Error(), c.wantFragment) {
				t.Fatalf("Check error:\n%v\nwant substring %q", err, c.wantFragment)
			}
			var rerr *RatchetError
			if !errors.As(err, &rerr) || len(rerr.Violations) != 1 || rerr.Violations[0].Metric != c.wantMetric {
				t.Fatalf("Check error type/violations: %#v", err)
			}
			if tip := f.git(dir, "rev-parse", "HEAD"); tip != orig {
				t.Fatalf("Check did not restore branch: at %s, want %s", tip, orig)
			}

			// Verify Land refuses, records RatchetRefused, does not move main, and restores branch.
			rec, err = q.Land(t.Context(), "regress", Smoke)
			if err == nil || rec.Result != RatchetRefused {
				t.Fatalf("Land: rec=%+v err=%v, want RatchetRefused", rec, err)
			}
			if checkRuns.Load() != 0 {
				t.Fatalf("Land ran Checks %d times; want 0", checkRuns.Load())
			}
			if !strings.Contains(err.Error(), c.wantFragment) {
				t.Fatalf("Land error:\n%v\nwant substring %q", err, c.wantFragment)
			}
			if f.rev("main") != mainBefore {
				t.Fatal("main moved on ratchet refusal")
			}
			if tip := f.git(dir, "rev-parse", "HEAD"); tip != orig {
				t.Fatalf("Land did not restore branch: at %s, want %s", tip, orig)
			}
			recs := f.records()
			if len(recs) != 1 || recs[0].Result != RatchetRefused || !strings.Contains(recs[0].Detail, c.wantFragment) {
				t.Fatalf("lands.jsonl records: %+v", recs)
			}
		})
	}
}

func TestRatchetIgnoresPreExistingMainDriftUnlessBranchWorsensIt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// Main already drifted to 4 debt(files) marks, above the limit of 2!
	f.commitNested(f.primary, "chore: pre-existing drift on main", map[string]string{
		thresholdsRelPath:    sampleThresholds,
		knownFailuresRelPath: "[]\n",
		"cli/pkg/a.go":       goDebtFiles(4),
	})

	// 1. Unrelated Go change keeps debt at 4 (branch == main > limit): must PASS.
	f.branchNested("no-new-debt", map[string]string{
		"cli/pkg/b.go": "package sample\n\nfunc other() {}\n",
	})
	rec, err := f.queueWithRatchet(passing).Land(t.Context(), "no-new-debt", Smoke)
	if err != nil || rec.Result != Landed {
		t.Fatalf("unrelated branch blocked by pre-existing main drift: rec=%+v err=%v\n%s", rec, err, f.out)
	}

	// 2. Branch that burns down debt from 4 -> 3 (still > limit 2, but < main 4): must PASS.
	f.branchNested("burn-down", map[string]string{
		"cli/pkg/a.go": goDebtFiles(3),
	})
	rec, err = f.queueWithRatchet(passing).Land(t.Context(), "burn-down", Smoke)
	if err != nil || rec.Result != Landed {
		t.Fatalf("burn-down branch blocked while still above limit: rec=%+v err=%v\n%s", rec, err, f.out)
	}

	// 3. Branch that worsens drifted debt from 3 -> 4 (branch > main > limit): must REFUSE.
	f.branchNested("worsen-drift", map[string]string{
		"cli/pkg/a.go": goDebtFiles(4),
	})
	rec, err = f.queueWithRatchet(passing).Land(t.Context(), "worsen-drift", Smoke)
	if err == nil || rec.Result != RatchetRefused {
		t.Fatalf("worsening pre-existing drift: rec=%+v err=%v, want RatchetRefused", rec, err)
	}
	want := "devloop.marked.go.files: branch 4 > limit 2 (main 3, +1)"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error:\n%v\nwant substring %q", err, want)
	}
}

func TestWorkingTreeRatchetUncommittedModificationRefuses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		path         string
		baseText     string
		editedText   string
		wantMetric   string
		wantFragment string
	}{
		{
			name:         "bound timeout",
			path:         "core/tests/sample_test.rs",
			baseText:     rustBoundTimeout(1),
			editedText:   rustBoundTimeout(2),
			wantMetric:   "devloop.bound.rust_test.timeout",
			wantFragment: "devloop.bound.rust_test.timeout: branch 2 > limit 1 (main 1, +1)",
		},
		{
			name:         "rust debt time",
			path:         "core/src/log.rs",
			baseText:     rustDebtTime(1),
			editedText:   rustDebtTime(2),
			wantMetric:   "devloop.marked.rust.time",
			wantFragment: "devloop.marked.rust.time: branch 2 > limit 1 (main 1, +1)",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			base := f.commitNested(f.primary, "chore: baseline", map[string]string{
				thresholdsRelPath:    sampleThresholds,
				knownFailuresRelPath: "[]\n",
				c.path:               c.baseText,
			})

			// Uncommitted modification in working tree (not staged, not committed).
			f.writeNested(f.primary, map[string]string{c.path: c.editedText})

			var out bytes.Buffer
			err := CheckWorkingTreeRatchet(t.Context(), f.primary, base, &out)
			if err == nil {
				t.Fatalf("CheckWorkingTreeRatchet succeeded, want RatchetError (out=%q)", out.String())
			}
			var rerr *RatchetError
			if !errors.As(err, &rerr) || len(rerr.Violations) != 1 || rerr.Violations[0].Metric != c.wantMetric {
				t.Fatalf("CheckWorkingTreeRatchet error = %#v, want single violation %s", err, c.wantMetric)
			}
			if !strings.Contains(err.Error(), c.wantFragment) {
				t.Fatalf("error:\n%v\nwant substring %q", err, c.wantFragment)
			}
		})
	}
}

func TestWorkingTreeRatchetUntrackedFileRefuses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	base := f.commitNested(f.primary, "chore: baseline", map[string]string{
		thresholdsRelPath:    sampleThresholds,
		knownFailuresRelPath: "[]\n",
		"core/tests/a.rs":    rustBoundTimeout(1),
	})

	// Untracked new Rust file pushes devloop.bound.rust_test.timeout from 1 -> 2 (> limit 1).
	f.writeNested(f.primary, map[string]string{
		"core/tests/untracked_new.rs": rustBoundTimeout(1),
	})

	var out bytes.Buffer
	err := CheckWorkingTreeRatchet(t.Context(), f.primary, base, &out)
	if err == nil {
		t.Fatalf("CheckWorkingTreeRatchet succeeded on untracked regression, want RatchetError (out=%q)", out.String())
	}
	var rerr *RatchetError
	if !errors.As(err, &rerr) || len(rerr.Violations) != 1 || rerr.Violations[0].Metric != "devloop.bound.rust_test.timeout" {
		t.Fatalf("CheckWorkingTreeRatchet error = %#v", err)
	}
	want := "devloop.bound.rust_test.timeout: branch 2 > limit 1 (main 1, +1)"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error:\n%v\nwant substring %q", err, want)
	}

	// Untracked Go test file with wall-clock polls above limit also refuses.
	f2 := newFixture(t)
	base2 := f2.commitNested(f2.primary, "chore: baseline", map[string]string{
		thresholdsRelPath:    sampleThresholds,
		knownFailuresRelPath: "[]\n",
		"cli/pkg/a_test.go":  goTestPolls(1),
	})
	f2.writeNested(f2.primary, map[string]string{
		"cli/pkg/untracked_test.go": goTestPolls(1),
	})
	err = CheckWorkingTreeRatchet(t.Context(), f2.primary, base2, &bytes.Buffer{})
	var rerr2 *RatchetError
	if !errors.As(err, &rerr2) || len(rerr2.Violations) != 1 || rerr2.Violations[0].Metric != "devloop.polls.go" {
		t.Fatalf("untracked Go polls error = %#v, want devloop.polls.go violation", err)
	}
}

func TestWorkingTreeRatchetDeletedFilePassesCleanly(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	base := f.commitNested(f.primary, "chore: baseline", map[string]string{
		thresholdsRelPath:    sampleThresholds,
		knownFailuresRelPath: "[]\n",
		"core/src/old.rs":    rustDebtTime(1),
	})

	// Delete tracked file directly in the working tree without staging.
	if err := os.Remove(filepath.Join(f.primary, "core", "src", "old.rs")); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := CheckWorkingTreeRatchet(t.Context(), f.primary, base, &out); err != nil {
		t.Fatalf("CheckWorkingTreeRatchet failed on deleted file: %v", err)
	}
	if got, want := out.String(), "ratchet: ok (1 relevant file(s) checked)\n"; got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

func TestWorkingTreeRatchetCleanAndNonRegressingPass(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	base := f.commitNested(f.primary, "chore: baseline", map[string]string{
		thresholdsRelPath:    sampleThresholds,
		knownFailuresRelPath: "[]\n",
		"cli/pkg/a.go":       goDebtFiles(1),
	})

	// 1. Clean working tree skips cleanly with no output.
	var out bytes.Buffer
	if err := CheckWorkingTreeRatchet(t.Context(), f.primary, base, &out); err != nil {
		t.Fatalf("clean working tree: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("clean working tree printed %q, want empty", out.String())
	}

	// 2. Non-regressing working tree edit (1 -> 2, within limit 2) passes and prints ratchet: ok.
	f.writeNested(f.primary, map[string]string{
		"cli/pkg/a.go": goDebtFiles(2),
	})
	if err := CheckWorkingTreeRatchet(t.Context(), f.primary, base, &out); err != nil {
		t.Fatalf("non-regressing working tree: %v", err)
	}
	if got, want := out.String(), "ratchet: ok (1 relevant file(s) checked)\n"; got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

func TestWorkingTreeRatchetRespectsSkipEnv(t *testing.T) {
	f := newFixture(t)
	base := f.commitNested(f.primary, "chore: baseline", map[string]string{
		thresholdsRelPath:    sampleThresholds,
		knownFailuresRelPath: "[]\n",
		"core/src/log.rs":    rustDebtTime(1),
	})
	f.writeNested(f.primary, map[string]string{
		"core/src/log.rs": rustDebtTime(2),
	})
	t.Setenv(SkipRatchetEnv, "1")
	if err := CheckWorkingTreeRatchet(t.Context(), f.primary, base, io.Discard); err != nil {
		t.Fatalf("CheckWorkingTreeRatchet with %s=1 failed: %v", SkipRatchetEnv, err)
	}
}
