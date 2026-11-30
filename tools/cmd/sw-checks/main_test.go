package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/checktier"
	"github.com/fairly-certain/somewhere/tools/internal/landqueue"
)

// gitIn runs git in dir with no host configuration and a fixed identity.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	global := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(global, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+global, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// A rename is a change to both paths, staged or committed: moving a document out of the
// embedded assets is a change to the code (code=true), not to documents alone.
func TestARenameChangesBothPaths(t *testing.T) {
	t.Parallel()
	repo := filepath.Join(t.TempDir(), "repo")
	gitIn(t, filepath.Dir(repo), "init", "-q", "-b", "main", repo)
	asset := filepath.Join(repo, "clients", "cli", "pkg", "assets", "provision", "docs")
	if err := os.MkdirAll(asset, 0o750); err != nil {
		t.Fatal(err)
	}
	text := strings.Repeat("A document the provisioning bundle embeds.\n", 20)
	if err := os.WriteFile(filepath.Join(asset, "deployment.md"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "add", ".")
	gitIn(t, repo, "commit", "-q", "-m", "first")
	base := gitIn(t, repo, "rev-parse", "HEAD")
	if err := os.MkdirAll(filepath.Join(repo, "docs", "moved"), 0o750); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "mv", "clients/cli/pkg/assets/provision/docs/deployment.md", "docs/moved/x.md")
	want := []string{"clients/cli/pkg/assets/provision/docs/deployment.md", "docs/moved/x.md"}
	for _, stage := range []string{"staged", "committed"} {
		if stage == "committed" {
			gitIn(t, repo, "commit", "-q", "-m", "move")
		}
		changed, err := changedFiles(t.Context(), repo, base)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(changed, " ") != strings.Join(want, " ") {
			t.Errorf("%s: the change is %v, want %v", stage, changed, want)
		}
		if scope := checktier.ChooseCI(checktier.Inputs{Changed: changed}); !scope.Code {
			t.Errorf("%s: a document moved out of the assets gives code=false: %v", stage, scope.Why)
		}
	}
}

// The base is --base when given; else the local main in a worktree with a forge-lane file;
// else origin/main when it exists, and main without it.
func TestBaseRef(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	primary := filepath.Join(root, "primary")
	gitIn(t, root, "init", "-q", "-b", "main", primary)
	gitIn(t, primary, "commit", "-q", "--allow-empty", "-m", "first")
	lane := filepath.Join(root, "lane")
	gitIn(t, primary, "worktree", "add", "-q", "-b", "k", lane)
	plain := filepath.Join(root, "plain")
	gitIn(t, primary, "worktree", "add", "-q", "-b", "p", plain)
	if err := os.WriteFile(filepath.Join(gitIn(t, lane, "rev-parse", "--absolute-git-dir"), "sw-lane"), []byte("core\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	check := func(dir, base, wantRef, wantWhy string) {
		t.Helper()
		ref, why, err := baseRef(t.Context(), dir, base)
		if err != nil || ref != wantRef || !strings.Contains(why, wantWhy) {
			t.Errorf("%s with base %q: %q, %q, %v; want %q, %q", filepath.Base(dir), base, ref, why, err, wantRef, wantWhy)
		}
	}
	check(primary, "", "main", "main")
	check(lane, "", "main", "the local main, as this worktree has a sw-lane file")
	check(lane, "HEAD~0", "HEAD~0", "HEAD~0")

	gitIn(t, primary, "update-ref", "refs/remotes/origin/main", "HEAD")
	check(primary, "", "origin/main", "origin/main")
	check(plain, "", "origin/main", "origin/main")
	check(lane, "", "main", "the local main")
}

func TestRatchetPreflightTiersAndFlags(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	gitIn(t, filepath.Dir(repo), "init", "-q", "-b", "main", repo)

	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("cli/testdata/scorecard/thresholds.json", `{
  "devloop.bound.rust_test.timeout@dev-loop": {"limit":1,"unit":"count","better":"lower","noise":0}
}
`)
	write("cli/testdata/scorecard/known-failures.json", "[]\n")
	write("core/tests/sample_test.rs", "// ast-grep-ignore: no-real-timeout-in-test-files -- bound\x28timeout): baseline\nfn ok() {}\n")
	gitIn(t, repo, "add", ".")
	gitIn(t, repo, "commit", "-q", "-m", "baseline")
	base := gitIn(t, repo, "rev-parse", "HEAD")

	// Add a second bound(timeout) mark in the working tree (exceeds limit 1).
	write("core/tests/sample_test.rs",
		"// ast-grep-ignore: no-real-timeout-in-test-files -- bound\x28timeout): baseline\n"+
			"// ast-grep-ignore: no-real-timeout-in-test-files -- bound\x28timeout): regress\n"+
			"fn ok() {}\n")

	// Smoke and Targeted must refuse with *landqueue.RatchetError.
	for _, tier := range []checktier.Tier{checktier.Smoke, checktier.Targeted} {
		var out bytes.Buffer
		err := ratchetPreflight(t.Context(), tier, false, repo, base, &out)
		var rerr *landqueue.RatchetError
		if !errors.As(err, &rerr) {
			t.Fatalf("%s: got %v, want *landqueue.RatchetError", tier, err)
		}
	}

	// Check tier and --plan must NOT run the ratchet.
	if err := ratchetPreflight(t.Context(), checktier.Check, false, repo, base, &bytes.Buffer{}); err != nil {
		t.Fatalf("check tier unexpectedly ran ratchet: %v", err)
	}
	if err := ratchetPreflight(t.Context(), checktier.Smoke, true, repo, base, &bytes.Buffer{}); err != nil {
		t.Fatalf("--plan unexpectedly ran ratchet: %v", err)
	}
	if err := ratchetPreflight(t.Context(), checktier.Smoke, false, repo, "", &bytes.Buffer{}); err != nil {
		t.Fatalf("empty mergeBase unexpectedly failed: %v", err)
	}

	// SOMEWHERE_LAND_SKIP_RATCHET=1 skips cleanly.
	t.Setenv(landqueue.SkipRatchetEnv, "1")
	if err := ratchetPreflight(t.Context(), checktier.Smoke, false, repo, base, &bytes.Buffer{}); err != nil {
		t.Fatalf("skip env unexpectedly failed: %v", err)
	}
	t.Setenv(landqueue.SkipRatchetEnv, "")

	// Removing the regression passes and emits the trace line.
	write("core/tests/sample_test.rs", "// ast-grep-ignore: no-real-timeout-in-test-files -- bound\x28timeout): baseline\nfn ok() {}\n// comment\n")
	var out, traceBuf bytes.Buffer
	ctx := withTracer(t.Context(), newTracer(true, &traceBuf))
	if err := ratchetPreflight(ctx, checktier.Smoke, false, repo, base, &out); err != nil {
		t.Fatalf("clean non-regressing edit failed: %v", err)
	}
	if !strings.Contains(out.String(), "ratchet: ok (1 relevant file(s) checked)") {
		t.Fatalf("stdout = %q, want ratchet ok line", out.String())
	}
	if !strings.Contains(traceBuf.String(), "preflight: static-debt ratchet") {
		t.Fatalf("trace = %q, want preflight: static-debt ratchet", traceBuf.String())
	}
}
