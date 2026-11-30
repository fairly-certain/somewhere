package lane

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestPrimaryHooksPointsToToolsGitHooks(t *testing.T) {
	t.Parallel()
	common := filepath.Join(t.TempDir(), "repo", ".git")
	got := PrimaryHooks(common)
	want := filepath.Join(filepath.Dir(common), "tools", "scripts", "git-hooks")
	if got != want {
		t.Fatalf("PrimaryHooks(%q) = %q, want %q", common, got, want)
	}
}

func TestUnsafeConfigAllowsPrimaryAndRelativeToolsHooksPath(t *testing.T) {
	t.Parallel()
	dir := gitRepo(t, "README.md")
	common := filepath.Join(dir, ".git")
	hooks := PrimaryHooks(common)

	// Absolute PrimaryHooks path (as `make hooks` writes) is allowed.
	gitIn(t, dir, "config", "core.hooksPath", hooks)
	bad, err := UnsafeConfig(t.Context(), dir, hooks, runner.ExecRunner{})
	if err != nil || len(bad) != 0 {
		t.Fatalf("UnsafeConfig with PrimaryHooks (%q): bad=%v err=%v", hooks, bad, err)
	}

	// Relative tools/scripts/git-hooks is allowed.
	gitIn(t, dir, "config", "core.hooksPath", "tools/scripts/git-hooks")
	bad, err = UnsafeConfig(t.Context(), dir, hooks, runner.ExecRunner{})
	if err != nil || len(bad) != 0 {
		t.Fatalf("UnsafeConfig with relative tools/scripts/git-hooks: bad=%v err=%v", bad, err)
	}

	// Arbitrary hooks paths (including legacy or traversal paths) are still refused.
	for _, evil := range []string{
		filepath.Join(t.TempDir(), "evil-hooks"),
		"../tools/scripts/git-hooks",
		"cli/scripts/git-hooks",
		"/tmp/other-hooks",
	} {
		gitIn(t, dir, "config", "core.hooksPath", evil)
		bad, err = UnsafeConfig(t.Context(), dir, hooks, runner.ExecRunner{})
		if err != nil {
			t.Fatalf("UnsafeConfig(%q): unexpected error: %v", evil, err)
		}
		if len(bad) == 0 || !strings.Contains(bad[0], "core.hookspath") {
			t.Fatalf("UnsafeConfig(%q) = %v; want refusal naming core.hookspath", evil, bad)
		}
	}
}
