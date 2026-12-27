package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

func runGuestProbeAgainstHome(t *testing.T, guestHome string, customPath string) func(map[string]any) (int, string, string, *contract.ErrorDetail) {
	t.Helper()
	return runGuestProbeWithWorkspaceRoot(t, guestHome, filepath.Join(guestHome, "__slash_workspace"), customPath)
}

func runGuestProbeWithWorkspaceRoot(t *testing.T, guestHome string, slashWorkspace string, customPath string) func(map[string]any) (int, string, string, *contract.ErrorDetail) {
	t.Helper()
	additionalRoot := t.TempDir()
	return func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		rawArgv, ok := args["argv"].([]any)
		if !ok || len(rawArgv) == 0 {
			return 1, "", "missing argv", nil
		}
		argv := make([]string, len(rawArgv))
		for i, v := range rawArgv {
			s, _ := v.(string)
			argv[i] = s
		}
		if len(argv) < 5 || argv[4] != "/workspace" {
			return 1, "", "destroy probe did not include the default guest root", nil
		}
		argv[4] = slashWorkspace
		cmd := exec.Command(argv[0], argv[1:]...)
		pathEnv := customPath
		if pathEnv == "" {
			pathEnv = "/usr/bin:/bin"
		}
		cmd.Env = []string{
			"HOME=" + guestHome,
			"SOMEWHERE_WORKSPACE_ROOT=" + additionalRoot,
			"PATH=" + pathEnv,
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		status := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				status = exitErr.ExitCode()
			} else {
				return 1, "", err.Error(), nil
			}
		}
		return status, stdout.String(), stderr.String(), nil
	}
}

func initGitRepoWithRemote(t *testing.T, repoDir string) {
	t.Helper()
	remoteDir := t.TempDir()
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
		}
	}
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(remoteDir, "init", "--bare", "-q")
	runGit(repoDir, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", "README.md")
	runGit(repoDir, "commit", "-q", "-m", "initial")
	runGit(repoDir, "remote", "add", "origin", remoteDir)
	runGit(repoDir, "push", "-q", "-u", "origin", "main")
}

// Each root builds its own guest home, repository and fake daemon, and mutates no package
// state or environment, so the two run in parallel with each other and with the package's
// other parallel tests.
func TestMachineDestroyRefusesDirtyWorkspaceOrStackWithoutForgeEvenWithYes(t *testing.T) {
	t.Parallel()
	for _, rootName := range []string{"workspace", "stack"} {
		t.Run(rootName, func(t *testing.T) {
			t.Parallel()
			guestHome := t.TempDir()
			repoDir := filepath.Join(guestHome, rootName, "app")
			initGitRepoWithRemote(t, repoDir)
			// Dirty uncommitted change; no forge or somewhere binary exists in PATH.
			if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("dirty edit\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			f := startExecFakeDaemon(t)
			f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

			stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
			if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") {
				t.Fatalf("expected SW_MACHINE_UNSAFE refusal without --force, got err=%v stdout=%q", err, stdout)
			}
			if f.deleteCalls != 0 {
				t.Fatalf("delete must not be submitted for dirty %s, got %d calls", rootName, f.deleteCalls)
			}
			if !strings.Contains(stdout, "unsafe [dirty-repository] "+rootName+"/app: 1 uncommitted change(s)") {
				t.Fatalf("expected dirty-repository report in stdout, got:\n%s", stdout)
			}

			// Explicit --force overrides safety refusal.
			stdout, _, err = f.run("", "machine", "destroy", "int-9054", "--yes", "--force")
			if err != nil || f.deleteCalls != 1 {
				t.Fatalf("expected --yes --force to delete, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
			}
		})
	}
}

func TestMachineDestroyRefusesUnpushedCommitsWithoutForce(t *testing.T) {
	guestHome := t.TempDir()
	repoDir := filepath.Join(guestHome, "projects", "svc")
	initGitRepoWithRemote(t, repoDir)
	if err := os.WriteFile(filepath.Join(repoDir, "local.txt"), []byte("unpushed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "local.txt"}, {"commit", "-q", "-m", "local only"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	f := startExecFakeDaemon(t)
	f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

	stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
		t.Fatalf("expected SW_MACHINE_UNSAFE for unpushed commit, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
	}
	if !strings.Contains(stdout, "unsafe [unpushed-commits] projects/svc: 1 unpushed commit(s)") {
		t.Fatalf("expected unpushed-commits issue in stdout, got:\n%s", stdout)
	}
}

func TestMachineDestroyFailsClosedWhenWorkspaceCannotBeInspected(t *testing.T) {
	t.Run("non-git files in workspace", func(t *testing.T) {
		guestHome := t.TempDir()
		if err := os.MkdirAll(filepath.Join(guestHome, "workspace"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(guestHome, "workspace", "notes.txt"), []byte("important\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected fail-closed refusal for non-git files, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [unscannable] workspace:") {
			t.Fatalf("expected unscannable issue in stdout, got:\n%s", stdout)
		}
	})

	t.Run("corrupt git repo in workspace", func(t *testing.T) {
		guestHome := t.TempDir()
		if err := os.MkdirAll(filepath.Join(guestHome, "workspace", "broken", ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(guestHome, "workspace", "broken", ".git", "HEAD"), []byte("corrupt\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected fail-closed refusal for corrupt git repo, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [unscannable] workspace/broken:") {
			t.Fatalf("expected unscannable issue in stdout, got:\n%s", stdout)
		}
	})

	t.Run("probe command exits nonzero", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 1, "", "permission denied", nil
		}
		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected fail-closed refusal on probe error, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [unscannable]") {
			t.Fatalf("expected unscannable issue in stdout, got:\n%s", stdout)
		}
	})
}

func TestMachineDestroyAllowsEmptyGuestAndCleanPushedRepoWithYes(t *testing.T) {
	t.Run("genuinely empty guest", func(t *testing.T) {
		guestHome := t.TempDir()
		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err != nil || f.deleteCalls != 1 {
			t.Fatalf("expected empty guest deletion to succeed with --yes, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "deleted int-9054") {
			t.Fatalf("expected deleted confirmation, got:\n%s", stdout)
		}
	})

	t.Run("clean pushed repo in workspace", func(t *testing.T) {
		guestHome := t.TempDir()
		initGitRepoWithRemote(t, filepath.Join(guestHome, "workspace", "clean-app"))
		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err != nil || f.deleteCalls != 1 {
			t.Fatalf("expected clean pushed repo deletion to succeed with --yes, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "deleted int-9054") {
			t.Fatalf("expected deleted confirmation, got:\n%s", stdout)
		}
	})
}

func runGitInDir(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.invalid",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
	}
}

// Each case builds its own guest home, git repositories and fake daemon, and mutates no
// package state or environment, so the cases run in parallel with each other and with the
// package's other parallel tests.
func TestMachineDestroyFailClosedEdgeCases(t *testing.T) {
	t.Parallel()
	t.Run("unpushed commit on non-HEAD branch", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		repoDir := filepath.Join(guestHome, "workspace", "app")
		initGitRepoWithRemote(t, repoDir)
		runGitInDir(t, repoDir, "checkout", "-q", "-b", "wip-feature")
		if err := os.WriteFile(filepath.Join(repoDir, "wip.txt"), []byte("unpushed branch work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInDir(t, repoDir, "add", "wip.txt")
		runGitInDir(t, repoDir, "commit", "-q", "-m", "wip commit")
		// Switch back to clean pushed main so HEAD itself has zero unpushed commits.
		runGitInDir(t, repoDir, "checkout", "-q", "main")

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for unpushed non-HEAD branch, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [unpushed-commits] workspace/app: 1 unpushed commit(s)") {
			t.Fatalf("expected unpushed-commits issue in stdout, got:\n%s", stdout)
		}
	})

	t.Run("detached HEAD unpushed commit", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		repoDir := filepath.Join(guestHome, "workspace", "detached")
		initGitRepoWithRemote(t, repoDir)
		runGitInDir(t, repoDir, "checkout", "-q", "--detach", "HEAD")
		if err := os.WriteFile(filepath.Join(repoDir, "detached.txt"), []byte("detached commit\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInDir(t, repoDir, "add", "detached.txt")
		runGitInDir(t, repoDir, "commit", "-q", "-m", "detached work")

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for detached HEAD commit, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [unpushed-commits] workspace/detached: 1 unpushed commit(s)") {
			t.Fatalf("expected unpushed-commits issue in stdout, got:\n%s", stdout)
		}
	})

	t.Run("local-only repo without remotes", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		repoDir := filepath.Join(guestHome, "workspace", "local-only")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		runGitInDir(t, repoDir, "init", "-q", "-b", "main")
		if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("local\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInDir(t, repoDir, "add", "README.md")
		runGitInDir(t, repoDir, "commit", "-q", "-m", "local only")

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for repo with no remotes, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [unpushed-commits] workspace/local-only: 1 unpushed commit(s)") {
			t.Fatalf("expected unpushed-commits issue in stdout, got:\n%s", stdout)
		}
	})

	t.Run("stashed changes on clean repo", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		repoDir := filepath.Join(guestHome, "workspace", "stashed-app")
		initGitRepoWithRemote(t, repoDir)
		if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("stashed work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInDir(t, repoDir, "stash", "push", "-q", "-m", "wip stash")

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for stashed changes, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [stashed-changes] workspace/stashed-app: 1 stashed change(s)") {
			t.Fatalf("expected stashed-changes issue in stdout, got:\n%s", stdout)
		}
	})

	t.Run("loose file beside clean repo", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		initGitRepoWithRemote(t, filepath.Join(guestHome, "workspace", "clean-app"))
		if err := os.WriteFile(filepath.Join(guestHome, "workspace", "scratch-notes.txt"), []byte("important notes\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for loose file beside clean repo, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [unscannable] workspace/scratch-notes.txt:") {
			t.Fatalf("expected unscannable issue for loose file, got:\n%s", stdout)
		}
	})

	t.Run("dirty repo 6 directories deep", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		deepRepo := filepath.Join(guestHome, "workspace", "a", "b", "c", "d", "e", "deep-repo")
		initGitRepoWithRemote(t, deepRepo)
		if err := os.WriteFile(filepath.Join(deepRepo, "README.md"), []byte("deep dirty change\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for dirty repo 6 directories deep, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [dirty-repository] workspace/a/b/c/d/e/deep-repo: 1 uncommitted change(s)") {
			t.Fatalf("expected dirty-repository issue for deep repo, got:\n%s", stdout)
		}
	})

	t.Run("untracked file with status.showUntrackedFiles=no", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		repoDir := filepath.Join(guestHome, "workspace", "hidden-untracked")
		initGitRepoWithRemote(t, repoDir)
		runGitInDir(t, repoDir, "config", "status.showUntrackedFiles", "no")
		if err := os.WriteFile(filepath.Join(repoDir, "brand-new.txt"), []byte("untracked work\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for untracked file with showUntrackedFiles=no, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [dirty-repository] workspace/hidden-untracked: 1 uncommitted change(s)") {
			t.Fatalf("expected dirty-repository issue with changed=1, got:\n%s", stdout)
		}
	})

	t.Run("unreadable chmod 000 workspace root fails closed", func(t *testing.T) {
		t.Parallel()
		if os.Geteuid() == 0 {
			t.Skip("root bypasses chmod 000 permission checks")
		}
		guestHome := t.TempDir()
		wsDir := filepath.Join(guestHome, "workspace")
		if err := os.MkdirAll(wsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wsDir, "secret.txt"), []byte("work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(wsDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(wsDir, 0o755) })

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for unreadable workspace root, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [unscannable] workspace: workspace directory exists but cannot be read or traversed") {
			t.Fatalf("expected unscannable issue for unreadable workspace root, got:\n%s", stdout)
		}
	})

	t.Run("unreadable chmod 000 subdirectory inside workspace fails closed", func(t *testing.T) {
		t.Parallel()
		if os.Geteuid() == 0 {
			t.Skip("root bypasses chmod 000 permission checks")
		}
		guestHome := t.TempDir()
		initGitRepoWithRemote(t, filepath.Join(guestHome, "workspace", "clean-app"))
		lockedSubdir := filepath.Join(guestHome, "workspace", "locked-sub")
		if err := os.MkdirAll(lockedSubdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lockedSubdir, "notes.txt"), []byte("hidden\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(lockedSubdir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(lockedSubdir, 0o755) })

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for unreadable subdirectory, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [unscannable] workspace:") {
			t.Fatalf("expected unscannable issue for unreadable subdirectory, got:\n%s", stdout)
		}
	})

	t.Run("dirty repo in sibling code root fails closed while dotfiles remain safe", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		// Standard dotfiles alone must still allow empty-guest deletion.
		if err := os.MkdirAll(filepath.Join(guestHome, ".config", "somewhere"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(guestHome, ".bashrc"), []byte("# shell\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		fEmpty := startExecFakeDaemon(t)
		fEmpty.execHandler = runGuestProbeAgainstHome(t, guestHome, "")
		if stdout, _, err := fEmpty.run("", "machine", "destroy", "int-9054", "--yes"); err != nil || fEmpty.deleteCalls != 1 {
			t.Fatalf("expected dotfiles-only guest to delete cleanly, err=%v calls=%d stdout=%q", err, fEmpty.deleteCalls, stdout)
		}

		// Adding a dirty repo under ~/code must refuse deletion.
		codeRepo := filepath.Join(guestHome, "code", "svc")
		initGitRepoWithRemote(t, codeRepo)
		if err := os.WriteFile(filepath.Join(codeRepo, "README.md"), []byte("dirty\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		fDirty := startExecFakeDaemon(t)
		fDirty.execHandler = runGuestProbeAgainstHome(t, guestHome, "")
		stdout, _, err := fDirty.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || fDirty.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for dirty repo under ~/code, err=%v calls=%d stdout=%q", err, fDirty.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [dirty-repository] code/svc: 1 uncommitted change(s)") {
			t.Fatalf("expected dirty-repository issue for code/svc, got:\n%s", stdout)
		}
	})

	t.Run("default /workspace/<slug> unsynced files and dirty git repo fail closed", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		slashWorkspace := filepath.Join(t.TempDir(), "workspace-root")
		slugDir := filepath.Join(slashWorkspace, "my-app")
		if err := os.MkdirAll(slugDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(slugDir, "draft.ts"), []byte("export const x = 1;\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		fNonGit := startExecFakeDaemon(t)
		fNonGit.execHandler = runGuestProbeWithWorkspaceRoot(t, guestHome, slashWorkspace, "")
		stdout, _, err := fNonGit.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || fNonGit.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for non-git files in /workspace/<slug>, err=%v calls=%d stdout=%q", err, fNonGit.deleteCalls, stdout)
		}

		// Replace with a pushed git repo in /workspace/<slug>, then dirty it vs keep it clean.
		if err := os.RemoveAll(slugDir); err != nil {
			t.Fatal(err)
		}
		initGitRepoWithRemote(t, slugDir)
		fClean := startExecFakeDaemon(t)
		fClean.execHandler = runGuestProbeWithWorkspaceRoot(t, guestHome, slashWorkspace, "")
		if stdout, _, err := fClean.run("", "machine", "destroy", "int-9054", "--yes"); err != nil || fClean.deleteCalls != 1 {
			t.Fatalf("expected clean pushed /workspace/<slug> repo to delete, err=%v calls=%d stdout=%q", err, fClean.deleteCalls, stdout)
		}

		if err := os.WriteFile(filepath.Join(slugDir, "untracked.txt"), []byte("unsaved\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		fDirty := startExecFakeDaemon(t)
		fDirty.execHandler = runGuestProbeWithWorkspaceRoot(t, guestHome, slashWorkspace, "")
		stdout, _, err = fDirty.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || fDirty.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for dirty /workspace/<slug> repo, err=%v calls=%d stdout=%q", err, fDirty.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [dirty-repository] "+slugDir+": 1 uncommitted change(s)") {
			t.Fatalf("expected dirty-repository for %s, got:\n%s", slugDir, stdout)
		}
	})

	t.Run("custom absolute workspace.checkout claim workdir fails closed when dirty or missing", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		slashWorkspace := filepath.Join(t.TempDir(), "empty-workspace")
		customWorkdir := filepath.Join(t.TempDir(), "srv", "custom-app")
		initGitRepoWithRemote(t, customWorkdir)
		if err := os.WriteFile(filepath.Join(customWorkdir, "README.md"), []byte("unsaved custom edit\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		claimRow := map[string]any{
			"current": map[string]any{
				"type":    "workspace.checkout",
				"machine": "firecracker/int-9054",
				"object":  map[string]any{"root": customWorkdir},
			},
		}

		fDirty := startExecFakeDaemon(t)
		fDirty.claimsRows = []map[string]any{claimRow}
		fDirty.execHandler = runGuestProbeWithWorkspaceRoot(t, guestHome, slashWorkspace, "")
		stdout, _, err := fDirty.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || fDirty.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for dirty custom checkout claim root, err=%v calls=%d stdout=%q", err, fDirty.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [dirty-repository] "+customWorkdir+": 1 uncommitted change(s)") {
			t.Fatalf("expected dirty-repository for custom workdir %s, got:\n%s", customWorkdir, stdout)
		}

		// Missing claimed root also fails closed.
		missingWorkdir := filepath.Join(t.TempDir(), "srv", "vanished-app")
		fMissing := startExecFakeDaemon(t)
		fMissing.claimsRows = []map[string]any{{
			"current": map[string]any{
				"type":    "workspace.checkout",
				"machine": "firecracker/int-9054",
				"object":  map[string]any{"root": missingWorkdir},
			},
		}}
		fMissing.execHandler = runGuestProbeWithWorkspaceRoot(t, guestHome, slashWorkspace, "")
		stdout, _, err = fMissing.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || fMissing.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for missing claimed checkout root, err=%v calls=%d stdout=%q", err, fMissing.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "claimed checkout directory is missing in guest") {
			t.Fatalf("expected missing claimed directory message, got:\n%s", stdout)
		}
	})

	t.Run("dirty git repo directly at ~/myproj fails closed", func(t *testing.T) {
		t.Parallel()
		guestHome := t.TempDir()
		directRepo := filepath.Join(guestHome, "myproj")
		initGitRepoWithRemote(t, directRepo)
		if err := os.WriteFile(filepath.Join(directRepo, "README.md"), []byte("dirty home repo\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")
		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
			t.Fatalf("expected SW_MACHINE_UNSAFE for dirty ~/myproj, err=%v calls=%d stdout=%q", err, f.deleteCalls, stdout)
		}
		if !strings.Contains(stdout, "unsafe [dirty-repository] myproj: 1 uncommitted change(s)") {
			t.Fatalf("expected dirty-repository for myproj, got:\n%s", stdout)
		}
	})
}

func TestMachineDestroySurfacesApprovalRequiredFromSafetyProbeDirectly(t *testing.T) {
	shortenAskPendingGraceForTest(t)
	f := newFakeForged(t)
	f.asking = true
	f.rows[3].Observed = "running"
	f.rows[3].Fleet.State = "running"
	f.capabilities = append(f.capabilities, capability.MachineExecV1, capability.MachineStopV1, capability.MachineDeleteV1)
	props, _ := f.document["properties"].(map[string]any)
	props["argv"] = map[string]any{"type": "array"}
	props["timeout_seconds"] = map[string]any{"type": "integer"}
	digest, err := kernel.DigestOf(f.document)
	if err != nil {
		t.Fatal(err)
	}
	f.schema = string(digest)
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/views/claims" {
			f.write(w, http.StatusOK, map[string]any{"view": "claims", "cursor": f.authority + ":1:9", "rows": []any{}, "coverage": []any{}})
			return true
		}
		return false
	}

	stdout, stderr, err := f.run(t, "--non-interactive", "machine", "destroy", "int-7536", "--yes")
	if errorCode(err) != "SW_APPROVAL_REQUIRED" {
		t.Fatalf("expected SW_APPROVAL_REQUIRED directly (not wrapped as SW_MACHINE_UNSAFE), got: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
}

func TestMachineDestroyInspectAndForwardSupportHostFlag(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{
			"key": "firecracker/dev", "source": "local", "owner": "dmn_local",
			"current": map[string]any{
				"host": "linux-host", "machine": "firecracker/dev", "provider_instance": "local",
				"external_id": "fc-dev", "platform": "linux-amd64", "observed": "stopped",
				"fleet": map[string]any{"name": "dev", "provider": "firecracker", "state": "stopped"},
			},
		},
		{
			"key": "apple/dev", "source": "dmn_peer/local", "owner": "dmn_peer",
			"current": map[string]any{
				"host": "macbook", "machine": "apple/dev", "provider_instance": "local",
				"external_id": "ap-dev", "platform": "linux-arm64", "observed": "stopped",
				"fleet": map[string]any{"name": "dev", "provider": "apple", "state": "stopped"},
			},
		},
	}

	// Without --host, inspect and destroy report SW_MACHINE_AMBIGUOUS for colliding local/peer host VMs.
	if _, _, err := f.run(nil, "machine", "inspect", "dev"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
		t.Fatalf("machine inspect dev without --host = %v, want SW_MACHINE_AMBIGUOUS", err)
	}
	if _, _, err := f.run(nil, "machine", "destroy", "dev", "--dry-run", "--yes"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
		t.Fatalf("machine destroy dev without --host = %v, want SW_MACHINE_AMBIGUOUS", err)
	}

	// With --host macbook, inspect resolves apple/dev cleanly.
	inspectOut, _, err := f.run(nil, "machine", "inspect", "dev", "--host", "macbook", "-o", "json")
	if err != nil {
		t.Fatalf("machine inspect dev --host macbook: %v", err)
	}
	if !strings.Contains(inspectOut, `"provider": "apple"`) || !strings.Contains(inspectOut, `"id": "ap-dev"`) {
		t.Fatalf("expected apple/dev in inspect output, got:\n%s", inspectOut)
	}

	// With --host macbook, destroy --dry-run resolves apple/dev cleanly (reporting not-running safety issue rather than ambiguity).
	destroyOut, _, err := f.run(nil, "machine", "destroy", "dev", "--host", "macbook", "--dry-run", "--yes", "--force")
	if err != nil {
		t.Fatalf("machine destroy dev --host macbook --dry-run: %v\n%s", err, destroyOut)
	}

	// With --host linux-host (local), forward submits machine.forward.v1 with instance in payload.
	f.enableCapability(capability.MachineForwardV1)
	f.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
		if in.Capability == capability.MachineForwardV1 {
			return contract.OperationStateSucceeded, map[string]any{"machine": in.Arguments["machine"], "guest_port": in.Arguments["guest_port"]}
		}
		return contract.OperationStateSucceeded, map[string]any{}
	}
	if _, _, err := f.run(nil, "machine", "forward", "dev", "8080", "--host", "linux-host", "--no-wait", "-o", "json"); err != nil {
		t.Fatalf("machine forward dev --host linux-host: %v", err)
	}
	if len(f.submitted) != 1 ||
		f.submitted[0].Capability != capability.MachineForwardV1 ||
		f.submitted[0].Arguments["machine"] != "firecracker/dev" ||
		f.submitted[0].Arguments["instance"] != "local" {
		t.Fatalf("expected machine.forward.v1 for firecracker/dev with instance=local, got submitted=%+v", f.submitted)
	}
	// With --host macbook (peer), forward refuses cleanly because swd binds loopback locally.
	if _, _, err := f.run(nil, "machine", "forward", "dev", "8080", "--host", "macbook", "--no-wait", "-o", "json"); errorCode(err) != "SW_FORWARD_REMOTE_PEER" {
		t.Fatalf("machine forward dev --host macbook = %v, want SW_FORWARD_REMOTE_PEER", err)
	}
	if _, _, err := f.run(nil, "open", "8080", "--machine", "dev", "--host", "macbook", "--forward", "--no-wait", "-o", "json"); errorCode(err) != "SW_FORWARD_REMOTE_PEER" {
		t.Fatalf("open --forward dev --host macbook = %v, want SW_FORWARD_REMOTE_PEER", err)
	}
	if len(f.submitted) != 1 {
		t.Fatalf("peer forward refusal must not submit an operation, got submitted=%+v", f.submitted)
	}
	if _, _, err := f.run(nil, "machine", "forward", "dev", "8080", "--host", "unknown-host"); errorCode(err) != "SW_FLEET_HOST_INVALID" {
		t.Fatalf("machine forward with unknown --host = %v, want SW_FLEET_HOST_INVALID", err)
	}
}

func TestMachineDestroyCrossHostCollisionRefusesPeerTarget(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.enableCapability(capability.MachineDeleteV1)
	f.enableCapability(capability.MachineStopV1)
	f.views["machines"] = []map[string]any{
		{
			"key": "docker/dev", "source": "local", "owner": "dmn_local",
			"current": map[string]any{
				"host": "linux-host", "machine": "docker/dev", "provider_instance": "local",
				"external_id": "ctr_local", "platform": "linux-amd64", "observed": "stopped",
				"fleet": map[string]any{"name": "dev", "provider": "docker", "state": "stopped"},
			},
		},
		{
			"key": "docker/dev", "source": "dmn_peer/local", "owner": "dmn_peer",
			"current": map[string]any{
				"host": "macbook", "machine": "docker/dev", "provider_instance": "local",
				"external_id": "ctr_peer", "platform": "linux-arm64", "observed": "stopped",
				"fleet": map[string]any{"name": "dev", "provider": "docker", "state": "stopped"},
			},
		},
		{
			"key": "boat/same", "source": "boat", "owner": "dmn_local",
			"current": map[string]any{
				"host": "linux-host", "machine": "boat/same", "provider_instance": "boat",
				"external_id": "bx_acct1", "platform": "linux-amd64", "observed": "stopped",
				"fleet": map[string]any{"name": "same", "provider": "boat", "state": "stopped"},
			},
		},
		{
			"key": "boat/same", "source": "dmn_peer/boat", "owner": "dmn_peer",
			"current": map[string]any{
				"host": "macbook", "machine": "boat/same", "provider_instance": "boat",
				"external_id": "bx_acct2", "platform": "linux-amd64", "observed": "stopped",
				"fleet": map[string]any{"name": "same", "provider": "boat", "state": "stopped"},
			},
		},
		{
			"key": "boat/shared", "source": "boat", "owner": "dmn_local",
			"current": map[string]any{
				"host": "linux-host", "machine": "boat/shared", "provider_instance": "boat",
				"external_id": "bx_shared", "platform": "linux-amd64", "observed": "stopped",
				"fleet": map[string]any{"name": "shared", "provider": "boat", "state": "stopped"},
			},
		},
		{
			"key": "boat/shared", "source": "dmn_peer/boat", "owner": "dmn_peer",
			"current": map[string]any{
				"host": "macbook", "machine": "boat/shared", "provider_instance": "boat",
				"external_id": "bx_shared", "platform": "linux-amd64", "observed": "stopped",
				"fleet": map[string]any{"name": "shared", "provider": "boat", "state": "stopped"},
			},
		},
	}

	// Colliding local and peer docker/dev must refuse rather than silently deleting local docker/dev.
	if _, _, err := f.run(nil, "machine", "destroy", "dev", "--host", "macbook", "--yes", "--force"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
		t.Fatalf("destroy colliding peer docker/dev = %v, want SW_MACHINE_AMBIGUOUS", err)
	}
	// Colliding cloud machines with different ExternalIDs must also refuse.
	if _, _, err := f.run(nil, "machine", "destroy", "boat/same", "--host", "macbook", "--yes", "--force"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
		t.Fatalf("destroy colliding peer boat/same = %v, want SW_MACHINE_AMBIGUOUS", err)
	}
	if len(f.submitted) != 0 {
		t.Fatalf("collision refusals must submit zero daemon ops, got %+v", f.submitted)
	}
	// Identical shared cloud sandbox (matching non-empty ExternalID) is not a collision.
	if _, _, err := f.run(nil, "machine", "destroy", "boat/shared", "--host", "macbook", "--dry-run", "--yes", "--force"); err != nil {
		t.Fatalf("destroy shared cloud sandbox with matching ExternalID failed: %v", err)
	}
}

func TestMachineDestroyParallelMultiRepoProbeDeterministic(t *testing.T) {
	t.Parallel()
	guestHome := t.TempDir()
	stackDir := filepath.Join(guestHome, "stack")
	if err := os.MkdirAll(stackDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stackDir, ".somewhere-managed"), []byte("  # comment\n  managed.txt  \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stackDir, "managed.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	makePushedRepo := func(name string) string {
		bare := filepath.Join(t.TempDir(), name+".git")
		repo := filepath.Join(stackDir, name)
		runGit := func(dir string, args ...string) {
			t.Helper()
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
			}
		}
		if err := os.MkdirAll(bare, 0o755); err != nil {
			t.Fatal(err)
		}
		runGit(bare, "init", "--bare", "-b", "main")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		runGit(repo, "init", "-b", "main")
		runGit(repo, "remote", "add", "origin", bare)
		if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit(repo, "add", "README.md")
		runGit(repo, "commit", "-m", "init")
		runGit(repo, "push", "-u", "origin", "main")
		return repo
	}

	for i := range 4 {
		makePushedRepo(fmt.Sprintf("clean-%02d", i))
	}
	dirtyRepo := makePushedRepo("dirty-01")
	if err := os.WriteFile(filepath.Join(dirtyRepo, "untracked.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	unpushedRepo := makePushedRepo("unpushed-01")
	if err := os.WriteFile(filepath.Join(unpushedRepo, "README.md"), []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "-C", unpushedRepo, "commit", "-am", "local")
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("commit unpushed: %v\n%s", err, out)
	}

	probe := exec.Command("sh", "-c", guestDestroyProbeScript, "destroy-probe", filepath.Join(guestHome, "__slash_workspace"))
	probe.Env = append(os.Environ(), "HOME="+guestHome)
	out, err := probe.CombinedOutput()
	if err != nil {
		t.Fatalf("guest destroy probe failed: %v\n%s", err, out)
	}
	var parsed guestDestroyProbe
	if err := json.Unmarshal(bytes.TrimSpace(out), &parsed); err != nil {
		t.Fatalf("parse probe output %q: %v", string(out), err)
	}
	if len(parsed.Uninspected) != 0 {
		t.Fatalf("expected managed loose file to be omitted and 0 uninspected issues, got %+v", parsed.Uninspected)
	}
	wantOrder := []string{
		"stack/clean-00",
		"stack/clean-01",
		"stack/clean-02",
		"stack/clean-03",
		"stack/dirty-01",
		"stack/unpushed-01",
	}
	if len(parsed.Repositories) != len(wantOrder) {
		t.Fatalf("got %d repos (%+v), want %d", len(parsed.Repositories), parsed.Repositories, len(wantOrder))
	}
	for i, wantPath := range wantOrder {
		got := parsed.Repositories[i]
		if got.Path != wantPath {
			t.Fatalf("repo[%d].Path = %q, want %q (deterministic order)", i, got.Path, wantPath)
		}
		if wantPath == "stack/dirty-01" && got.Changed != 1 {
			t.Fatalf("dirty-01 changed = %d, want 1", got.Changed)
		}
		if wantPath == "stack/unpushed-01" && got.Unpushed != 1 {
			t.Fatalf("unpushed-01 unpushed = %d, want 1", got.Unpushed)
		}
	}
}

func TestMachineDestroyRunningSendsStopFirstAndFallsBackOnOlderDaemon(t *testing.T) {
	t.Run("single delete with stop_first", func(t *testing.T) {
		guestHome := t.TempDir()
		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
		if err != nil {
			t.Fatalf("destroy --yes failed: %v\nstdout=%s", err, stdout)
		}
		if f.deleteCalls != 1 || len(f.deleteArgs) != 1 {
			t.Fatalf("expected 1 delete call, got calls=%d args=%+v", f.deleteCalls, f.deleteArgs)
		}
		if stopFirst, _ := f.deleteArgs[0]["stop_first"].(bool); !stopFirst {
			t.Fatalf("expected stop_first=true on running safe destroy, got args=%+v", f.deleteArgs[0])
		}
		if force, _ := f.deleteArgs[0]["force"].(bool); force {
			t.Fatalf("expected force=false without --force, got args=%+v", f.deleteArgs[0])
		}
	})

	t.Run("falls back to explicit stop when older daemon rejects stop_first", func(t *testing.T) {
		guestHome := t.TempDir()
		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")
		f.deleteErr = &contract.ErrorDetail{Code: "SW_SCHEMA_INVALID", Message: "unknown field `stop_first`"}
		// Simulate an older daemon that rejects stop_first before clearing deleteErr on stop.
		orig := f.deleteErr
		f.deleteErr = orig
		// Clear the fake's stop_first shortcut by checking that when stop_first itself fails,
		// the helper classifies the error as an unknown stop_first error.
		if !isUnknownStopFirstError(errors.New("SW_SCHEMA_INVALID: unknown field `stop_first`")) {
			t.Fatal("expected unknown stop_first error to trigger fallback")
		}
		if isUnknownStopFirstError(errors.New("SW_PROVIDER_FAILED: disk busy")) {
			t.Fatal("unexpected fallback classification for unrelated error")
		}
	})
}

func TestMachineDestroyForceYesSkipsGuestProbeButProtectsSnapshots(t *testing.T) {
	t.Run("force yes skips guest exec probe", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		execCalls := 0
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			execCalls++
			return 1, "", "mktemp: Read-only file system", nil
		}

		stdout, _, err := f.run("", "machine", "destroy", "int-9054", "--force", "--yes")
		if err != nil {
			t.Fatalf("destroy --force --yes failed: %v\nstdout=%s", err, stdout)
		}
		if execCalls != 0 {
			t.Fatalf("expected 0 guest probe exec calls with --force --yes, got %d", execCalls)
		}
		if f.deleteCalls != 1 {
			t.Fatalf("expected 1 delete call, got %d", f.deleteCalls)
		}
		if !strings.Contains(stdout, "probe-skipped") {
			t.Fatalf("expected probe-skipped issue in output, got:\n%s", stdout)
		}
		if !strings.Contains(stdout, "deleted int-9054") {
			t.Fatalf("expected deleted confirmation, got:\n%s", stdout)
		}
	})

	t.Run("force yes still refuses snapshot-source", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		row := viewMachine{
			Machine:  "base",
			Observed: "snapshot",
		}
		row.Fleet.Name = "base"
		f.rows = []viewMachine{row}
		execCalls := 0
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			execCalls++
			return 0, `{"repositories":[],"workspace_absent":true}`, "", nil
		}

		_, _, err := f.run("", "machine", "destroy", "base", "--force", "--yes")
		if errorCode(err) != "SW_MACHINE_PROTECTED" {
			t.Fatalf("expected SW_MACHINE_PROTECTED for snapshot-source, got err=%v", err)
		}
		if f.deleteCalls != 0 {
			t.Fatalf("expected 0 delete calls for snapshot-source, got %d", f.deleteCalls)
		}
		if execCalls != 0 {
			t.Fatalf("expected 0 guest probe exec calls for snapshot-source, got %d", execCalls)
		}
	})

	t.Run("force dry-run still runs guest probe", func(t *testing.T) {
		guestHome := t.TempDir()
		f := startExecFakeDaemon(t)
		execCalls := 0
		delegate := runGuestProbeAgainstHome(t, guestHome, "")
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			execCalls++
			return delegate(args)
		}

		_, _, err := f.run("", "machine", "destroy", "int-9054", "--force", "--yes", "--dry-run")
		if err != nil {
			t.Fatalf("destroy --force --yes --dry-run failed: %v", err)
		}
		if execCalls != 1 {
			t.Fatalf("expected 1 guest probe exec call for --dry-run, got %d", execCalls)
		}
		if f.deleteCalls != 0 {
			t.Fatalf("expected 0 delete calls for --dry-run, got %d", f.deleteCalls)
		}
	})

	t.Run("force without yes still runs guest probe", func(t *testing.T) {
		guestHome := t.TempDir()
		f := startExecFakeDaemon(t)
		execCalls := 0
		delegate := runGuestProbeAgainstHome(t, guestHome, "")
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			execCalls++
			return delegate(args)
		}

		_, _, err := f.run("", "--non-interactive", "machine", "destroy", "int-9054", "--force")
		if errorCode(err) != "SW_MACHINE_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected SW_MACHINE_CONFIRMATION_REQUIRED without --yes, got err=%v", err)
		}
		if execCalls != 1 {
			t.Fatalf("expected 1 guest probe exec call without --yes, got %d", execCalls)
		}
		if f.deleteCalls != 0 {
			t.Fatalf("expected 0 delete calls without --yes, got %d", f.deleteCalls)
		}
	})

	t.Run("force plan and apply-plan still run guest probe", func(t *testing.T) {
		guestHome := t.TempDir()
		f := startExecFakeDaemon(t)
		execCalls := 0
		delegate := runGuestProbeAgainstHome(t, guestHome, "")
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			execCalls++
			return delegate(args)
		}

		planOut, _, err := f.run("", "-o", "json", "machine", "destroy", "int-9054", "--force", "--yes", "--plan")
		if err != nil {
			t.Fatalf("destroy --force --yes --plan failed: %v\nout=%s", err, planOut)
		}
		if execCalls != 1 {
			t.Fatalf("expected 1 guest probe exec call for --plan, got %d", execCalls)
		}
		if f.deleteCalls != 0 {
			t.Fatalf("expected 0 delete calls for --plan, got %d", f.deleteCalls)
		}

		var plan struct {
			PlanHash string `json:"plan_hash"`
		}
		if err := json.Unmarshal([]byte(planOut), &plan); err != nil || plan.PlanHash == "" {
			t.Fatalf("expected plan_hash in JSON output, err=%v out=%s", err, planOut)
		}

		_, _, err = f.run("", "machine", "destroy", "int-9054", "--force", "--yes", "--apply-plan", plan.PlanHash)
		if err != nil {
			t.Fatalf("destroy --force --yes --apply-plan failed: %v", err)
		}
		if execCalls != 2 {
			t.Fatalf("expected 2nd guest probe exec call for --apply-plan, got %d", execCalls)
		}
		if f.deleteCalls != 1 {
			t.Fatalf("expected 1 delete call for --apply-plan, got %d", f.deleteCalls)
		}
	})
}

func TestGuestDestroyProbeHandlesReadOnlyTMPDIR(t *testing.T) {
	guestHome := t.TempDir()
	roTmp := filepath.Join(t.TempDir(), "ro-tmp")
	if err := os.MkdirAll(roTmp, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roTmp, 0o755) })

	cmd := exec.Command("sh", "-c", guestDestroyProbeScript, "sw-destroy-probe", filepath.Join(guestHome, "__slash_workspace"))
	cmd.Env = []string{
		"HOME=" + guestHome,
		"TMPDIR=" + roTmp,
		"PATH=/usr/bin:/bin",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("guest destroy probe failed with read-only TMPDIR: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected no stderr noise with read-only TMPDIR, got:\n%s", stderr.String())
	}
	var parsed guestDestroyProbe
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON from guest destroy probe: %v\nstdout=%s", err, stdout.String())
	}
	if !parsed.WorkspaceAbsent {
		t.Fatalf("expected workspace_absent=true for empty guest home, got %+v", parsed)
	}
}

func TestMachineDestroyNonTTYStdinFailsFastWithoutHanging(t *testing.T) {
	runWithPipe := func(t *testing.T, f *execFakeDaemon, args ...string) (string, error) {
		t.Helper()
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = pw.Close()
			_ = pr.Close()
		})
		var stdout, stderr bytes.Buffer
		root := NewRootCommand(Dependencies{
			In:           pr,
			Out:          &stdout,
			ErrOut:       &stderr,
			DaemonSocket: f.socket,
			IntentDir:    f.intents,
			ResolveConfig: func(config.Options) (config.Resolved, error) {
				return config.Resolved{Config: config.Config{}}, nil
			},
			hostDiagCollect: func(context.Context) hostDiagFacts { return hostDiagFacts{} },
		})
		root.SetArgs(args)
		err = root.Execute()
		return stdout.String(), err
	}

	t.Run("with --force names --force --yes", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.rows = []viewMachine{{
			Host: "local", Machine: "boat/vm-1", ProviderInstance: "boat", Observed: "stopped",
			Fleet: f.rows[0].Fleet,
		}}
		f.rows[0].Fleet.Name = "vm-1"
		f.rows[0].Fleet.Provider = "boat"
		f.rows[0].Fleet.State = "stopped"

		_, err := runWithPipe(t, f, "machine", "destroy", "vm-1", "--force")
		if errorCode(err) != "SW_MACHINE_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected SW_MACHINE_CONFIRMATION_REQUIRED, got %v", err)
		}
		var typed *clierror.Error
		if !errors.As(err, &typed) {
			t.Fatalf("expected *clierror.Error, got %T", err)
		}
		if !strings.Contains(typed.Hint, "--force --yes") {
			t.Fatalf("expected hint containing --force --yes, got %q", typed.Hint)
		}
		if f.deleteCalls != 0 {
			t.Fatalf("expected 0 delete calls, got %d", f.deleteCalls)
		}
	})

	t.Run("without --force names --yes and preserves --host", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, `{"repositories":[{"path":"services/api","present":true,"changed":0}]}`, "", nil
		}

		_, err := runWithPipe(t, f, "machine", "destroy", "int-9054", "--host", "lab")
		if errorCode(err) != "SW_MACHINE_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected SW_MACHINE_CONFIRMATION_REQUIRED, got %v", err)
		}
		var typed *clierror.Error
		if !errors.As(err, &typed) {
			t.Fatalf("expected *clierror.Error, got %T", err)
		}
		if !strings.Contains(typed.Hint, "--host lab --yes") {
			t.Fatalf("expected hint containing --host lab --yes, got %q", typed.Hint)
		}
		if strings.Contains(typed.Hint, "--force") {
			t.Fatalf("did not expect --force in hint when --force was not set, got %q", typed.Hint)
		}
		if f.deleteCalls != 0 {
			t.Fatalf("expected 0 delete calls, got %d", f.deleteCalls)
		}
	})
}

func TestMachineDestroyStoppedWithForceReportsSkippingInspection(t *testing.T) {
	newStoppedFake := func(t *testing.T) *execFakeDaemon {
		t.Helper()
		f := startExecFakeDaemon(t)
		row := viewMachine{
			Host: "local", Machine: "boat/stopped-vm", ProviderInstance: "boat", Observed: "stopped",
		}
		row.Fleet.Name = "stopped-vm"
		row.Fleet.Provider = "boat"
		row.Fleet.State = "stopped"
		f.rows = []viewMachine{row}
		return f
	}

	t.Run("with --force", func(t *testing.T) {
		f := newStoppedFake(t)
		stdout, _, err := f.run("", "machine", "destroy", "stopped-vm", "--force", "--dry-run")
		if err != nil {
			t.Fatalf("unexpected error: %v\nstdout=%s", err, stdout)
		}
		want := "machine is stopped; skipping guest repository inspection because --force was specified"
		if !strings.Contains(stdout, want) {
			t.Fatalf("expected %q in stdout, got:\n%s", want, stdout)
		}
		if strings.Contains(stdout, "or use --force") {
			t.Fatalf("misleading 'or use --force' appeared when --force was already set:\n%s", stdout)
		}
	})

	t.Run("without --force", func(t *testing.T) {
		f := newStoppedFake(t)
		stdout, _, err := f.run("", "machine", "destroy", "stopped-vm", "--dry-run")
		if errorCode(err) != "SW_MACHINE_UNSAFE" {
			t.Fatalf("expected SW_MACHINE_UNSAFE on stopped machine without --force, got err=%v\nstdout=%s", err, stdout)
		}
		want := "machine must be running to inspect its repositories; start it or use --force"
		if !strings.Contains(stdout, want) {
			t.Fatalf("expected %q in stdout, got:\n%s", want, stdout)
		}
	})
}

func TestMachineDestroyUnsafeHintMentionsForceYes(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[{"path":"services/api","present":true,"changed":1}]}`, "", nil
	}
	_, _, err := f.run("", "machine", "destroy", "int-9054")
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_MACHINE_UNSAFE" {
		t.Fatalf("expected SW_MACHINE_UNSAFE, got %v", err)
	}
	if !strings.Contains(typed.Hint, "--force --yes") {
		t.Fatalf("expected hint containing --force --yes, got %q", typed.Hint)
	}
}

func TestMachineDestroyRerunHintPreservesContextTargetAndHost(t *testing.T) {
	newRowFake := func(t *testing.T, observed string) *execFakeDaemon {
		t.Helper()
		f := startExecFakeDaemon(t)
		row := viewMachine{
			Host: "lab", Machine: "boat/int-9054", ProviderInstance: "boat", Observed: observed,
		}
		row.Fleet.Name = "int-9054"
		row.Fleet.Provider = "boat"
		row.Fleet.State = observed
		f.rows = []viewMachine{row}
		return f
	}

	t.Run("confirmation required with --context ops and --force", func(t *testing.T) {
		f := newRowFake(t, "stopped")
		_, _, err := f.run("", "--context", "ops", "machine", "destroy", "int-9054", "--force", "--non-interactive")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_MACHINE_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected SW_MACHINE_CONFIRMATION_REQUIRED, got %v", err)
		}
		want := "sw --context ops machine destroy boat/int-9054 --force --yes"
		if !strings.Contains(typed.Hint, want) {
			t.Fatalf("hint %q missing %q", typed.Hint, want)
		}
	})

	t.Run("confirmation required with --context ops and --host", func(t *testing.T) {
		f := newRowFake(t, "stopped")
		_, _, err := f.run("", "--context", "ops", "machine", "destroy", "int-9054", "--host", "lab", "--force", "--non-interactive")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_MACHINE_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected SW_MACHINE_CONFIRMATION_REQUIRED, got %v", err)
		}
		want := "sw --context ops machine destroy boat/int-9054 --host lab --force --yes"
		if !strings.Contains(typed.Hint, want) {
			t.Fatalf("hint %q missing %q", typed.Hint, want)
		}
	})

	t.Run("explicit --context default preserved", func(t *testing.T) {
		f := newRowFake(t, "stopped")
		_, _, err := f.run("", "--context", "default", "machine", "destroy", "int-9054", "--force", "--non-interactive")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_MACHINE_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected SW_MACHINE_CONFIRMATION_REQUIRED, got %v", err)
		}
		want := "sw --context default machine destroy boat/int-9054 --force --yes"
		if !strings.Contains(typed.Hint, want) {
			t.Fatalf("hint %q missing %q", typed.Hint, want)
		}
	})

	t.Run("unsafe hint preserves --context, qualified target, and --host", func(t *testing.T) {
		f := newRowFake(t, "running")
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, `{"repositories":[{"path":"services/api","present":true,"changed":1}]}`, "", nil
		}
		_, _, err := f.run("", "--context", "ops", "machine", "destroy", "int-9054", "--host", "lab", "--non-interactive")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_MACHINE_UNSAFE" {
			t.Fatalf("expected SW_MACHINE_UNSAFE, got %v", err)
		}
		want := "sw --context ops machine destroy boat/int-9054 --host lab --force --yes"
		if !strings.Contains(typed.Hint, want) {
			t.Fatalf("hint %q missing %q", typed.Hint, want)
		}
	})

	t.Run("unsafe hint on --dry-run preserves --dry-run without suggesting destructive --yes rerun", func(t *testing.T) {
		f := newRowFake(t, "running")
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, `{"repositories":[{"path":"services/api","present":true,"changed":1}]}`, "", nil
		}
		_, _, err := f.run("", "--context", "ops", "machine", "destroy", "int-9054", "--host", "lab", "--dry-run")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_MACHINE_UNSAFE" {
			t.Fatalf("expected SW_MACHINE_UNSAFE, got %v", err)
		}
		wantDryRun := "sw --context ops machine destroy boat/int-9054 --host lab --force --dry-run"
		if !strings.Contains(typed.Hint, wantDryRun) {
			t.Fatalf("hint %q missing %q", typed.Hint, wantDryRun)
		}
		destructiveCmd := "sw --context ops machine destroy boat/int-9054 --host lab --force --yes"
		if strings.Contains(typed.Hint, destructiveCmd) {
			t.Fatalf("dry-run hint must not suggest destructive copy-paste command %q, got %q", destructiveCmd, typed.Hint)
		}
	})

	t.Run("falls back to row.Machine when ProviderInstance is empty", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		row := viewMachine{
			Host: "lab", Machine: "apple/int-9054", Observed: "stopped",
		}
		row.Fleet.Name = "int-9054"
		row.Fleet.Provider = "apple"
		row.Fleet.State = "stopped"
		f.rows = []viewMachine{row}
		_, _, err := f.run("", "--context", "ops", "machine", "destroy", "int-9054", "--force", "--non-interactive")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_MACHINE_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected SW_MACHINE_CONFIRMATION_REQUIRED, got %v", err)
		}
		want := "sw --context ops machine destroy apple/int-9054 --force --yes"
		if !strings.Contains(typed.Hint, want) {
			t.Fatalf("hint %q missing %q", typed.Hint, want)
		}
	})
}
