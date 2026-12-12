package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMachineSyncRepoOfflinePartialClone(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	for _, present := range []bool{false, true} {
		name := "transfer commit"
		if present {
			name = "known commit missing blob"
		}
		t.Run(name, func(t *testing.T) { syncOfflinePartialClone(t, present) })
	}
}

func syncOfflinePartialClone(t *testing.T, present bool) {
	t.Helper()
	home, host := t.TempDir(), t.TempDir()
	guest := filepath.Join(home, "stack", "frontends", "frontend")
	initGitRepoWithRemote(t, host)
	runGitInDir(t, host, "config", "uploadpack.allowFilter", "true")
	runGitInDir(t, host, "rm", "README.md")
	runGitInDir(t, host, "commit", "-qm", "remove file")
	runGitInDir(t, host, "branch", "base")
	// Restoring an old blob requires an object reachable from the guest's
	// existing branch but absent from its blobless object database.
	runGitInDir(t, host, "checkout", "HEAD^", "--", "README.md")
	runGitInDir(t, host, "commit", "-qm", "restore file")
	args := []string{"clone", "-q", "--filter=blob:none", "--branch=base"}
	if !present {
		args = append(args, "--single-branch")
	}
	runGitInDir(t, home, append(args, "file://"+host, guest)...)
	runGitInDir(t, guest, "remote", "set-url", "origin", filepath.Join(home, "offline"))
	missing, err := exec.Command("git", "-C", guest, "rev-list", "--objects", "--missing=print", "--all").Output()
	if err != nil || !strings.Contains(string(missing), "?") {
		t.Fatalf("fixture has no missing blob: %s, err = %v", missing, err)
	}
	trace := filepath.Join(home, "trace")
	f := runGuestShellFake(t, home, []string{"GIT_TRACE=" + trace}, nil)
	syncRepo := func() error {
		_, _, err := f.run("", "machine", "sync-repo", "int-9054", "frontends/frontend", "--from", host)
		return err
	}
	if err := syncRepo(); err != nil {
		t.Fatal(err)
	}
	head := func(dir string) string {
		t.Helper()
		data, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(data))
	}
	if got, want := head(guest), head(host); got != want {
		t.Fatalf("guest HEAD = %s, want %s", got, want)
	}
	readme := filepath.Join(guest, "README.md")
	if data, err := os.ReadFile(readme); err != nil || string(data) != "hello\n" {
		t.Fatalf("guest file = %q, err = %v", data, err)
	}
	if data, err := os.ReadFile(trace); err != nil || strings.Contains(string(data), "git-upload-pack") {
		t.Fatalf("guest contacted promisor or missing trace: %v\n%s", err, data)
	}
	if files, err := os.ReadDir(filepath.Join(home, ".cache", "somewhere")); err != nil || len(files) != 0 {
		t.Fatalf("guest staging directory after sync: %v, err = %v", files, err)
	}
	if err := os.WriteFile(readme, []byte("only in guest"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syncRepo(); err == nil || !strings.Contains(err.Error(), "changes made in the machine") {
		t.Fatalf("expected dirty refusal, got %v", err)
	}
	runGitInDir(t, guest, "commit", "-qam", "guest work")
	before := head(guest)
	if err := syncRepo(); err == nil || !strings.Contains(err.Error(), "does not contain") || head(guest) != before {
		t.Fatalf("expected divergence refusal, got %v", err)
	}
}
