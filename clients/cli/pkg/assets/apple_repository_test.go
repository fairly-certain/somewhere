package assets

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitCommand(t *testing.T, args ...string) string {
	t.Helper()
	command := exec.Command("git", args...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
	return strings.TrimSpace(string(output))
}

func TestAppleRepositoryOfflineBranchAndDirtySafety(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0o700); err != nil {
		t.Fatal(err)
	}
	gitCommand(t, "-C", source, "init", "-q")
	gitCommand(t, "-C", source, "switch", "-q", "-c", "master")
	write := func(content string) {
		if err := os.WriteFile(filepath.Join(source, "sample.txt"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		gitCommand(t, "-C", source, "add", "sample.txt")
		gitCommand(t, "-C", source, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", content)
	}
	write("master")
	gitCommand(t, "-C", source, "switch", "-q", "-c", "INT-9054")
	write("ticket")
	ticketCommit := gitCommand(t, "-C", source, "rev-parse", "HEAD")
	gitCommand(t, "-C", source, "switch", "-q", "master")
	script, err := ProvisionBundle.ReadFile("provision/guest/apple-repository.sh")
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(root, "apple-repository.sh")
	if err := os.WriteFile(scriptPath, script, 0o700); err != nil {
		t.Fatal(err)
	}
	url := "ssh://git@example.invalid:2222/team/repository.git"
	run := func(home, branch string) (string, error) {
		command := exec.Command("bash", scriptPath, "services/api", url, branch, "offline")
		command.Env = append(os.Environ(), "HOME="+home)
		output, err := command.CombinedOutput()
		return string(output), err
	}
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	checkout := filepath.Join(home, "stack", "services", "api")
	gitCommand(t, "clone", "-q", source, checkout)
	gitCommand(t, "-C", checkout, "remote", "set-url", "origin", url)
	output, err := run(home, "INT-9054")
	if err != nil || !strings.Contains(output, "\tINT-9054\tINT-9054\t"+ticketCommit+"\toffline") {
		t.Fatalf("ticket checkout: %v\n%s", err, output)
	}
	if got := gitCommand(t, "-C", checkout, "remote", "get-url", "origin"); got != url {
		t.Fatalf("origin=%q", got)
	}
	// An untracked local file (a developer's .env.development.local) is not
	// dirty work: the fast-forward never touches it, so provisioning proceeds.
	if err := os.WriteFile(filepath.Join(checkout, ".env.development.local"), []byte("VITE_X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := run(home, "INT-9054"); err != nil || !strings.Contains(output, "\tINT-9054\tINT-9054\t") {
		t.Fatalf("untracked file blocked the checkout: %v\n%s", err, output)
	}
	if _, err := os.Stat(filepath.Join(checkout, ".env.development.local")); err != nil {
		t.Fatalf("untracked file was removed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "sample.txt"), []byte("user edit"), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := run(home, "INT-9054"); err == nil || !strings.Contains(output, "refusing dirty checkout") {
		t.Fatalf("dirty checkout was overwritten: %v\n%s", err, output)
	}
	secondHome := filepath.Join(root, "second-home")
	if err := os.Mkdir(secondHome, 0o700); err != nil {
		t.Fatal(err)
	}
	gitCommand(t, "clone", "-q", source, filepath.Join(secondHome, "stack", "services", "api"))
	if output, err := run(secondHome, "INT-9999"); err != nil || !strings.Contains(output, "\tINT-9999\tmaster\t") {
		t.Fatalf("fallback branch: %v\n%s", err, output)
	}
	onlineHome := filepath.Join(root, "online-home")
	if err := os.Mkdir(onlineHome, 0o700); err != nil {
		t.Fatal(err)
	}
	gitCommand(t, "-C", source, "switch", "-q", "INT-9054")
	write("ticket-updated-after-disk-copy")
	remoteCommit := gitCommand(t, "-C", source, "rev-parse", "HEAD")
	online := exec.Command("bash", scriptPath, "services/api", source, "INT-9054", "online")
	online.Env = append(os.Environ(), "HOME="+onlineHome)
	if output, err := online.CombinedOutput(); err != nil || !strings.Contains(string(output), "\tINT-9054\tINT-9054\t"+remoteCommit+"\tonline") {
		t.Fatalf("online branch: %v\n%s", err, output)
	}
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "clone-failed-once")
	wrapper := fmt.Sprintf(`#!/bin/sh
if [ "$1" = clone ] && [ ! -e "$SOMEWHERE_FAIL_MARKER" ]; then
  for argument do target=$argument; done
  mkdir "$target"
  : > "$target/.partial"
  : > "$SOMEWHERE_FAIL_MARKER"
  echo 'fatal: early EOF' >&2
  echo 'error: index-pack died' >&2
  exit 128
fi
exec %q "$@"
`, gitPath)
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	retryHome := filepath.Join(root, "retry-home")
	if err := os.Mkdir(retryHome, 0o700); err != nil {
		t.Fatal(err)
	}
	retry := exec.Command("bash", scriptPath, "services/api", source, "INT-9054", "online")
	retry.Env = append(os.Environ(), "HOME="+retryHome, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "SOMEWHERE_FAIL_MARKER="+marker)
	if output, err := retry.CombinedOutput(); err != nil || !strings.Contains(string(output), "online-clone interrupted; retrying") || !strings.Contains(string(output), "\tINT-9054\tINT-9054\t"+remoteCommit+"\tonline") {
		t.Fatalf("transient online clone: %v\n%s", err, output)
	}
	staging, err := filepath.Glob(filepath.Join(retryHome, "stack", "services", "api.forge-clone-*"))
	if err != nil || len(staging) != 0 {
		t.Fatalf("staging directory was not cleaned: %v %v", staging, err)
	}
}

// TestAppleRepositoryPrefersALocalBranchOverTheDefault is the M4 gate finding: a
// branch that exists only in the copied checkout is selected before master, with the
// reason, online and with the remote unreadable; divergent history is kept.
func TestAppleRepositoryPrefersALocalBranchOverTheDefault(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	git := func(dir string, args ...string) string {
		return gitCommand(t, append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	}
	commit := func(dir, content string) string {
		if err := os.WriteFile(filepath.Join(dir, "sample.txt"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		git(dir, "add", "sample.txt")
		git(dir, "commit", "-qm", content)
		return git(dir, "rev-parse", "HEAD")
	}
	gitCommand(t, "init", "-q", "-b", "master", source)
	commit(source, "master")
	home := filepath.Join(root, "home")
	checkout := filepath.Join(home, "stack", "services", "api")
	gitCommand(t, "clone", "-q", source, checkout)
	git(checkout, "switch", "-q", "-c", "INT-9313")
	local := commit(checkout, "local only")

	script, err := ProvisionBundle.ReadFile("provision/guest/apple-repository.sh")
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(root, "apple-repository.sh")
	if err := os.WriteFile(scriptPath, script, 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(url, branch, mode string) (string, error) {
		command := exec.Command("bash", scriptPath, "services/api", url, branch, mode)
		command.Env = append(os.Environ(), "HOME="+home)
		output, err := command.CombinedOutput()
		return string(output), err
	}
	report := func(selected, commit, mode, source, reason string) string {
		return strings.Join([]string{"services/api", "INT-9313", selected, commit, mode, source, reason}, "\t") + "\n"
	}
	head := func() string { return git(checkout, "rev-parse", "--abbrev-ref", "HEAD") }

	git(checkout, "switch", "-q", "master")
	if output, err := run(source, "INT-9313", "online"); err != nil || !strings.HasSuffix(output, report("INT-9313", local, "online", "local", "remote-absent")) || head() != "INT-9313" {
		t.Fatalf("local-only branch, online: %v\n%s", err, output)
	}
	if output, err := run(source, "INT-9313", "offline"); err != nil || !strings.HasSuffix(output, report("INT-9313", local, "offline", "local", "remote-absent")) {
		t.Fatalf("local-only branch, offline: %v\n%s", err, output)
	}
	gone := filepath.Join(root, "gone")
	git(checkout, "switch", "-q", "master")
	if output, err := run(gone, "INT-9313", "online"); err != nil || !strings.HasSuffix(output, report("INT-9313", local, "online", "local", "remote-unavailable")) {
		t.Fatalf("local branch, remote unavailable: %v\n%s", err, output)
	}
	git(checkout, "switch", "-q", "master")
	if output, err := run(gone, "INT-0001", "online"); err == nil || !strings.Contains(output, "not falling back to the default") || head() != "master" {
		t.Fatalf("no local branch, remote unavailable: %v\n%s", err, output)
	}
	if output, err := run(source, "INT-0001", "online"); err != nil || !strings.HasSuffix(output, "\tINT-0001\tmaster\t"+git(source, "rev-parse", "HEAD")+"\tonline\tremote\tbranch-absent\n") {
		t.Fatalf("absent branch: %v\n%s", err, output)
	}

	git(source, "switch", "-q", "-c", "INT-9313", "master")
	commit(source, "remote ticket")
	git(source, "switch", "-q", "master")
	if output, err := run(source, "INT-9313", "online"); err != nil || !strings.HasSuffix(output, report("INT-9313", local, "online", "local", "local-diverged")) || !strings.Contains(output, "diverged") {
		t.Fatalf("divergent branch: %v\n%s", err, output)
	}
	git(checkout, "reset", "-q", "--hard", "origin/INT-9313")
	git(checkout, "switch", "-q", "master")
	remote := git(source, "rev-parse", "INT-9313")
	if output, err := run(source, "INT-9313", "online"); err != nil || !strings.HasSuffix(output, report("INT-9313", remote, "online", "remote", "-")) {
		t.Fatalf("remote branch: %v\n%s", err, output)
	}
}
