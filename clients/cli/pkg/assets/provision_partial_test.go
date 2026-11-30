package assets

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func commitTestFiles(t *testing.T, repo, message string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		writeTestAsset(t, filepath.Join(repo, name), content)
		gitCommand(t, "-C", repo, "add", name)
	}
	gitCommand(t, "-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", message)
}

// bloblessBaseClone installs commit the way baseinputs' mirror delivery does:
// a blobless partial clone whose only promisor is the mirror, with GitLab as
// origin. The configuration keys are baseinputs.repositoryConfiguration's.
func bloblessBaseClone(t *testing.T, directory, origin, mirror, commit string) {
	t.Helper()
	gitCommand(t, "init", "-q", "--template=", directory)
	for _, setting := range [][]string{
		{"core.repositoryformatversion", "1"}, {"extensions.partialclone", "mirror"},
		{"remote.origin.url", origin}, {"remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"},
		{"remote.mirror.url", mirror}, {"remote.mirror.promisor", "true"}, {"remote.mirror.partialclonefilter", "blob:none"},
		{"branch.master.remote", "origin"}, {"branch.master.merge", "refs/heads/master"},
	} {
		gitCommand(t, "-C", directory, "config", "--local", setting[0], setting[1])
	}
	gitCommand(t, "-C", directory, "fetch", "-q", "--no-tags", "--filter=blob:none", "mirror", commit+":refs/remotes/origin/master")
	gitCommand(t, "-C", directory, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/master")
	gitCommand(t, "-C", directory, "checkout", "-q", "-b", "master", "--track", "origin/master")
}

// guestTimeout stands in for GNU coreutils' timeout, which every Linux guest has
// and macOS lacks, so the scripts' mirror probe can run in the host's unit tests.
// The stand-in drops the limit; a Linux host runs the real timeout.
const guestTimeout = "command -v timeout >/dev/null || timeout() { shift; \"$@\"; }\n"

// The ticket phase runs on a base whose checkouts are blobless clones of the
// host mirror. A ticket branch forked before the base's head needs blobs the
// base never fetched: they come from the mirror on demand, or from GitLab when
// the mirror does not answer.
func TestTicketPhaseOnBloblessBaseClones(t *testing.T) {
	script := stageProvision(t)
	for _, scenario := range []struct {
		name, mirror, wantSource string
	}{
		{name: "ticket branch from the mirror", mirror: "branch", wantSource: "mirror"},
		{name: "ticket branch missing from the mirror", mirror: "master", wantSource: "mirror+gitlab"},
		{name: "unreachable mirror falls back to GitLab", mirror: "unreachable", wantSource: "gitlab"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			root := t.TempDir()
			origin := filepath.Join(root, "origin")
			gitCommand(t, "init", "-q", "-b", "master", origin)
			commitTestFiles(t, origin, "fork point", map[string]string{"sample.txt": "initial", "other.txt": "other at the fork point"})
			gitCommand(t, "-C", origin, "checkout", "-qb", "INT-1")
			commitTestFiles(t, origin, "ticket work", map[string]string{"ticket.txt": "ticket work"})
			gitCommand(t, "-C", origin, "checkout", "-q", "master")
			commitTestFiles(t, origin, "the base's head", map[string]string{"sample.txt": "later", "other.txt": "other at the base's head"})
			mirrorRoot := filepath.Join(root, "mirror")
			mirror := filepath.Join(mirrorRoot, "unused.git")
			gitCommand(t, "clone", "-q", "--mirror", origin, mirror)
			gitCommand(t, "-C", mirror, "config", "uploadpack.allowFilter", "true")
			gitCommand(t, "-C", mirror, "config", "uploadpack.allowReachableSHA1InWant", "true")
			stack := filepath.Join(root, "stack")
			checkout := filepath.Join(stack, "repo")
			bloblessBaseClone(t, checkout, origin, "file://"+mirror, gitCommand(t, "-C", origin, "rev-parse", "master"))
			forkBlob := gitCommand(t, "-C", origin, "rev-parse", "INT-1:other.txt")
			if missing := gitCommand(t, "-C", checkout, "rev-list", "--objects", "--missing=print", "--all"); !strings.Contains(missing, "?"+forkBlob) {
				t.Fatal("the base clone already holds the fork point's blob; the test proves nothing")
			}
			mirrorURL := "file://" + mirrorRoot
			switch scenario.mirror {
			case "master":
				// The ticket branch reached GitLab after the mirror's last refresh.
				gitCommand(t, "-C", mirror, "update-ref", "-d", "refs/heads/INT-1")
				gitCommand(t, "-C", mirror, "reflog", "expire", "--expire=now", "--all")
				gitCommand(t, "-C", mirror, "gc", "-q", "--prune=now")
			case "unreachable":
				mirrorURL = "file://" + filepath.Join(root, "no-mirror")
				gitCommand(t, "-C", checkout, "config", "remote.mirror.url", "file://"+filepath.Join(root, "no-mirror", "unused.git"))
			}
			if scenario.mirror == "branch" {
				// Everything the ticket needs is in the mirror; GitLab is never reached.
				gitCommand(t, "-C", checkout, "remote", "set-url", "origin", filepath.Join(root, "missing"))
			}
			bundle := filepath.Dir(script)
			writeTestAsset(t, filepath.Join(bundle, "repos.txt"), "repo unused unused\n")
			command := exec.Command("bash", "-c", `source "$1"
`+guestTimeout+`log() { :; }
fail() { echo "$*" >> "$FAIL_FILE"; }
warn() { echo "WARNING: $*"; }
step_ticket_repositories`, "test", script)
			command.Env = append(os.Environ(), "HOME="+root, "STACK_DIR="+stack, "BRANCH=INT-1", "HERE="+bundle,
				"GIT_HOST=unused", "GIT_MIRROR="+mirrorURL, "HOST_APPS="+root, "MAC=", "VM_USER=test", "PINNED_INPUTS=0", "FAIL_FILE="+filepath.Join(root, "failures"))
			command.Dir = root
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("ticket phase failed: %v: %s", err, output)
			}
			if got := gitCommand(t, "-C", checkout, "branch", "--show-current"); got != "INT-1" {
				t.Fatalf("selected branch=%q: %s", got, output)
			}
			if got, want := gitCommand(t, "-C", checkout, "rev-parse", "HEAD"), gitCommand(t, "-C", origin, "rev-parse", "INT-1"); got != want {
				t.Fatalf("checkout=%s, want the ticket's tip %s", got, want)
			}
			data, err := os.ReadFile(filepath.Join(checkout, "other.txt"))
			if err != nil || string(data) != "other at the fork point" {
				t.Fatalf("the ticket's working tree lacks the fork point's blob: %q %v", data, err)
			}
			if status := gitCommand(t, "-C", checkout, "status", "--porcelain"); status != "" {
				t.Fatalf("the ticket checkout is not clean: %s", status)
			}
			if !strings.Contains(string(output), " "+scenario.wantSource+"\n") {
				t.Fatalf("repository source is not %s: %s", scenario.wantSource, output)
			}
			// Every provisioned blobless checkout must disable mirror promisor fetches
			// and keep origin configured as the partial-clone promisor.
			for key, want := range map[string]string{
				"remote.mirror.promisor":           "false",
				"extensions.partialclone":          "origin",
				"remote.origin.promisor":           "true",
				"remote.origin.partialclonefilter": "blob:none",
			} {
				if got := gitCommand(t, "-C", checkout, "config", "--local", "--get", key); got != want {
					t.Fatalf("config %s=%q, want %q", key, got, want)
				}
			}
			if out, err := exec.Command("git", "-C", checkout, "config", "--local", "--get", "remote.mirror.partialclonefilter").CombinedOutput(); err == nil {
				t.Fatalf("remote.mirror.partialclonefilter still set to %q", strings.TrimSpace(string(out)))
			}
		})
	}
}

// Once ticket provisioning completes on a blobless base checkout, day-to-day Git
// operations (fetch, log -p, merge, commit, push) must succeed without manual -c
// overrides even if the host mirror is unavailable or rejects requests.
func TestProvisionedGuestGitSucceedsWithoutMirrorPromisor(t *testing.T) {
	script := stageProvision(t)
	root := t.TempDir()
	origin := filepath.Join(root, "origin.git")
	gitCommand(t, "init", "-q", "--bare", "-b", "master", origin)
	gitCommand(t, "-C", origin, "config", "uploadpack.allowFilter", "true")
	gitCommand(t, "-C", origin, "config", "uploadpack.allowReachableSHA1InWant", "true")

	seed := filepath.Join(root, "seed")
	gitCommand(t, "clone", "-q", origin, seed)
	commitTestFiles(t, seed, "initial", map[string]string{"sample.txt": "v1", "history.txt": "old blob"})
	gitCommand(t, "-C", seed, "push", "-q", "origin", "master")
	gitCommand(t, "-C", seed, "checkout", "-qb", "INT-2")
	commitTestFiles(t, seed, "ticket work", map[string]string{"ticket.txt": "ticket v1"})
	gitCommand(t, "-C", seed, "push", "-q", "origin", "INT-2")
	gitCommand(t, "-C", seed, "checkout", "-q", "master")
	commitTestFiles(t, seed, "base head", map[string]string{"sample.txt": "v2", "history.txt": "new blob"})
	gitCommand(t, "-C", seed, "push", "-q", "origin", "master")

	mirrorRoot := filepath.Join(root, "mirror")
	mirror := filepath.Join(mirrorRoot, "unused.git")
	gitCommand(t, "clone", "-q", "--mirror", origin, mirror)
	gitCommand(t, "-C", mirror, "config", "uploadpack.allowFilter", "true")
	gitCommand(t, "-C", mirror, "config", "uploadpack.allowReachableSHA1InWant", "true")

	stack := filepath.Join(root, "stack")
	checkout := filepath.Join(stack, "repo")
	bloblessBaseClone(t, checkout, origin, "file://"+mirror, gitCommand(t, "-C", origin, "rev-parse", "master"))

	bundle := filepath.Dir(script)
	writeTestAsset(t, filepath.Join(bundle, "repos.txt"), "repo unused unused\n")
	command := exec.Command("bash", "-c", `source "$1"
`+guestTimeout+`log() { :; }
fail() { echo "$*" >> "$FAIL_FILE"; }
warn() { echo "WARNING: $*"; }
step_ticket_repositories`, "test", script)
	command.Env = append(os.Environ(), "HOME="+root, "STACK_DIR="+stack, "BRANCH=INT-2", "HERE="+bundle,
		"GIT_HOST=unused", "GIT_MIRROR=file://"+mirrorRoot, "HOST_APPS="+root, "MAC=", "VM_USER=test", "PINNED_INPUTS=0", "FAIL_FILE="+filepath.Join(root, "failures"))
	command.Dir = root
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("ticket phase failed: %v: %s", err, output)
	}

	// Simulate an unavailable or unexported host git-daemon after provisioning.
	gitCommand(t, "-C", checkout, "config", "--local", "remote.mirror.url", "file://"+filepath.Join(root, "unexported", "unused.git"))

	// Push an update to origin after provisioning, then exercise fetch, log -p (lazy blob), merge, commit, push without -c flags.
	gitCommand(t, "-C", seed, "checkout", "-q", "INT-2")
	commitTestFiles(t, seed, "upstream update", map[string]string{"ticket.txt": "ticket v2"})
	gitCommand(t, "-C", seed, "push", "-q", "origin", "INT-2")

	for _, args := range [][]string{
		{"fetch", "origin"},
		{"log", "-p", "origin/master"},
		{"merge", "--ff-only", "origin/INT-2"},
	} {
		cmd := exec.Command("git", append([]string{"-C", checkout}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed without -c flags: %v: %s", args, err, out)
		}
		if strings.Contains(string(out), "unexported") {
			t.Fatalf("git %v contacted disabled mirror: %s", args, out)
		}
	}
	commitTestFiles(t, checkout, "guest change", map[string]string{"guest.txt": "from guest"})
	cmd := exec.Command("git", "-C", checkout, "push", "origin", "INT-2")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git push failed without -c flags: %v: %s", err, out)
	}
}

func TestConfigureGuestPromisorIgnoresFalseMirrorPromisor(t *testing.T) {
	script := stageProvision(t)
	runConfigure := func(t *testing.T, repo string) {
		t.Helper()
		cmd := exec.Command("bash", "-c", `source "$1"; configure_guest_promisor "$2"`, "test", script, repo)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("configure_guest_promisor failed: %v: %s", err, out)
		}
	}

	t.Run("already migrated repo is not rewritten", func(t *testing.T) {
		repo := filepath.Join(t.TempDir(), "migrated")
		gitCommand(t, "init", "-q", "--template=", repo)
		for _, setting := range [][]string{
			{"core.repositoryformatversion", "1"},
			{"extensions.partialclone", "origin"},
			{"remote.origin.promisor", "true"},
			{"remote.origin.partialclonefilter", "tree:0"},
			{"remote.mirror.promisor", "false"},
		} {
			gitCommand(t, "-C", repo, "config", "--local", setting[0], setting[1])
		}
		configPath := filepath.Join(repo, ".git", "config")
		before, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		runConfigure(t, repo)
		after, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(before) {
			t.Fatalf("already-migrated config was rewritten:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	t.Run("non-partial repo with mirror promisor false is untouched", func(t *testing.T) {
		repo := filepath.Join(t.TempDir(), "regular")
		gitCommand(t, "init", "-q", "--template=", repo)
		gitCommand(t, "-C", repo, "config", "--local", "remote.mirror.promisor", "false")
		configPath := filepath.Join(repo, ".git", "config")
		before, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		runConfigure(t, repo)
		after, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(before) {
			t.Fatalf("non-partial repo config was rewritten:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	t.Run("stale mirror partialclonefilter triggers migration", func(t *testing.T) {
		repo := filepath.Join(t.TempDir(), "stale-filter")
		gitCommand(t, "init", "-q", "--template=", repo)
		gitCommand(t, "-C", repo, "config", "--local", "core.repositoryformatversion", "1")
		gitCommand(t, "-C", repo, "config", "--local", "remote.mirror.promisor", "false")
		gitCommand(t, "-C", repo, "config", "--local", "remote.mirror.partialclonefilter", "blob:none")
		runConfigure(t, repo)
		for key, want := range map[string]string{
			"extensions.partialclone":          "origin",
			"remote.origin.promisor":           "true",
			"remote.origin.partialclonefilter": "blob:none",
			"remote.mirror.promisor":           "false",
		} {
			if got := gitCommand(t, "-C", repo, "config", "--local", "--get", key); got != want {
				t.Fatalf("config %s=%q, want %q", key, got, want)
			}
		}
		if out, err := exec.Command("git", "-C", repo, "config", "--local", "--get", "remote.mirror.partialclonefilter").CombinedOutput(); err == nil {
			t.Fatalf("remote.mirror.partialclonefilter still set to %q", strings.TrimSpace(string(out)))
		}
	})
}
