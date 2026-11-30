package assets

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestAsset(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
}

func stageTestAsset(t *testing.T, name string) string {
	t.Helper()
	data, err := ProvisionBundle.ReadFile("provision/guest/" + name)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	writeTestAsset(t, path, string(data))
	return path
}

func commitTestFile(t *testing.T, repo, content string) {
	t.Helper()
	writeTestAsset(t, filepath.Join(repo, "sample.txt"), content)
	gitCommand(t, "-C", repo, "add", "sample.txt")
	gitCommand(t, "-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", content)
}

func defaultRepoFixture(t *testing.T, branch string) (string, string) {
	t.Helper()
	root := t.TempDir()
	origin := filepath.Join(root, "origin")
	checkout := filepath.Join(root, "checkout")
	gitCommand(t, "init", "-q", "-b", branch, origin)
	commitTestFile(t, origin, "initial")
	gitCommand(t, "clone", "-q", "--no-hardlinks", origin, checkout)
	gitCommand(t, "-C", checkout, "checkout", "-qb", "INT-old")
	return origin, checkout
}

func TestRefreshDefaultRepository(t *testing.T) {
	script := stageTestAsset(t, "refresh-default-repo.sh")
	for _, scenario := range []struct {
		name, branch string
		wantError    bool
	}{
		{name: "master fast forward", branch: "master"},
		{name: "main tracking fallback", branch: "main"},
		{name: "fetch failure", branch: "master", wantError: true},
		{name: "dirty tree", branch: "master", wantError: true},
		{name: "local commits", branch: "master", wantError: true},
		{name: "diverged default", branch: "master", wantError: true},
		{name: "checkout failure", branch: "master", wantError: true},
		{name: "no default", branch: "INT-only", wantError: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			origin, checkout := defaultRepoFixture(t, scenario.branch)
			switch scenario.name {
			case "main tracking fallback":
				gitCommand(t, "-C", checkout, "branch", "-D", "main")
			case "fetch failure":
				gitCommand(t, "-C", checkout, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "missing"))
			case "dirty tree":
				writeTestAsset(t, filepath.Join(checkout, "sample.txt"), "human edit")
			case "local commits", "diverged default":
				gitCommand(t, "-C", checkout, "checkout", "-q", "master")
				commitTestFile(t, checkout, "human commit")
				gitCommand(t, "-C", checkout, "checkout", "-q", "INT-old")
			case "checkout failure":
				gitCommand(t, "-C", checkout, "worktree", "add", "-q", filepath.Join(t.TempDir(), "worktree"), "master")
			}
			if scenario.name != "local commits" {
				commitTestFile(t, origin, "remote update")
			}
			before := gitCommand(t, "-C", checkout, "rev-parse", "INT-old")
			output, err := exec.Command("bash", script, checkout).CombinedOutput()
			if (err != nil) != scenario.wantError {
				t.Fatalf("err=%v output=%s", err, output)
			}
			if got := gitCommand(t, "-C", checkout, "rev-parse", "INT-old"); got != before {
				t.Fatalf("ticket branch changed: %s != %s", got, before)
			}
			if !scenario.wantError {
				if got := gitCommand(t, "-C", checkout, "branch", "--show-current"); got != scenario.branch {
					t.Fatalf("selected branch=%q", got)
				}
				if got, want := gitCommand(t, "-C", checkout, "rev-parse", "HEAD"), gitCommand(t, "-C", origin, "rev-parse", "HEAD"); got != want {
					t.Fatalf("checkout=%s remote=%s", got, want)
				}
			}
			if scenario.name == "dirty tree" {
				data, readErr := os.ReadFile(filepath.Join(checkout, "sample.txt"))
				if readErr != nil || string(data) != "human edit" {
					t.Fatalf("local work lost: %s %v", data, readErr)
				}
			}
		})
	}
}

// stageProvision copies the provisioning bundle's guest scripts to a temporary
// bundle and returns its provision.sh. Tests source it to run single steps.
func stageProvision(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	err := fs.WalkDir(ProvisionBundle, "provision", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(root, path)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, err := ProvisionBundle.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o700)
	})
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "provision", "guest", "provision.sh")
}

// Execute the actual repository steps, including their parallel pipeline,
// the host mirror's precedence over GitLab and the failure gate, without
// running host package installers or a real database.
func TestProvisionRepositoriesGateDatabaseSetup(t *testing.T) {
	script := stageProvision(t)
	for _, scenario := range []struct {
		name, branch string
		failFetch    bool
		wantError    bool
		pinned       bool
		mirror       string // "", "branch" (mirror has the ticket branch), "master" (mirror lacks it), "stale", "unreachable"
		wantSource   string
	}{
		{name: "base success", branch: "master"},
		{name: "base fetch failure", branch: "master", failFetch: true, wantError: true},
		{name: "base dirty tree", branch: "master", wantError: true},
		{name: "base local commits", branch: "master", wantError: true},
		{name: "clone failure", branch: "INT-missing", wantError: true},
		{name: "ticket fallback", branch: "INT-missing", wantSource: "gitlab"},
		{name: "ticket branch from the mirror", branch: "INT-1", failFetch: true, mirror: "branch", wantSource: "mirror"},
		{name: "ticket branch missing from the mirror", branch: "INT-1", mirror: "master", wantSource: "mirror+gitlab"},
		{name: "stale mirror branch: GitLab decides the tip", branch: "INT-1", mirror: "stale", wantSource: "mirror+gitlab"},
		{name: "unreachable mirror falls back to GitLab", branch: "INT-1", mirror: "unreachable", wantSource: "gitlab"},
		{name: "approved pins do not fetch newer defaults", branch: "master", pinned: true},
		{name: "approved pin check failure", branch: "master", pinned: true, wantError: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			origin, checkout := defaultRepoFixture(t, "master")
			root := t.TempDir()
			mirror := ""
			switch scenario.mirror {
			case "branch":
				gitCommand(t, "-C", origin, "checkout", "-qb", "INT-1")
				commitTestFile(t, origin, "ticket work")
				gitCommand(t, "-C", origin, "checkout", "-q", "master")
				mirror = filepath.Join(root, "mirror")
				gitCommand(t, "clone", "-q", "--mirror", origin, filepath.Join(mirror, "unused.git"))
			case "master":
				mirror = filepath.Join(root, "mirror")
				gitCommand(t, "clone", "-q", "--mirror", origin, filepath.Join(mirror, "unused.git"))
				gitCommand(t, "-C", origin, "checkout", "-qb", "INT-1")
				commitTestFile(t, origin, "ticket work pushed after the mirror fetched")
				gitCommand(t, "-C", origin, "checkout", "-q", "master")
			case "stale":
				gitCommand(t, "-C", origin, "checkout", "-qb", "INT-1")
				commitTestFile(t, origin, "ticket work")
				mirror = filepath.Join(root, "mirror")
				gitCommand(t, "clone", "-q", "--mirror", origin, filepath.Join(mirror, "unused.git"))
				commitTestFile(t, origin, "pushed after the mirror's last refresh")
				gitCommand(t, "-C", origin, "checkout", "-q", "master")
			case "unreachable":
				mirror = filepath.Join(root, "no-mirror")
				gitCommand(t, "-C", origin, "checkout", "-qb", "INT-1")
				commitTestFile(t, origin, "ticket work")
				gitCommand(t, "-C", origin, "checkout", "-q", "master")
			}
			if scenario.failFetch {
				gitCommand(t, "-C", checkout, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "missing"))
			}
			switch scenario.name {
			case "base dirty tree":
				writeTestAsset(t, filepath.Join(checkout, "sample.txt"), "human edit")
			case "base local commits":
				gitCommand(t, "-C", checkout, "checkout", "-q", "master")
				commitTestFile(t, checkout, "human commit")
				gitCommand(t, "-C", checkout, "checkout", "-q", "INT-old")
			}
			bundle := filepath.Dir(script)
			writeTestAsset(t, filepath.Join(bundle, "repos.txt"), "repo unused unused\n")
			stack := filepath.Join(root, "stack")
			if err := os.Mkdir(stack, 0o700); err != nil {
				t.Fatal(err)
			}
			if scenario.name != "clone failure" {
				if err := os.Rename(checkout, filepath.Join(stack, "repo")); err != nil {
					t.Fatal(err)
				}
			}
			pinned, status, wantBranch := "0", "0", "master"
			if scenario.branch == "INT-1" {
				wantBranch = "INT-1"
			}
			companion := filepath.Join(root, "companion")
			if scenario.pinned {
				pinned, wantBranch = "1", "INT-old"
				commitTestFile(t, origin, "new upstream content")
				if scenario.wantError {
					status = "68"
				}
			}
			// This peer checks only dispatch and exit-status propagation. Actual
			// revision validation belongs to baseinputs' real Git owner test.
			writeTestAsset(t, companion, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CAPTURE\"\nexit \"$VERIFY_STATUS\"\n")
			step := "step_ticket_repositories"
			if scenario.branch == "master" {
				step = "step_repositories"
			}
			command := exec.Command("bash", "-c", `source "$1"
`+guestTimeout+`log() { :; }
fail() { echo "$*" >> "$FAIL_FILE"; }
warn() { echo "WARNING: $*"; }
`+step+`
printf 'database setup reached\n'`, "test", script)
			command.Env = append(os.Environ(), "HOME="+root, "STACK_DIR="+stack, "BRANCH="+scenario.branch, "HERE="+bundle,
				"GIT_HOST=unused", "GIT_MIRROR="+mirror, "HOST_APPS="+root, "MAC=", "VM_USER=test", "PINNED_INPUTS="+pinned, "FAIL_FILE="+filepath.Join(root, "failures"),
				"SOMEWHERE_BASE_INPUTS_COMPANION="+companion, "SOMEWHERE_BASE_INPUTS_DIRECTORY="+root+"/inputs", "SOMEWHERE_BASE_INPUTS_SHA256="+strings.Repeat("a", 64), "VERIFY_STATUS="+status, "CAPTURE="+root+"/called")
			// A clone failure must not find the origin under the relative GitLab path.
			command.Dir = root
			output, runErr := command.CombinedOutput()
			if (runErr != nil) != scenario.wantError || strings.Contains(string(output), "database setup reached") == scenario.wantError {
				t.Fatalf("err=%v output=%s", runErr, output)
			}
			if !scenario.wantError {
				if got := gitCommand(t, "-C", filepath.Join(stack, "repo"), "branch", "--show-current"); got != wantBranch {
					t.Fatalf("selected branch=%q, want %q (origin %s): %s", got, wantBranch, origin, output)
				}
			}
			if scenario.wantSource != "" && !strings.Contains(string(output), " "+scenario.wantSource+"\n") {
				t.Fatalf("repository source is not %s: %s", scenario.wantSource, output)
			}
			if scenario.mirror == "stale" || scenario.mirror == "master" {
				if got, want := gitCommand(t, "-C", filepath.Join(stack, "repo"), "rev-parse", "HEAD"), gitCommand(t, "-C", origin, "rev-parse", "INT-1"); got != want {
					t.Fatalf("checkout=%s, want GitLab's tip %s", got, want)
				}
			}
			if scenario.mirror == "branch" {
				if got, want := gitCommand(t, "-C", filepath.Join(stack, "repo"), "rev-parse", "HEAD"), gitCommand(t, "-C", origin, "rev-parse", "INT-1"); got != want {
					t.Fatalf("mirror checkout=%s, want %s", got, want)
				}
				if got := gitCommand(t, "-C", filepath.Join(stack, "repo"), "remote", "get-url", "origin"); strings.Contains(got, "mirror") {
					t.Fatalf("the mirror replaced GitLab as origin: %s", got)
				}
			}
			if scenario.pinned {
				args, err := os.ReadFile(filepath.Join(root, "called"))
				want := "internal\nverify-materialized-base-inputs\n" + root + "/inputs\n--sha256\n" + strings.Repeat("a", 64) + "\n--target\n" + stack + "\n"
				if err != nil || string(args) != want {
					t.Fatal("approved verifier did not receive its complete binding", string(args), err)
				}
				if got, want := gitCommand(t, "-C", filepath.Join(stack, "repo"), "rev-parse", "origin/master"), gitCommand(t, "-C", origin, "rev-parse", "HEAD"); got == want {
					t.Fatal("approved base fetched a newer upstream revision")
				}
			}
		})
	}
}

func TestApprovedBasePreflightRefusesUnsafeModeBeforeSetup(t *testing.T) {
	data, err := ProvisionBundle.ReadFile("provision/guest/provision.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"wrong provider", "host mount", "credentials", "database refresh", "ticket phase", "uncaptured bundle", "missing digest", "failed verifier"} {
		t.Run(scenario, func(t *testing.T) {
			home := t.TempDir()
			bundle := filepath.Join(home, "stack", ".forge-base-inputs", "provision", "guest")
			if scenario == "uncaptured bundle" {
				bundle = filepath.Join(home, "unapproved")
			}
			if err := os.MkdirAll(bundle, 0o700); err != nil {
				t.Fatal(err)
			}
			script := filepath.Join(bundle, "provision.sh")
			writeTestAsset(t, script, string(data))
			bin := t.TempDir()
			writeTestAsset(t, filepath.Join(bin, "sudo"), "#!/bin/sh\ntouch \"$HOME/package-setup\"\nexit 86\n")
			companion := filepath.Join(bin, "companion")
			writeTestAsset(t, companion, "#!/bin/sh\ntouch \"$HOME/verifier-called\"\nexit \"$VERIFY_STATUS\"\n")
			provider, mount, credentials, database, digest, verifierStatus := "firecracker", "", "1", "defer", strings.Repeat("a", 64), "0"
			args := []string{script, "base"}
			switch scenario {
			case "wrong provider":
				provider = "orbstack"
			case "host mount":
				mount = home
			case "credentials":
				credentials = "0"
			case "database refresh":
				database = "refresh"
			case "ticket phase":
				args = []string{script, "ticket", "INT-private"}
			case "missing digest":
				digest = ""
			case "failed verifier":
				verifierStatus = "68"
			}
			command := exec.Command("bash", args...)
			command.Env = append(os.Environ(), "HOME="+home, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"SOMEWHERE_BACKEND="+provider, "SOMEWHERE_HOST_HOME="+mount, "SOMEWHERE_NO_CREDENTIALS="+credentials, "SOMEWHERE_DB_SETUP_MODE="+database,
				"SOMEWHERE_BASE_INPUTS_COMPANION="+companion, "SOMEWHERE_BASE_INPUTS_DIRECTORY="+home+"/inputs", "SOMEWHERE_BASE_INPUTS_SHA256="+digest, "VERIFY_STATUS="+verifierStatus)
			output, err := command.CombinedOutput()
			if err == nil {
				t.Fatal("unsafe or unverified base entered provisioning", string(output))
			}
			for _, path := range []string{"package-setup", ".config", ".local"} {
				if _, err := os.Lstat(filepath.Join(home, path)); !os.IsNotExist(err) {
					t.Fatal("preflight failure started guest setup", path, string(output), err)
				}
			}
			_, called := os.Stat(filepath.Join(home, "verifier-called"))
			if (called == nil) != (scenario == "failed verifier") {
				t.Fatal("wrong preflight reached verifier", scenario, string(output), called)
			}
		})
	}
}

// A protected builder has no credential bootstrap to create ~/.ssh first.
// Git setup must work without a host mount or a reachable SSH server.
func TestProvisionGitWithoutCredentialsOrExistingSSHDirectory(t *testing.T) {
	script := stageProvision(t)
	root := t.TempDir()
	writeTestAsset(t, filepath.Join(root, "ssh-keyscan"), "#!/bin/sh\necho scanned >> \"$HOME/scans\"\nexit 1\n")
	run := func() {
		cmd := exec.Command("bash", "-c", "source \"$1\"\nlog() { :; }\nstep_git", "test", script)
		cmd.Env = append(os.Environ(), "HOME="+root, "GIT_CONFIG_GLOBAL="+filepath.Join(root, ".gitconfig"), "PATH="+root+":"+os.Getenv("PATH"),
			"GIT_NAME=Builder", "GIT_EMAIL=builder@example.invalid", "GIT_SSH_HOST=git.example.test", "GIT_SSH_PORT=2222", "SOCKS_PROXY=", "MAC=")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("fresh Git setup failed: %v: %s", err, output)
		}
	}
	run()
	info, err := os.Stat(filepath.Join(root, ".ssh"))
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatal("SSH directory is not private", err)
	}
	data, err := os.ReadFile(filepath.Join(root, ".ssh", "known_hosts"))
	if err != nil || len(data) != 0 {
		t.Fatal("missing empty known-hosts file after unsuccessful scan", err)
	}
	data, err = os.ReadFile(filepath.Join(root, ".ssh", "config"))
	if err != nil || !strings.Contains(string(data), "LogLevel ERROR") {
		t.Fatal("missing guest SSH configuration", err)
	}
	// A ticket whose base recorded the Git SSH host key does not scan again.
	writeTestAsset(t, filepath.Join(root, ".ssh", "known_hosts"), "[git.example.test]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
	run()
	scans, err := os.ReadFile(filepath.Join(root, "scans"))
	if err != nil || string(scans) != "scanned\n" {
		t.Fatalf("Git SSH host key scanned %q times; want once: %v", scans, err)
	}
}
