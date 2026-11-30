package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/landqueue"
)

func TestRunRefusesABadCommandLine(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		nil,
		{"push", "k"},
		{"land"},
		{"land", "a", "b"},
		{"check", "--tier", "full", "k"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "usage: sw-land") {
			t.Errorf("%q: exit %d, stderr %q", args, code, stderr.String())
		}
	}
}

// make land, run in a lane's worktree, builds forge-land from the primary checkout's cli/,
// not from the worktree's own copy, and runs it from the worktree. The Go toolchain is a stub
// that records where it built and writes a forge-land that records how it ran.
func TestMakeLandBuildsTheQueueFromThePrimaryCheckout(t *testing.T) {
	t.Parallel()
	makefile, err := filepath.Abs("../../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	// The resolved path: git and make print the real one, which on macOS is under /private/var.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	global := filepath.Join(root, "gitconfig")
	if err := os.WriteFile(global, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "GIT_CONFIG_GLOBAL="+global, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	runIn := func(dir, name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	primary, lane := filepath.Join(root, "primary"), filepath.Join(root, "lane")
	runIn(root, "git", "init", "-q", "-b", "main", primary)
	if err := os.MkdirAll(filepath.Join(primary, "tools", "cmd", "sw-land"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(primary, "tools", "cmd", "sw-land", "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// make land builds forge-land with the primary checkout's committed check-tool.sh.
	script, err := os.ReadFile("../../scripts/lib/check-tool.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(primary, "tools", "scripts", "lib"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(primary, "tools", "scripts", "lib", "check-tool.sh"), script, 0o600); err != nil {
		t.Fatal(err)
	}
	runIn(primary, "git", "add", "-A")
	runIn(primary, "git", "commit", "-q", "-m", "first")
	runIn(primary, "git", "worktree", "add", "-q", "-b", "k", lane)

	record := filepath.Join(root, "record")
	fakeGo := filepath.Join(root, "go")
	stub := `#!/bin/sh
[ "$1" = build ] || exit 0
echo "built in $(pwd)" >>` + record + `
while [ "$1" != "-o" ]; do shift; done
printf '#!/bin/sh\necho "ran in $(pwd): $*" >>` + record + `\n' >"$2"
chmod +x "$2"
`
	if err := os.WriteFile(fakeGo, []byte(stub), 0o700); err != nil { // #nosec G306 -- a test's stub program.
		t.Fatal(err)
	}
	runIn(lane, "make", "-s", "-f", makefile, "land", "GO="+fakeGo, "BRANCH=k")
	got, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	// Built from the committed tree, exported under the common git directory, never from a
	// working tree; run in the lane's root.
	tree := strings.TrimSpace(runIn(primary, "git", "rev-parse", "main:tools"))
	want := "built in " + filepath.Join(primary, ".git", "somewhere", "build", tree) + "\nran in " + lane + ": land --tier smoke k\n"
	if string(got) != want {
		t.Fatalf("record:\n%s\nwant:\n%s", got, want)
	}
}

// SOMEWHERE_LAND_PRUNE=0 turns the prune after a land off; anything else leaves it on.
func TestLandPruneSkippedByEnvironment(t *testing.T) {
	t.Setenv("SOMEWHERE_LAND_PRUNE", "0")
	if landPrune() != nil {
		t.Fatal("SOMEWHERE_LAND_PRUNE=0 kept the prune")
	}
	t.Setenv("SOMEWHERE_LAND_PRUNE", "")
	if landPrune() == nil {
		t.Fatal("no prune by default")
	}
}

// SOMEWHERE_LAND_SKIP_RATCHET=1 turns the static-debt ratchet off; anything else leaves it on.
func TestLandRatchetSkippedByEnvironment(t *testing.T) {
	t.Setenv(landqueue.SkipRatchetEnv, "1")
	if landqueue.New(t.TempDir(), io.Discard).Ratchet != nil {
		t.Fatal("SOMEWHERE_LAND_SKIP_RATCHET=1 kept the ratchet check")
	}
	t.Setenv(landqueue.SkipRatchetEnv, "")
	if landqueue.New(t.TempDir(), io.Discard).Ratchet == nil {
		t.Fatal("no ratchet check by default")
	}
}
