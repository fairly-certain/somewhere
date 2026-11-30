package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestALocalBuildIsStampedWithItsCommitTimeInUTC runs scripts/build-version.sh, the derivation
// forged builds use (cli/Makefile), over commits made at different UTC offsets, from a shell
// whose own zone is not UTC. Each stamp is the committer time in UTC, so a newer commit never
// orders older under the ordering forge daemon install applies, as one did when a commit's
// local time was labelled Z.
func TestALocalBuildIsStampedWithItsCommitTimeInUTC(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "tools", "scripts", "build-version.sh"))
	if err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	environment := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Forge", "GIT_AUTHOR_EMAIL=forge@example.com", "GIT_COMMITTER_NAME=Forge", "GIT_COMMITTER_EMAIL=forge@example.com")
	run := func(extra []string, name string, args ...string) string {
		t.Helper()
		command := exec.Command(name, args...) // #nosec G204 -- the test's own git and script.
		command.Dir, command.Env = repo, append(append([]string{}, environment...), extra...)
		out, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run(nil, "git", "init", "-q")
	// Each commit is later in UTC than the one before, though its own clock reads earlier.
	commits := []struct{ date, stamp string }{
		{"2026-11-05T09:30:00+01:00", "20261105T083000Z"},
		{"2026-11-05T08:45:00+00:00", "20261105T084500Z"},
		{"2026-11-05T04:00:00-05:00", "20261105T090000Z"},
	}
	var versions []string
	for i, c := range commits {
		dated := []string{"GIT_COMMITTER_DATE=" + c.date, "GIT_AUTHOR_DATE=" + c.date}
		run(dated, "git", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "commit "+c.stamp)
		commit := run(nil, "git", "rev-parse", "--short", "HEAD")
		got := run([]string{"TZ=Europe/Berlin"}, script)
		if want := "dev-" + c.stamp + "-" + commit; got != want {
			t.Fatalf("commit %d at %s is stamped %s, want %s", i, c.date, got, want)
		}
		versions = append(versions, got)
	}
	if first := run([]string{"TZ=America/New_York"}, script, "HEAD~2"); first != versions[0] {
		t.Errorf("a revision's stamp depends on the shell's zone: %s, then %s", versions[0], first)
	}
	for i := range versions {
		for j := range versions {
			if i > j && (!newerDaemonVersion(versions[i], versions[j]) || newerDaemonVersion(versions[j], versions[i])) {
				t.Errorf("%s does not order after the older %s", versions[i], versions[j])
			}
		}
	}

	// The forged build takes its version from the script.
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "DAEMON_VERSION ?= $(") || !strings.Contains(string(data), "scripts/build-version.sh") {
		t.Errorf("cli/Makefile does not derive DAEMON_VERSION from scripts/build-version.sh")
	}
}
