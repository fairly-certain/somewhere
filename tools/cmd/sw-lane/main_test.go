package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestShowPrintsEachOwner(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"show", "core/kernel/src/lib.rs", "tools/internal/lane/lanes.toml", "Cargo.lock"}, func(string) string { return "" }, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("show = %d: %s", code, stderr.String())
	}
	for _, want := range []string{"core/kernel/src/lib.rs  core", "tools/internal/lane/lanes.toml  orchestrator", "Cargo.lock  shared"} {
		if !strings.Contains(strings.Join(strings.Fields(stdout.String()), "  "), want) {
			t.Errorf("show lacks %q:\n%s", want, stdout.String())
		}
	}
}

// check --json prints the refused paths as JSON on standard output, and nothing else there;
// the report goes to standard error.
func TestCheckJSONPrintsTheRefusedPathsAlone(t *testing.T) {
	dir := t.TempDir()
	gitConfig := filepath.Join(dir, "gitconfig")
	if err := os.WriteFile(gitConfig, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitConfig)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "-b", "main")
	write := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, path)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, path), []byte(path+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("README.md")
	git("add", "-A")
	git("commit", "-q", "-m", "first")
	base := git("rev-parse", "HEAD")
	write("core/kernel/src/lib.rs")
	write("clients/core/src/x.rs")
	git("add", "-A")
	git("commit", "-q", "-m", "second")
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"check", "-C", dir, "--range", base + "..HEAD", "--lane", "interfaces", "--json"}, func(string) string { return "" }, &stdout, &stderr)
	var got judgement
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not one JSON object: %v\n%s", err, stdout.String())
	}
	if code != 1 || got.Passed || got.Lane != "interfaces" || !slices.Equal(got.Refused, []string{"core/kernel/src/lib.rs"}) {
		t.Fatalf("exit %d, %+v\nstderr: %s", code, got, stderr.String())
	}
	if !strings.Contains(stderr.String(), "may not change these paths") {
		t.Fatalf("the report is not on standard error: %s", stderr.String())
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil, {"show"}, {"check", "extra"}, {"other"},
		{"check", "--range", "main..HEAD"}, {"check", "--lane", "core"}, {"check", "--exception", "core/"},
		{"skip", "--lane", "core"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), args, func(string) string { return "" }, &stdout, &stderr); code != 2 {
			t.Errorf("%v = %d; want 2", args, code)
		}
	}
}
