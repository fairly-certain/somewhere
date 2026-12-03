package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

func TestRunRawCommandJSONProducesValidJSON(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "run", "-o", "json", "--", "sh", "-c", "printf 'hello-json\\n'")
	if err != nil {
		t.Fatalf("sw run -o json failed: %v\nstdout=%q", err, stdout)
	}
	var receipt runWorkloadReceipt
	if err := json.Unmarshal([]byte(stdout), &receipt); err != nil {
		t.Fatalf("sw run -o json emitted invalid JSON: %v\nstdout=%q", err, stdout)
	}
	if receipt.Mode != "raw" || receipt.Stdout != "hello-json\n" {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
}

func TestRunListReportsDeclaredWorkloadsAndPackageScripts(t *testing.T) {
	dir := t.TempDir()
	pkg := `{"name":"demo","scripts":{"hello":"echo hi","lint":"eslint ."}}`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "run", "--list", "--dir", dir, "-o", "json")
	if err != nil {
		t.Fatalf("sw run --list failed: %v\nstdout=%q", err, stdout)
	}
	var doc struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("invalid json: %v\nstdout=%q", err, stdout)
	}
	if doc.Scripts["hello"] != "echo hi" || doc.Scripts["lint"] != "eslint ." {
		t.Fatalf("unexpected scripts: %+v", doc.Scripts)
	}
}

func TestInitSetupAndStableBinaryResolution(t *testing.T) {
	noLock := t.TempDir()
	if err := os.WriteFile(filepath.Join(noLock, "package.json"), []byte(`{"name":"demo"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := detectRepoStack(noLock).Setup; got != "npm install" {
		t.Fatalf("without package-lock.json: Setup = %q, want %q", got, "npm install")
	}

	withLock := t.TempDir()
	if err := os.WriteFile(filepath.Join(withLock, "package.json"), []byte(`{"name":"demo"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withLock, "package-lock.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := detectRepoStack(withLock).Setup; got != "npm ci" {
		t.Fatalf("with package-lock.json: Setup = %q, want %q", got, "npm ci")
	}

	bin := resolveAbsoluteSomewhereBinary(initPlatformHooks{
		selfExe:  func() (string, error) { return "/home/u/.local/share/somewhere/releases/v1/linux-amd64/somewhere", nil },
		lookPath: func(string) (string, error) { return "/home/u/.local/bin/somewhere", nil },
		statPath: os.Stat,
	})
	if bin != "/home/u/.local/bin/somewhere" {
		t.Fatalf("resolveAbsoluteSomewhereBinary = %q, want stable PATH symlink", bin)
	}
}

func TestLogPrinterTailBuffersLastNLines(t *testing.T) {
	var out bytes.Buffer
	p := newLogPrinter(&out, false, false, []string{"api"})
	p.tailLimit = 2
	comp := "api"
	for _, msg := range []string{"line1", "line2", "line3", "line4"} {
		m := msg
		if err := p.frame(contract.OutputFrame{Kind: contract.OutputFrameKindLine, Component: &comp, Message: &m}); err != nil {
			t.Fatal(err)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("expected buffered frames before flushTail, got %q", out.String())
	}
	if err := p.flushTail(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "line3") || !strings.Contains(got, "line4") || strings.Contains(got, "line1") || strings.Contains(got, "line2") {
		t.Fatalf("unexpected tailed output: %q", got)
	}
}

func TestVerifyRemoteWorkspaceCleanFailsFastWhenStopped(t *testing.T) {
	cmd := &cobra.Command{Use: "down"}
	cmd.SetContext(t.Context())
	err := verifyRemoteWorkspaceClean(cmd, &globalOptions{format: output.Table}, daemonAccess{}, viewMachine{
		Machine:  "firecracker/stopped-box",
		Observed: "stopped",
	}, nil)
	if errorCode(err) != "SW_DOWN_WORKSPACE_STOPPED" {
		t.Fatalf("stopped machine destroy guard: got %v (code=%q), want SW_DOWN_WORKSPACE_STOPPED", err, errorCode(err))
	}
	if strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
		t.Fatalf("stopped workspace must not be mislabeled as SW_DOWN_DIRTY_WORKSPACE: %v", err)
	}
	if !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("expected stopped state in error message, got %q", err.Error())
	}
}

func TestDestroyProbeHonorsSomewhereManagedManifest(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	home := t.TempDir()
	stackDir := filepath.Join(home, "stack")
	repoDir := filepath.Join(stackDir, "frontends", "app")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Create a bare remote + clean cloned repo so unpushed/dirty checks pass.
	bareDir := filepath.Join(t.TempDir(), "app.git")
	runGit := func(dir string, args ...string) {
		t.Helper()
		c := exec.CommandContext(t.Context(), "git", args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit(t.TempDir(), "init", "--bare", bareDir)
	runGit(repoDir, "init")
	runGit(repoDir, "remote", "add", "origin", bareDir)
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", "README.md")
	runGit(repoDir, "commit", "-m", "init")
	runGit(repoDir, "push", "-u", "origin", "HEAD")

	// Provisioned files listed in .somewhere-managed must NOT trigger uninspected.
	if err := os.WriteFile(filepath.Join(stackDir, "stack.sh"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stackDir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stackDir, "logs", "mis.log"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stackDir, ".somewhere-managed"), []byte("# managed\nstack.sh\nlogs/\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runProbe := func() guestDestroyProbe {
		t.Helper()
		c := exec.CommandContext(t.Context(), "sh", "-c", guestDestroyProbeScript, "sw-destroy-probe", "/nonexistent-workspace")
		c.Env = append(os.Environ(), "HOME="+home)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("probe failed: %v\n%s", err, out)
		}
		var res guestDestroyProbe
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatalf("probe invalid json: %v\n%s", err, out)
		}
		return res
	}

	clean := runProbe()
	if len(clean.Uninspected) != 0 || len(clean.Repositories) != 1 {
		t.Fatalf("expected 0 uninspected and 1 repo with .somewhere-managed, got %+v", clean)
	}

	// An unlisted loose user file MUST still fail closed as uninspected!
	if err := os.WriteFile(filepath.Join(stackDir, "user-notes.txt"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirty := runProbe()
	if len(dirty.Uninspected) != 1 || dirty.Uninspected[0].Path != "stack/user-notes.txt" {
		t.Fatalf("expected unlisted user-notes.txt to be flagged uninspected, got %+v", dirty.Uninspected)
	}
}
