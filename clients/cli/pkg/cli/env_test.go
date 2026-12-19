package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveBlueprintPathFindsExplicitAndBuiltIn(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	custom := filepath.Join(dir, "custom.env.ts")
	if err := os.WriteFile(custom, []byte("export default {};\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveBlueprintPath(custom)
	if err != nil {
		t.Fatalf("resolve explicit blueprint: %v", err)
	}
	if got != custom {
		t.Fatalf("got %q, want %q", got, custom)
	}

	if _, err := resolveBlueprintPath(filepath.Join(dir, "missing.env.ts")); err == nil {
		t.Fatal("expected error for missing blueprint")
	}
}

func TestEnvDiffRunsStarterBlueprintWithJSONOutput(t *testing.T) {
	t.Parallel()
	if _, err := findBunBinary(); err != nil {
		t.Skipf("bun not available: %v", err)
	}
	// Resolve starter.env.ts relative to repo root (cli/internal/cli -> ../../..).
	repoRoot := filepath.Join("..", "..", "..", "..")
	starter := filepath.Join(repoRoot, "blueprints", "starter.env.ts")
	if _, err := os.Stat(starter); err != nil {
		t.Skipf("starter blueprint not found at %s: %v", starter, err)
	}
	clientPkg := filepath.Join(repoRoot, "node_modules", "@somewhere", "client")
	if _, err := os.Stat(clientPkg); err != nil {
		t.Skipf("workspace JS dependencies not installed at %s: %v", clientPkg, err)
	}

	stateDir := t.TempDir()
	// Even a dry run reads provider costs. Keep this test independent of a live swd.
	f := startTwelveVerbFakeDaemon(t)
	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{
		DaemonSocket: f.socket,
		IntentDir:    f.intentsDir,
		Out:          &out,
		ErrOut:       &errOut,
	})
	root.SetArgs([]string{
		"env", "diff", starter,
		"--provider", "boat",
		"--machine", "cli-test-box",
		"--state-dir", stateDir,
		"-o", "json",
	})
	if err := root.Execute(); err != nil {
		t.Fatalf("forge env diff failed: %v\nstderr: %s", err, errOut.String())
	}

	var report struct {
		Stack   string `json:"stack"`
		Action  string `json:"action"`
		Entries []struct {
			ID     string `json:"id"`
			Type   string `json:"type"`
			Action string `json:"action"`
		} `json:"entries"`
		Outputs struct {
			Machine  string `json:"machine"`
			Provider string `json:"provider"`
		} `json:"outputs"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode json output: %v\nraw: %s", err, out.String())
	}
	if report.Stack != "starter-cli-test-box" {
		t.Fatalf("stack = %q, want starter-cli-test-box", report.Stack)
	}
	if report.Action != "diff" {
		t.Fatalf("action = %q, want diff", report.Action)
	}
	if report.Outputs.Machine != "boat/cli-test-box" {
		t.Fatalf("outputs.machine = %q, want boat/cli-test-box", report.Outputs.Machine)
	}
	if len(report.Entries) < 4 {
		t.Fatalf("expected at least 4 planned resources, got %d (%s)", len(report.Entries), strings.TrimSpace(out.String()))
	}
}
