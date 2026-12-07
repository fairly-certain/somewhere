package runtimecli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveSeedCompanionFallsBackWhenConfiguredIsNotCLI(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	notCLI := filepath.Join(t.TempDir(), "sw-machined")
	if err := os.WriteFile(notCLI, []byte("not-an-elf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := resolveSeedCompanion(notCLI); got != notCLI {
		t.Fatalf("resolveSeedCompanion(%q) = %q, want original fallback when no verified CLI exists", notCLI, got)
	}
}
