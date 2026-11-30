package cli

import (
	"path/filepath"
	"testing"
)

func TestCheckDaemonBuildRejectsMissingBinary(t *testing.T) {
	dir := t.TempDir()
	if err := CheckDaemonBuild(t.Context(), dir, filepath.Join(dir, "missing-forged")); err == nil {
		t.Fatal("expected CheckDaemonBuild to fail for missing binary")
	}
}
