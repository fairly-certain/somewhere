package updater

import (
	"path/filepath"
	"testing"
)

func TestVerifyReleaseRuntimeBinaryRejectsMissingFile(t *testing.T) {
	err := VerifyReleaseRuntimeBinary(filepath.Join(t.TempDir(), "missing-machined"), "linux-amd64")
	if err == nil {
		t.Fatal("expected VerifyReleaseRuntimeBinary to fail on missing binary")
	}
}
