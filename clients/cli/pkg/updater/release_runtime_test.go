package updater

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

func TestVerifyReleaseRuntimeBinaryRejectsMissingFile(t *testing.T) {
	err := VerifyReleaseRuntimeBinary(filepath.Join(t.TempDir(), "missing-machined"), "linux-amd64")
	if err == nil {
		t.Fatal("expected VerifyReleaseRuntimeBinary to fail on missing binary")
	}
}

func TestVerifyBootstrapReceiverRejectsUnsupportedPlatformAndNonStandaloneBinary(t *testing.T) {
	err := VerifyBootstrapReceiver(filepath.Join(t.TempDir(), "sw-machined"), "darwin-arm64")
	var coded *clierror.Error
	if !errors.As(err, &coded) || coded.Code != "SW_UPDATE_PLATFORM_UNSUPPORTED" {
		t.Fatalf("expected SW_UPDATE_PLATFORM_UNSUPPORTED for darwin-arm64, got %v", err)
	}
	if err := VerifyBootstrapReceiver(filepath.Join(t.TempDir(), "missing-machined"), "linux-amd64"); err == nil {
		t.Fatal("expected VerifyBootstrapReceiver to fail on missing binary")
	}
	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		exe, exeErr := os.Executable()
		if exeErr != nil {
			t.Fatalf("os.Executable: %v", exeErr)
		}
		err = VerifyBootstrapReceiver(exe, "linux-"+runtime.GOARCH)
		if !errors.As(err, &coded) || coded.Code != "SW_UPDATE_BINARY_IDENTITY_MISMATCH" {
			t.Fatalf("expected SW_UPDATE_BINARY_IDENTITY_MISMATCH for test binary, got %v", err)
		}
	}
}
