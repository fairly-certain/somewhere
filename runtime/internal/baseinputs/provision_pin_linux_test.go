package baseinputs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExternalProvisionPinRequiresRootControl(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, provisionPinDirectory)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	pin := filepath.Join(directory, digest)
	if err := os.WriteFile(pin, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pin, 0o644); err != nil {
		t.Fatal(err)
	}
	err := checkProvisionPin(root, digest)
	if os.Geteuid() != 0 {
		if err == nil || !strings.Contains(err.Error(), "unsafe owner") {
			t.Fatal("an ordinary account approved its own external provisioning archive", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := checkProvisionPin(root, digest); err == nil {
		t.Fatal("a group-writable directory supplied approval")
	}
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pin, pin+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(pin)+".real", pin); err != nil {
		t.Fatal(err)
	}
	if err := checkProvisionPin(root, digest); err == nil {
		t.Fatal("a symbolic link supplied approval")
	}
}
