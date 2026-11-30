package credentials

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestBaseCredentialFileChecksMetadataBeforeReading(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "base.env")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateDatabaseFile(path); err != nil {
		t.Fatal("metadata preflight inspected the contents", err)
	}
	if _, err := LoadPrivateDatabasePassword(path); err == nil {
		t.Fatal("live read accepted an empty credential")
	}
	if err := os.WriteFile(path, []byte("export SOMEWHERE_DB_PASSWORD='base-test-value'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value, err := LoadPrivateDatabasePassword(path)
	if err != nil || value != "base-test-value" {
		t.Fatal("live read did not return the dedicated value", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateDatabasePassword(path); err == nil {
		t.Fatal("live read accepted an insecure replacement after preflight")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias.env")
	if err := os.Symlink(filepath.Base(path), alias); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateDatabaseFile(alias); err == nil {
		t.Fatal("preflight accepted a symbolic link")
	}
	if err := os.Link(path, filepath.Join(dir, "hardlink.env")); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateDatabaseFile(path); err == nil {
		t.Fatal("preflight accepted a multiply linked file")
	}
	pipe := filepath.Join(dir, "pipe.env")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateDatabaseFile(pipe); err == nil {
		t.Fatal("preflight accepted a named pipe")
	}
}
