package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteReplacesWithModeAndLeavesNoTemporaryFiles(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "nested")
	path := filepath.Join(directory, "secrets.env")
	if err := Write(path, []byte("one"), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("two"), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "two" {
		t.Fatalf("data=%q err=%v", data, err)
	}
	for target, want := range map[string]os.FileMode{path: 0o600, directory: 0o700} {
		info, err := os.Stat(target)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: mode=%v err=%v", target, info.Mode().Perm(), err)
		}
	}
	entries, _ := os.ReadDir(directory)
	if len(entries) != 1 {
		t.Fatalf("temporary files left: %v", entries)
	}
}

func TestWriteFailureLeavesTheOriginal(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "keep")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory where the parent should be makes every write fail.
	if err := Write(filepath.Join(path, "child"), []byte("x"), 0o600, 0o700); err == nil {
		t.Fatal("expected failure")
	}
	if data, _ := os.ReadFile(path); string(data) != "original" {
		t.Fatalf("original changed: %q", data)
	}
}
