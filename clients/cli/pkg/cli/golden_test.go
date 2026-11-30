package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func assertGolden(t *testing.T, name, actual string) {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "golden", name)
	expected, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden output %s: %v", path, err)
	}
	if actual != string(expected) {
		t.Fatalf("golden output %s changed\nwant: %q\n got: %q", name, string(expected), actual)
	}
}
