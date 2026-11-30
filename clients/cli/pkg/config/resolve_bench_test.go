package config

import (
	"os"
	"path/filepath"
	"testing"
)

// BenchmarkResolve measures loading the default configuration over a small
// global file, excluding process startup. The plan's baseline before
// provenance and strict parsing was about 82 µs; run with
// go test ./internal/config -run XXX -bench Resolve -benchmem to compare.
func BenchmarkResolve(b *testing.B) {
	home := b.TempDir()
	path := GlobalPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("editor: zed\nfleet:\n  local_name: mac\n  hosts:\n    - maybe\n"), 0o600); err != nil {
		b.Fatal(err)
	}
	lookup := func(string) (string, bool) { return "", false }
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Resolve(Options{HomeDir: home, Username: "dev", LookupEnv: lookup}); err != nil {
			b.Fatal(err)
		}
	}
}
