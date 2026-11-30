package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPathVariablesUseTheInjectedEnvironment pins that $VAR in a configured
// path is read through Options.LookupEnv like every other environment value,
// so a caller's environment, not the process's, decides where paths point.
func TestPathVariablesUseTheInjectedEnvironment(t *testing.T) {
	home := t.TempDir()
	global := filepath.Join(t.TempDir(), "forge.yaml")
	if err := os.WriteFile(global, []byte("paths:\n  stack_dir: ${SOMEWHERE_TEST_ROOT}/stack\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOMEWHERE_TEST_ROOT", "/from/process")
	env := map[string]string{"SOMEWHERE_TEST_ROOT": "/from/caller"}
	cfg, err := Load(Options{HomeDir: home, GlobalPath: global, LookupEnv: func(key string) (string, bool) { value, ok := env[key]; return value, ok }})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Paths.StackDir != "/from/caller/stack" {
		t.Fatalf("stack_dir=%q", cfg.Paths.StackDir)
	}
}
