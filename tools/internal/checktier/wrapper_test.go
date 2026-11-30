package checktier

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrapperPreflight(t *testing.T) {
	home := t.TempDir()
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	var ran []string
	runs := map[string]bool{"sccache": true}
	run := func(_ context.Context, name string, _ ...string) error {
		ran = append(ran, name)
		if runs[name] {
			return nil
		}
		return errors.New("executable file not found in $PATH")
	}
	check := func() error { return WrapperPreflight(context.Background(), home, lookup, run) }

	if err := check(); err != nil || len(ran) != 0 {
		t.Fatalf("no configuration: %v, ran %v", err, ran)
	}
	write("[net]\ngit-fetch-with-cli = true\n")
	if err := check(); err != nil || len(ran) != 0 {
		t.Fatalf("no wrapper: %v, ran %v", err, ran)
	}
	write("[build] # forge sccache-setup\nrustc-wrapper = \"sccache\" # forge sccache-setup\n")
	if err := check(); err != nil || len(ran) != 1 {
		t.Fatalf("a wrapper that runs: %v, ran %v", err, ran)
	}
	runs["sccache"] = false
	err := check()
	if err == nil || !strings.Contains(err.Error(), filepath.Join(home, "config.toml")+" makes sccache the rustc wrapper, and it does not run") ||
		!strings.Contains(err.Error(), "make sccache-unset") || !strings.Contains(err.Error(), "RUSTC_WRAPPER=") {
		t.Fatalf("a wrapper that does not run: %v", err)
	}
	env["RUSTC_WRAPPER"] = ""
	if err := check(); err != nil {
		t.Fatalf("RUSTC_WRAPPER= turns the wrapper off: %v", err)
	}
	env["RUSTC_WRAPPER"] = "sccache"
	if err := check(); err == nil || !strings.Contains(err.Error(), "RUSTC_WRAPPER makes sccache") {
		t.Fatalf("the environment's wrapper: %v", err)
	}
}
