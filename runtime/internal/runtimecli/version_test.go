package runtimecli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

func TestVersionCommand(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	cmd := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &bytes.Buffer{}})
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.HasPrefix(stdout.String(), "sw-machined ") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	var jsonOut bytes.Buffer
	jsonCmd := NewRootCommand(Dependencies{Out: &jsonOut, ErrOut: &bytes.Buffer{}})
	jsonCmd.SetArgs([]string{"version", "--output", "json"})
	if err := jsonCmd.Execute(); err != nil {
		t.Fatalf("version --output json failed: %v", err)
	}
	var info version.Info
	if err := json.Unmarshal(jsonOut.Bytes(), &info); err != nil {
		t.Fatalf("decode version json: %v (output=%q)", err, jsonOut.String())
	}
	if info.Version == "" {
		t.Fatalf("expected non-empty version info: %+v", info)
	}
}
