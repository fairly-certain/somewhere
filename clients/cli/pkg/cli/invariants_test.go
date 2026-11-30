package cli

import (
	"bytes"
	"errors"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

// Call-count invariants the plan asks CI to enforce. Latency is measured on
// a consistent machine (see docs/cli/config.md); the
// tests here pin what must not happen at all.

// untouchableMachine panics on any call: embedding a nil interface makes
// every method a nil dereference.
type untouchableMachine struct{ MachineService }

// TestConfigurationDiscoveryTouchesNoProviderOrLoader: forge config show,
// explain, validate and schema answer from the files and the process
// environment alone. The machine service panics if used and the shared
// configuration loader fails if called.
func TestConfigurationDiscoveryTouchesNoProviderOrLoader(t *testing.T) {
	home := t.TempDir()
	for _, args := range [][]string{
		{"config", "show"},
		{"config", "show", "--output", "json"},
		{"config", "explain", "ports.frontend"},
		{"config", "validate"},
		{"config", "schema"},
	} {
		var stdout bytes.Buffer
		command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Machine: untouchableMachine{},
			LoadConfig: func(config.Options) (config.Config, error) {
				return config.Config{}, errors.New("the shared loader must not run")
			},
			ResolveConfig: func(options config.Options) (config.Resolved, error) {
				options.HomeDir, options.Username = home, "dev"
				options.LookupEnv = func(string) (string, bool) { return "", false }
				return config.Resolve(options)
			},
		})
		command.SetArgs(args)
		if err := command.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

// TestCompletionReadsArePassiveAndNeverWake: shell completion over forged reads
// the machines View passively and never submits machine.start.v1 to wake a
// stopped machine.
func TestCompletionReadsArePassiveAndNeverWake(t *testing.T) {
	for _, args := range [][]string{
		{"__complete", "run", ""},
		{"__complete", "run", "int-9054", ""},
		{"__complete", "run", "int-9054", "frontend", ""},
		{"__complete", "machine", "open", "int-9054", ""},
		{"__complete", "exec", ""},
	} {
		f := startExecFakeDaemon(t)
		f.rows[0].Observed = "stopped"
		f.rows[0].Fleet.State = "stopped"
		if _, _, err := f.run("", args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		for _, intent := range f.sent {
			if intent.Capability == capability.MachineStartV1 {
				t.Fatalf("%v submitted %s and woke a stopped machine", args, intent.Capability)
			}
		}
	}
}
