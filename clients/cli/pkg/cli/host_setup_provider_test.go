package cli

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

func TestHostSetupRoutesThroughForged(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux host setup")
	}
	t.Setenv("SOMEWHERE_ROLE", "host")
	fake := startExecFakeDaemon(t)
	var out, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		Out: &out, ErrOut: &stderr,
		DaemonSocket: fake.socket, IntentDir: fake.intents,
		LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{Backend: backendFirecracker}, nil
		},
	})
	command.SetArgs([]string{"--backend", "firecracker", "host", "setup", "--output", "json"})
	if err := command.Execute(); err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	var plan struct {
		Backend string `json:"backend"`
		Steps   []struct {
			Ready bool `json:"ready"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Backend != backendFirecracker || len(plan.Steps) != 1 || !plan.Steps[0].Ready {
		t.Fatalf("unexpected setup plan: %+v", plan)
	}

	out.Reset()
	stderr.Reset()
	command.SetArgs([]string{"--backend", "firecracker", "host", "setup", "--apply", "--yes", "--step", "credentials"})
	if err := command.Execute(); err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	if !strings.Contains(out.String(), "Completed credentials") {
		t.Fatalf("unexpected apply output: %q", out.String())
	}
	if len(fake.hostOps) != 2 || fake.hostOps[0].Capability != capability.HostSetupCheckV1 || fake.hostOps[1].Capability != capability.HostSetupApplyV1 {
		t.Fatalf("unexpected host ops: %+v", fake.hostOps)
	}
}

func TestMachineBaseRoutesThroughForged(t *testing.T) {
	t.Setenv("SOMEWHERE_ROLE", "host")
	fake := startExecFakeDaemon(t)
	run := func(args ...string) string {
		t.Helper()
		var out, stderr bytes.Buffer
		command := NewRootCommand(Dependencies{
			Out: &out, ErrOut: &stderr,
			DaemonSocket: fake.socket, IntentDir: fake.intents,
		})
		command.SetArgs(args)
		if err := command.Execute(); err != nil {
			t.Fatalf("%v: %s", err, stderr.String())
		}
		return out.String()
	}

	raw := run("machine", "base", "status", "--check-remotes", "--output", "json")
	var summary struct {
		GenerationID string `json:"generation_id"`
		State        string `json:"state"`
	}
	if err := json.Unmarshal([]byte(raw), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.GenerationID != "gen-1" || summary.State != "current" {
		t.Fatalf("unexpected base status: %+v", summary)
	}

	histOut := run("machine", "base", "history")
	if !strings.Contains(histOut, "gen-1 (imported head): current") {
		t.Fatalf("unexpected base history: %q", histOut)
	}

	rbOut := run("machine", "base", "rollback", "gen-2")
	if !strings.Contains(rbOut, "Selected imported base gen-2") {
		t.Fatalf("unexpected base rollback: %q", rbOut)
	}
	if len(fake.hostOps) != 3 ||
		fake.hostOps[0].Capability != capability.MachineBaseStatusV1 ||
		fake.hostOps[1].Capability != capability.MachineBaseHistoryV1 ||
		fake.hostOps[2].Capability != capability.MachineBaseSelectV1 {
		t.Fatalf("unexpected base ops: %+v", fake.hostOps)
	}
}
