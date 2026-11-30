package cli

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func TestHostSetupPrintsRetainedReadinessPlan(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("host setup runs on Linux")
	}
	f := startTwelveVerbFakeDaemon(t)
	f.registerStrictSchema(t, capability.HostSetupCheckV1, "repeatable_read", map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties":           map[string]any{"backend": map[string]any{"type": "string"}},
	})
	f.opResult = map[string]any{"output_artifact": "ev_setup"}
	f.evidenceObjects["ev_setup"] = map[string]any{
		"backend": "firecracker",
		"steps":   []any{map[string]any{"id": "artifacts", "title": "Import bootstrap artifacts", "ready": false}},
	}
	stdout, _, err := f.run(&recordingRunner{}, "--backend", "firecracker", "admin", "host", "setup", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var plan dashboard.SetupPlan
	if err := json.Unmarshal([]byte(stdout), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Backend != "firecracker" || len(plan.Steps) != 1 || plan.Steps[0].ID != "artifacts" || plan.Steps[0].Ready {
		t.Fatalf("setup did not return the retained readiness plan: %+v", plan)
	}
}

func TestHostSetupRejectsUnknownStepBeforeChecking(t *testing.T) {
	t.Setenv("SOMEWHERE_ROLE", "host")

	for _, provider := range []string{"", "apple"} {
		args := []string{"host", "setup", "--apply", "--yes", "--step", "gatway"}
		if provider != "" {
			args = append([]string{"--backend", provider}, args...)
		}
		_, _, err := execute(t, args...)
		for _, want := range []string{"SW_HOST_SETUP_STEP_INVALID", `unknown setup step "gatway"`, "credentials, ssh, gateway, seed"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("provider=%q err=%v want %q", provider, err, want)
			}
		}
	}
}

func TestHostSetupExplainsUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("the platform refusal applies off Linux")
	}
	t.Setenv("SOMEWHERE_ROLE", "host")
	_, _, err := execute(t, "host", "setup")
	if err == nil || !strings.Contains(err.Error(), "SW_HOST_SETUP_UNSUPPORTED: sw host setup prepares a Linux host, and this is "+runtime.GOOS) {
		t.Fatalf("err=%v", err)
	}
}

func TestSetupPlanRendersStatesInWordsWithNextCommands(t *testing.T) {
	var out strings.Builder
	plan := dashboard.SetupPlan{
		Steps: []dashboard.SetupStep{
			{ID: "bootstrap", Title: "Install and prepare Firecracker", Ready: false, Detail: "needs a profile", Command: "forge host setup --step bootstrap --apply --yes"},
			{ID: "seed", Title: "Prepare an application base", Ready: true, Command: "forge host setup --step seed --apply --yes"},
		},
		Guest:        "int-8899",
		Connectivity: map[string]bool{"guest_ssh": false, "guest_dns": true},
	}
	if err := renderSetupPlan(&out, plan); err != nil {
		t.Fatal(err)
	}
	want := "not ready  bootstrap    Install and prepare Firecracker\n" +
		"           needs a profile\n" +
		"           run: forge host setup --step bootstrap --apply --yes\n" +
		"ready      seed         Prepare an application base\n" +
		"\nchecks (guest checks on int-8899): guest dns ok, guest ssh failed\n" +
		"\n1 of 2 steps ready. Apply one with --step <id> --apply --yes after reviewing it.\n"
	if out.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}
