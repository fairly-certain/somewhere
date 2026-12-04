package cli

import (
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestMachineWaitPollsEndpointsAndReportsReady(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.rows = []viewMachine{
		{
			Source:           "boat-app-small",
			Host:             "maybe",
			Machine:          "boat/ui-check",
			ProviderInstance: "boat-app-small",
			ExternalID:       "bx_1",
			Observed:         "running",
			Fleet:            dashboard.FleetMachine{Name: "ui-check", Provider: "boat", State: "running"},
		},
	}
	f.machinesCoverage = []contract.CoverageEntry{
		{Source: "boat-app-small", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
	}

	var gotArgs map[string]any
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		gotArgs = args
		return 0, "http://127.0.0.1:30000/ 200\nhttp://127.0.0.1:30000/mis/ 302\n", "", nil
	}

	stdout, _, err := f.run("", "machine", "wait", "boat-app-small/ui-check", "--port", "30000", "--path", "/", "--path", "/mis/", "--timeout", "90")
	if err != nil {
		t.Fatalf("machine wait: %v", err)
	}
	if gotArgs["machine"] != "boat-app-small/ui-check" {
		t.Fatalf("expected instance-qualified exec target, got %v", gotArgs["machine"])
	}
	if gotArgs["timeout_seconds"] != float64(105) {
		t.Fatalf("expected timeout_seconds=105, got %v", gotArgs["timeout_seconds"])
	}
	if !strings.Contains(stdout, "ready boat-app-small/ui-check") || !strings.Contains(stdout, "30000/ -> 200") || !strings.Contains(stdout, "30000/mis/ -> 302") {
		t.Fatalf("unexpected stdout: %q", stdout)
	}
}

func TestMachineDestroySafeRunningAutoStopsAndDeletesAndHandlesNonManagedGuest(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.rows = []viewMachine{
		{
			Source:           "boat-app-small",
			Host:             "maybe",
			Machine:          "boat/ephemeral-1",
			ProviderInstance: "boat-app-small",
			ExternalID:       "bx_ep1",
			Observed:         "running",
			Fleet:            dashboard.FleetMachine{Name: "ephemeral-1", Provider: "boat", State: "running"},
		},
	}
	f.machinesCoverage = []contract.CoverageEntry{
		{Source: "boat-app-small", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
	}
	// Simulate an empty guest where ~/workspace, ~/projects, and ~/stack are absent.
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[],"workspace_absent":true}`, "", nil
	}
	// First delete refuses because sandbox is running; after stop, second delete succeeds.
	f.deleteErr = &contract.ErrorDetail{Code: "SW_PROVIDER_STATE", Message: "ephemeral-1 is running; stop it first"}
	origDeleteErr := f.deleteErr
	_ = origDeleteErr

	// Verify unmanaged guest passes destruction analysis cleanly without --force.
	stdout, _, err := f.run("", "machine", "destroy", "boat-app-small/ephemeral-1", "--dry-run")
	if err != nil {
		t.Fatalf("dry-run on unmanaged guest failed: %v\n%s", err, stdout)
	}
	if !strings.Contains(stdout, "safe: all workspaces clean and pushed") {
		t.Fatalf("expected safe verdict on unmanaged guest, got:\n%s", stdout)
	}

	// Verify --yes (without --force) automatically stops a safe running machine BEFORE calling
	// machine.delete.v1 so providers requiring a stopped machine succeed on the first delete call.
	stdout, _, err = f.run("", "machine", "destroy", "boat-app-small/ephemeral-1", "--yes")
	if err != nil {
		t.Fatalf("destroy --yes auto-stop-and-delete failed: %v\n%s", err, stdout)
	}
	if !strings.Contains(stdout, "deleted ephemeral-1") || f.deleteCalls != 1 || f.deleteErr != nil {
		t.Fatalf("expected stop-before-delete (1 delete call after stop cleared running state), got calls=%d deleteErr=%v stdout=%q", f.deleteCalls, f.deleteErr, stdout)
	}
}
