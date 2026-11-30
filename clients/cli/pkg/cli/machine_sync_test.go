package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestMachineSyncCLIActivatesSomewhereAndLinksSwShim(t *testing.T) {
	companion := filepath.Join(t.TempDir(), "somewhere-linux-amd64")
	if err := os.WriteFile(companion, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := resolveDaemonCompanion
	resolveDaemonCompanion = func(string, guestPlatform, cliSyncOptions) (string, string, error) {
		return companion, "v0.1.0", nil
	}
	t.Cleanup(func() { resolveDaemonCompanion = prev })

	var calls [][]string
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		rawArgv, _ := args["argv"].([]any)
		argv := make([]string, len(rawArgv))
		for i, v := range rawArgv {
			argv[i], _ = v.(string)
		}
		calls = append(calls, argv)
		switch {
		case len(argv) >= 4 && argv[0] == "sh" && argv[3] == "sw-sync-check":
			if argv[5] != "/home/dev/.local/bin/somewhere" {
				t.Errorf("check destination = %q, want /home/dev/.local/bin/somewhere", argv[5])
			}
			return 0, "exists\n", "", nil
		case len(argv) >= 3 && strings.HasPrefix(argv[0], "/home/dev/.local/bin/.somewhere-sync-") && argv[1] == "version":
			return 0, `{"version":"v0.1.0"}`, "", nil
		default:
			return 0, "", "", nil
		}
	}

	stdout, _, err := f.run("", "machine", "sync-cli", "int-9054", "--output", "json")
	if err != nil {
		t.Fatalf("sync-cli failed: %v\nstdout=%s", err, stdout)
	}
	var results []cliSyncResult
	if err := json.Unmarshal([]byte(stdout), &results); err != nil {
		t.Fatalf("decode %q: %v", stdout, err)
	}
	if len(results) != 1 || results[0].Outcome != syncOutcomeSucceeded || !results[0].Verified {
		t.Fatalf("unexpected result: %+v", results)
	}
	if results[0].Destination != "/home/dev/.local/bin/somewhere" {
		t.Fatalf("destination = %q, want /home/dev/.local/bin/somewhere", results[0].Destination)
	}

	sawStage, sawMove, sawLink := false, false, false
	for _, argv := range calls {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "/home/dev/.local/bin/forge") || strings.Contains(joined, ".forge-sync-") {
			t.Fatalf("legacy forge path invoked in sync-cli: %v", argv)
		}
		if len(argv) >= 1 && strings.HasPrefix(argv[0], "/home/dev/.local/bin/.somewhere-sync-") {
			sawStage = true
		}
		if len(argv) == 5 && argv[0] == "mv" && strings.HasPrefix(argv[3], "/home/dev/.local/bin/.somewhere-sync-") && argv[4] == "/home/dev/.local/bin/somewhere" {
			sawMove = true
		}
		if len(argv) == 4 && argv[0] == "ln" && argv[1] == "-sfn" && argv[2] == "somewhere" && argv[3] == "/home/dev/.local/bin/sw" {
			sawLink = true
		}
	}
	if !sawStage || !sawMove || !sawLink {
		t.Fatalf("missing expected sync-cli steps: sawStage=%v sawMove=%v sawLink=%v calls=%v", sawStage, sawMove, sawLink, calls)
	}
}

func TestMachineSyncDocsUsesSomewhereBinaryAndTempSuffix(t *testing.T) {
	var calls [][]string
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		rawArgv, _ := args["argv"].([]any)
		argv := make([]string, len(rawArgv))
		for i, v := range rawArgv {
			argv[i], _ = v.(string)
		}
		calls = append(calls, argv)
		if len(argv) > 0 && argv[0] == "python3" {
			return 0, `{"updated":false}`, "", nil
		}
		return 0, "", "", nil
	}

	stdout, _, err := f.run("", "machine", "sync-docs", "int-9054", "--output", "json")
	if err != nil {
		t.Fatalf("sync-docs failed: %v\nstdout=%s", err, stdout)
	}
	var results []cliDocsSyncResult
	if err := json.Unmarshal([]byte(stdout), &results); err != nil {
		t.Fatalf("decode %q: %v", stdout, err)
	}
	if len(results) != 1 || results[0].Skills != "installed by guest somewhere" {
		t.Fatalf("unexpected sync-docs result: %+v", results)
	}

	sawSwTemp, sawSomewhereSkills := false, false
	for _, argv := range calls {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "/home/dev/.local/bin/forge") || strings.Contains(joined, ".forge-sync.") {
			t.Fatalf("legacy forge path invoked in sync-docs: %v", argv)
		}
		if strings.Contains(joined, ".sw-sync.") {
			sawSwTemp = true
		}
		if strings.Contains(joined, "/home/dev/.local/bin/somewhere skills install --output quiet") {
			sawSomewhereSkills = true
		}
	}
	if !sawSwTemp || !sawSomewhereSkills {
		t.Fatalf("missing expected sync-docs steps: sawSwTemp=%v sawSomewhereSkills=%v calls=%v", sawSwTemp, sawSomewhereSkills, calls)
	}
}
