package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

type fakeMachine struct{}

func (*fakeMachine) SSHConfig(bool) (cliSSHConfigResult, error) {
	return cliSSHConfigResult{Backend: "apple"}, nil
}

func TestMachineDestroyRequiresExactTypedConfirmation(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[{"path":"services/api","present":true,"changed":0}]}`, "", nil
	}
	_, stderr, err := f.run("wrong\n", "machine", "destroy", "int-9054")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_CANCELLED") || f.deleteCalls != 0 {
		t.Fatalf("err=%v calls=%d", err, f.deleteCalls)
	}
	if !strings.Contains(stderr, `"int-9054"`) {
		t.Fatalf("prompt omitted exact target: %q", stderr)
	}
	_, _, err = f.run("int-9054\n", "machine", "destroy", "int-9054", "--force")
	if err != nil || f.deleteCalls != 1 || f.deleteArgs[0]["force"] != true {
		t.Fatalf("err=%v calls=%d args=%+v", err, f.deleteCalls, f.deleteArgs)
	}
}

func TestMachineYesSkipsOnlyPrompt(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[{"path":"services/api","present":true,"changed":1}]}`, "", nil
	}
	_, _, err := f.run("", "machine", "destroy", "int-9054", "--yes")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
		t.Fatalf("--yes alone must not bypass dirty repo safety: err=%v calls=%d", err, f.deleteCalls)
	}
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[{"path":"services/api","present":true,"changed":0}]}`, "", nil
	}
	_, _, err = f.run("", "machine", "destroy", "int-9054", "--yes")
	if err != nil || f.deleteCalls != 1 {
		t.Fatalf("err=%v calls=%d", err, f.deleteCalls)
	}
}

func TestMachineDryRunNeverNeedsPrompt(t *testing.T) {
	f := startExecFakeDaemon(t)
	var base viewMachine
	base.Host, base.Machine, base.ProviderInstance, base.Observed = "lab", "firecracker/base", "local", "stopped"
	base.Resource.ID, base.Resource.Generation = "res_firecracker_base", 1
	base.Fleet = dashboard.FleetMachine{Name: "base", Provider: "firecracker", State: "stopped"}
	f.rows = append(f.rows, base)

	stdout, _, err := f.run("", "machine", "destroy", "base", "--force", "--dry-run")
	if err != nil || f.deleteCalls != 0 || !strings.Contains(stdout, "dry run") || !strings.Contains(stdout, "not-running") {
		t.Fatalf("stdout=%q err=%v calls=%d", stdout, err, f.deleteCalls)
	}
}

// TestMachineDestroyOfAnUnknownMachinePrintsNoVerdict pins that a target
// that was never analysed is reported only as the error: an empty analysis
// would otherwise render as "safe: all committed".
func TestMachineDestroyOfAnUnknownMachinePrintsNoVerdict(t *testing.T) {
	f := startExecFakeDaemon(t)
	for _, args := range [][]string{{"--dry-run"}, {"--yes"}} {
		stdout, _, err := f.run("", append([]string{"machine", "destroy", "int-1002"}, args...)...)
		if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_NOT_FOUND") || stdout != "" {
			t.Fatalf("%v: stdout=%q err=%v", args, stdout, err)
		}
	}
	stdoutJSON, _, err := f.run("", "machine", "destroy", "int-1002", "--dry-run", "--output", "json")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_NOT_FOUND") {
		t.Fatalf("[--dry-run --output json]: stdout=%q err=%v", stdoutJSON, err)
	}
	var resp structuredErrorResponse
	if decErr := json.Unmarshal([]byte(stdoutJSON), &resp); decErr != nil {
		t.Fatalf("[--dry-run --output json]: expected structured JSON error (%v): %q", decErr, stdoutJSON)
	}
	if resp.Error.Reason == nil || *resp.Error.Reason != "SW_MACHINE_NOT_FOUND" || strings.Contains(stdoutJSON, `"safe"`) {
		t.Fatalf("[--dry-run --output json]: unexpected JSON error response: %s", stdoutJSON)
	}
	var snap viewMachine
	snap.Host, snap.Machine, snap.ProviderInstance, snap.Observed = "lab", "apple/base", "local", "snapshot"
	snap.Resource.ID, snap.Resource.Generation = "res_apple_base", 1
	snap.Fleet = dashboard.FleetMachine{Name: "base", Provider: "apple", State: "snapshot"}
	f.rows = append(f.rows, snap)
	stdout, _, err := f.run("", "machine", "destroy", "base", "--dry-run")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_PROTECTED") || !strings.Contains(stdout, "machine: base") {
		t.Fatalf("an analysed machine's findings must still render: stdout=%q err=%v", stdout, err)
	}
}

func TestMachineDestructionGoldenOutput(t *testing.T) {
	var stdout bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&stdout)
	result := cliDestroyResult{
		DryRun: true,
		Analysis: cliDestructionAnalysis{
			Machine: "base", Mount: "/exact/base", Exists: true, MountPresent: true, Protected: true, Repositories: 2,
			Issues: []cliSafetyIssue{
				{Kind: "protected-base", Detail: "base seeds every clone and requires --force"},
				{Kind: "dirty-repository", Repository: "services/api", Detail: "2 uncommitted change(s)"},
			},
		},
	}
	if err := renderDestruction(cmd, output.Table, result); err != nil {
		t.Fatal(err)
	}
	assertGolden(t, "machine-destroy-dry-run.txt", stdout.String())
}

// sync-cli's dry run prints its document compactly under -o quiet; the lifecycle dry
// runs go through the daemon (TestLifecycleDryRunsPrintCompactResults).
func TestMachineSyncDryRunUsesCompactStructuredOutput(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, "exists\n", "", nil
	}
	prev := resolveDaemonCompanion
	resolveDaemonCompanion = func(string, guestPlatform, cliSyncOptions) (string, string, error) {
		return "/tmp/forge-linux", "v1.0.0", nil
	}
	t.Cleanup(func() { resolveDaemonCompanion = prev })
	stdout, _, err := f.run("", "machine", "sync-cli", "int-9054", "--dry-run", "--output", "quiet")
	if err != nil || !strings.Contains(stdout, `"dry_run":true`) || strings.Contains(stdout, "\n  ") {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
}

func stubOpenActionRunner(t *testing.T) *[]runner.Command {
	t.Helper()
	var ran []runner.Command
	prev := openActionRunner
	openActionRunner = func(_ context.Context, cmd runner.Command) error {
		ran = append(ran, cmd)
		return nil
	}
	t.Cleanup(func() { openActionRunner = prev })
	return &ran
}

func TestMachineOpenDirectRepositoryAndEditor(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) { return 0, "", "", nil }
	ran := stubOpenActionRunner(t)
	stdout, _, err := f.run("", "machine", "open", "int-9054", "frontends/frontend", "--editor", "zed")
	if err != nil {
		t.Fatal(err)
	}
	if len(*ran) != 1 || (*ran)[0].Name != "zed" {
		t.Fatalf("ran=%+v", *ran)
	}
	if !strings.Contains(stdout, "Opened /home/dev/stack/frontends/frontend in zed") {
		t.Fatalf("stdout=%q", stdout)
	}
}

func TestMachineOpenFilterablePicker(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 3 && argv[0] == "sh" && argv[1] == "-c" {
			return 0, `{"repositories":[{"path":"backends/services/api-gateway","present":true},{"path":"backends/services/trigger-service","present":true},{"path":"frontends/frontend","present":true}]}`, "", nil
		}
		return 0, "", "", nil
	}
	ran := stubOpenActionRunner(t)
	_, stderr, err := f.run("trigger\n1\n", "machine", "open", "int-9054", "--editor", "code", "--plain")
	if err != nil {
		t.Fatal(err)
	}
	if len(*ran) != 1 || (*ran)[0].Name != "code" || !strings.Contains(strings.Join((*ran)[0].Args, " "), "backends/services/trigger-service") {
		t.Fatalf("ran=%+v", *ran)
	}
	if !strings.Contains(stderr, "repository filter") || !strings.Contains(stderr, "backends/services/trigger-service") {
		t.Fatalf("stderr=%q", stderr)
	}
}

func TestMachineOpenEntireStack(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) { return 0, "", "", nil }
	ran := stubOpenActionRunner(t)
	_, _, err := f.run("", "machine", "open", "int-9054", "--all", "--editor", "cursor")
	if err != nil || len(*ran) != 1 || (*ran)[0].Name != "cursor" || !strings.Contains(strings.Join((*ran)[0].Args, " "), "/home/dev/stack") {
		t.Fatalf("ran=%+v err=%v", *ran, err)
	}
}

func TestMachineOpenActionAndStructuredOutput(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) { return 0, "", "", nil }
	ran := stubOpenActionRunner(t)
	stdout, _, err := f.run("", "machine", "open", "int-9054", "frontends/frontend", "--editor", "code", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(*ran) != 1 || !strings.Contains(stdout, `"action": "editor"`) || !strings.Contains(stdout, `"status": "completed"`) {
		t.Fatalf("ran=%+v stdout=%q", *ran, stdout)
	}
}

func TestMachineOpenRequiresTTYUnlessPlain(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[{"path":"frontends/frontend","present":true}]}`, "", nil
	}
	ran := stubOpenActionRunner(t)
	_, _, err := f.run("", "machine", "open", "int-9054")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_OPEN_TTY_REQUIRED") {
		t.Fatalf("error=%v", err)
	}
	if len(*ran) != 0 {
		t.Fatalf("open unexpectedly called: %+v", *ran)
	}
}

func TestMachineOpenCompletesMachinesAndRepositories(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[{"path":"services/api","present":true},{"path":"frontends/frontend","present":true}]}`, "", nil
	}
	command := newMachineOpen(&globalOptions{}, daemonPaths{socket: f.socket, intents: f.intents}, nil)
	machines, directive := command.ValidArgsFunction(command, nil, "")
	if directive != cobra.ShellCompDirectiveNoFileComp || len(machines) != 1 || !strings.HasPrefix(machines[0], "int-9054\t") {
		t.Fatalf("machines=%v directive=%v", machines, directive)
	}
	repositories, directive := command.ValidArgsFunction(command, []string{"int-9054"}, "")
	if directive != cobra.ShellCompDirectiveNoFileComp || len(repositories) != 2 || !strings.HasPrefix(repositories[0], "frontends/frontend\t") {
		t.Fatalf("repositories=%v directive=%v", repositories, directive)
	}
}

func TestHostDoctorReportsMachineVersionDrift(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.rows[0].Fleet.SwVersion = "v1.0.0"
	f.machinesCoverage = []contract.CoverageEntry{{Source: "local", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent}}
	var stdout bytes.Buffer
	command := newMachineDoctor(&globalOptions{format: output.JSON}, daemonPaths{socket: f.socket, intents: f.intents}, "v1.0.0", role.Host)
	command.SetOut(&stdout)
	if err := command.Execute(); err != nil || !strings.Contains(stdout.String(), `"host_version": "v1.0.0"`) || !strings.Contains(stdout.String(), `"status": "current"`) {
		t.Fatalf("stdout=%q err=%v", stdout.String(), err)
	}
}

func executeMachine(t *testing.T, service MachineService, input string, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		In: strings.NewReader(input), Out: &stdout, ErrOut: &stderr, Machine: service,
		LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil },
	})
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), stderr.String(), err
}

func TestMachineSyncDocsRequiresExactlyOneTarget(t *testing.T) {
	f := startExecFakeDaemon(t)
	if _, _, err := f.run("", "machine", "sync-docs"); err == nil {
		t.Fatal("sync-docs with neither a name nor --all must fail")
	}
	if _, _, err := f.run("", "machine", "sync-docs", "int-9054", "--all"); err == nil {
		t.Fatal("sync-docs with both a name and --all must fail")
	}
}

func TestMachineSyncDocsReportsStalenessAndAlias(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) == 0 {
			return 0, "", "", nil
		}
		switch argv[0] {
		case "python3":
			return 0, `{"updated":true}`, "", nil
		case "cat":
			return 0, "stale brief", "", nil
		case "readlink":
			return 0, "wrong-target", "", nil
		default:
			return 0, "", "", nil
		}
	}
	stdout, _, err := f.run("", "machine", "sync-docs", "9054", "--output", "json")
	if err != nil {
		t.Fatalf("sync-docs: %v", err)
	}
	var results []cliDocsSyncResult
	if err := json.Unmarshal([]byte(stdout), &results); err != nil {
		t.Fatalf("decode %q: %v", stdout, err)
	}
	if len(results) != 1 || !results[0].Updated || !results[0].AliasFixed || results[0].Machine != "int-9054" {
		t.Fatalf("unexpected results %+v", results)
	}
}

func TestMachineSyncDocsAllSyncsBaseFirst(t *testing.T) {
	f := startExecFakeDaemon(t)
	var base viewMachine
	base.Host, base.Machine, base.ProviderInstance, base.Observed = "lab", "firecracker/base", "local", "running"
	base.Resource.ID, base.Resource.Generation = "res_fc_base", 1
	base.Fleet = dashboard.FleetMachine{Name: "base", Provider: "firecracker", State: "running"}
	f.rows = append(f.rows, base)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) > 0 && argv[0] == "python3" {
			return 0, `{"updated":false}`, "", nil
		}
		return 0, "", "", nil
	}
	stdout, _, err := f.run("", "machine", "sync-docs", "--all", "--output", "json")
	if err != nil {
		t.Fatalf("sync-docs --all: %v", err)
	}
	var results []cliDocsSyncResult
	if err := json.Unmarshal([]byte(stdout), &results); err != nil {
		t.Fatalf("decode %q: %v", stdout, err)
	}
	if len(results) != 2 || !results[0].BaseFirst || results[0].Machine != "base" {
		t.Fatalf("base must be refreshed first: %+v", results)
	}
}

func TestMachineSyncAgentToolsTargetsAndDryRun(t *testing.T) {
	f := startExecFakeDaemon(t)
	for _, args := range [][]string{{"machine", "sync-agent-tools"}, {"machine", "sync-agent-tools", "int-9054", "--all"}} {
		if _, _, err := f.run("", args...); err == nil {
			t.Fatalf("invalid target accepted: %v", args)
		}
	}
	text, _, err := f.run("", "machine", "sync-agent-tools", "int-9054", "--dry-run", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var results []cliAgentToolsSyncResult
	if err := json.Unmarshal([]byte(text), &results); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Machine != "int-9054" || !results[0].DryRun {
		t.Fatalf("results=%+v", results)
	}
}

func TestDefaultMachineUsernameDoesNotGuessForOutOfTreeKinds(t *testing.T) {
	for kind, want := range map[string]string{
		"":               "dev",
		"docker":         "root",
		"boat":           "user",
		"freestyle":      "root",
		"fly-sprites":    "sprite",
		"blaxel":         "root",
		"unikraft-cloud": "root",
		"lima":           unknownMachineUsername,
		"acme-cloud":     unknownMachineUsername,
		"sw-kind-third":  unknownMachineUsername,
	} {
		if got := defaultMachineUsername(kind); got != want {
			t.Errorf("defaultMachineUsername(%q) = %q, want %q", kind, got, want)
		}
	}
	if !isLocalComputeProvider("lima") {
		t.Error("lima must be recognized as a local compute provider")
	}
	if isLocalComputeProvider("acme-cloud") {
		t.Error("an out-of-tree kind is not taken for a local one, so sw builds no SSH target on it")
	}
}
